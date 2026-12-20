// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Praxis Contributors

//! Bandwidth limit filter.
//!
//! Requires the off-by-default `bandwidth` feature. Counts body bytes that
//! pass this filter instance and delays them to the configured rate.
//! Omitting a direction leaves it unlimited.
//! `per_connection` shares one budget across the downstream connection.
//! `per_ip` shares one budget across connections from the same source
//! that pass through this filter instance.

use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use bytes::Bytes;
use praxis_core::connectivity::normalize_mapped_ipv4;
use serde::Deserialize;
use tracing::warn;

use crate::{
    BodyAccess, BodyMode, BodyRequirement, FilterAction, FilterError, HttpFilter, HttpFilterContext, Rejection,
    RequestExtensions, TcpFilter, TcpFilterContext,
    bandwidth::{
        AcquireError, Acquired, BandwidthGrant, BandwidthTable, BudgetKey, ConnectionAlive, DownloadLimited,
        DownstreamConnectionId, GeneratedDownloadScope, InFlightGuard, Schedule, TcpBandwidthPacer, pointer_key,
        push_download, push_download_schedule, push_upload, request_connection_close,
    },
    factory::parse_filter_config,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Logged when a new address cannot be tracked.
const CLOSE_TABLE_FULL: &str = "bandwidth limit tracking table is full";

/// Logged when `per_ip` has no client address.
const CLOSE_MISSING_ADDRESS: &str = "bandwidth limit per_ip has no client address";

/// Logged when `per_ip` cannot parse the client address.
const CLOSE_UNPARSEABLE_ADDRESS: &str = "bandwidth limit per_ip could not parse the client address";

/// Logged when a host has not supplied a downstream connection identity.
const CLOSE_MISSING_CONNECTION: &str = "bandwidth limit per_connection has no downstream connection identity";

// -----------------------------------------------------------------------------
// Configuration
// -----------------------------------------------------------------------------

/// Whose bytes share a budget.
///
/// ```
/// use praxis_filter::BandwidthMode;
///
/// let mode: BandwidthMode = serde_yaml::from_str("per_connection").unwrap();
/// assert!(matches!(mode, BandwidthMode::PerConnection));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BandwidthMode {
    /// One upload budget and one download budget for the downstream connection.
    PerConnection,

    /// Connections from the same source address share the budgets.
    PerIp,
}

/// YAML configuration for [`BandwidthLimitFilter`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BandwidthLimitConfig {
    /// `per_connection` or `per_ip`.
    mode: BandwidthMode,

    /// Request-body bytes per second. Absent means unlimited.
    #[serde(default)]
    upload_bytes_per_sec: Option<u64>,

    /// Response-body bytes per second. Absent means unlimited.
    #[serde(default)]
    download_bytes_per_sec: Option<u64>,

    /// Burst capacity in bytes. Zero paces from the first byte.
    #[serde(default)]
    burst_bytes: u64,

    /// Optional IPv6 network prefix shared by addresses in per-IP mode.
    #[serde(default)]
    ipv6_prefix_len: Option<Ipv6PrefixLength>,
}

/// Valid IPv6 prefix length, including the complete-address /128 default.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(try_from = "u8")]
struct Ipv6PrefixLength(u8);

impl TryFrom<u8> for Ipv6PrefixLength {
    type Error = &'static str;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        (value <= 128)
            .then_some(Self(value))
            .ok_or("bandwidth_limit: ipv6_prefix_len must be between 0 and 128")
    }
}

// -----------------------------------------------------------------------------
// Filter
// -----------------------------------------------------------------------------

/// Paces request and response bodies, or TCP payload bytes.
///
/// On Pingora, set `http1_only: true` on the listener to use `download_bytes_per_sec`.
/// Validation rejects downloads on HTTP/2-capable Pingora listeners until the writer can
/// account for partial writes ([#1764](https://github.com/praxis-proxy/praxis/issues/1764)).
/// HTTP uploads require Hyper ([#1598](https://github.com/praxis-proxy/praxis/issues/1598)).
/// Hyper supports HTTP/1 and HTTP/2 downloads. Both backends support both TCP directions.
///
/// Configure `mode: per_connection` to share budgets across requests and HTTP/2
/// streams on one downstream connection, or `mode: per_ip` to share them across
/// source addresses. At least one of `upload_bytes_per_sec` and
/// `download_bytes_per_sec` must be positive; an omitted direction is unlimited.
/// `burst_bytes` defaults to zero, pacing from the first byte. Larger chunks
/// release in bounded portions as allowance refills.
///
/// In `per_ip` mode, optional `ipv6_prefix_len` (0 through 128) groups IPv6
/// addresses by that prefix. Omit it to use the full address. IPv4-mapped IPv6
/// addresses always use their normalized IPv4 address. Prefix grouping does not
/// change IPv4 keys and is rejected with `per_connection` mode.
///
/// The table tracks at most 200,000 keys. When it is full and no idle entry can
/// be evicted, connections from new sources are closed. On listeners that
/// accept IPv6 from untrusted networks, set `ipv6_prefix_len` to 64 or lower;
/// otherwise a single /64 can fill the table by rotating full IPv6 addresses.
///
/// HTTP `per_connection` hosts must provide a stable [`DownstreamConnectionId`]
/// and a live [`ConnectionAlive`] watch owned for the socket's lifetime. Missing
/// identity, lifetime ownership, or source address closes the connection instead of weakening the
/// selected sharing mode. TCP hosts use [`crate::TcpConnectState`] with the
/// bandwidth-aware connect executor.
pub struct BandwidthLimitFilter {
    /// How keys are chosen.
    mode: BandwidthMode,

    /// Optional IPv6 prefix grouping; absent keeps full source addresses.
    ipv6_prefix_len: Option<Ipv6PrefixLength>,

    /// Identity of this filter instance inside the request extensions.
    instance: u64,

    /// Budgets owned by this instance only.
    table: Arc<BandwidthTable>,

    /// IDs assigned by the TCP connect hook, once per downstream connection.
    fallback_ids: AtomicU64,
}

/// One filter instance's claim on a request.
struct BandwidthAttachment {
    /// [`BandwidthLimitFilter::instance`] that created this claim.
    instance: u64,

    /// Whether this limiter applies to the current body's generated output.
    active: bool,

    /// Upload schedule for this claim.
    upload: Option<Arc<Schedule>>,

    /// Download schedule for this claim.
    download: Option<Arc<Schedule>>,

    /// Upload bytes already reserved for this request.
    paced_upload: u64,

    /// Download bytes already reserved for this request.
    paced_download: u64,

    /// Keep even inactive scopes tracked until queued completion plans settle.
    _guard: InFlightGuard,
}

/// Claims from every bandwidth filter on this request.
#[derive(Default)]
struct BandwidthAttachments {
    /// One entry per filter instance.
    items: Vec<BandwidthAttachment>,
}

/// Active attachments and counters at entry to one nested body.
struct BodyScope {
    /// Parent attachment identities and their per-body byte counts.
    counters: Vec<(u64, u64, u64)>,
    /// Generated-response schedules belonging to the parent body.
    generated: GeneratedDownloadScope,
}

/// Body checkpoints bounded by the existing subrequest depth.
#[derive(Default)]
struct BodyScopes(Vec<BodyScope>);

/// A body chunk to pace.
#[derive(Clone, Copy)]
struct PaceChunk {
    /// Payload bytes in this call.
    len: u64,

    /// Whether this is the last chunk.
    end_of_stream: bool,

    /// Whether the pipeline also delivers an aggregate buffer at end of stream.
    buffering: bool,

    /// Which schedule to charge.
    direction: ChargeDirection,
}

/// Upload or download.
#[derive(Clone, Copy)]
enum ChargeDirection {
    /// Request body, or client-to-upstream TCP payload.
    Upload,

    /// Response body, or upstream-to-client TCP payload.
    Download,
}

impl BandwidthLimitFilter {
    /// Build the filter from YAML.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] when the YAML is invalid, neither
    /// direction is set, or a configured rate is zero.
    pub fn from_config(config: &serde_yaml::Value) -> Result<Box<dyn HttpFilter>, FilterError> {
        Ok(Box::new(Self::parse(config)?))
    }

    /// Validate the directions the published Pingora writer can account for on this listener.
    pub(crate) fn from_pingora_config(
        config: &serde_yaml::Value,
        http1_only: bool,
    ) -> Result<Box<dyn HttpFilter>, FilterError> {
        let cfg = Self::validated_config(config)?;
        if cfg.upload_bytes_per_sec.is_some() {
            return Err("bandwidth_limit: HTTP upload_bytes_per_sec requires the Hyper backend; Pingora 0.11.4 lacks upload writer hooks (Praxis #1598)".into());
        }
        if !http1_only {
            return Err("bandwidth_limit: Pingora HTTP/2 cannot account for partial downstream writes; set http1_only: true on the listener or use Hyper for download_bytes_per_sec (Praxis #1764)".into());
        }
        Ok(Box::new(Self::from_validated(&cfg)))
    }

    /// Build the TCP form of this filter from the same YAML.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] under the same conditions as [`Self::from_config`].
    pub fn from_config_tcp(config: &serde_yaml::Value) -> Result<Box<dyn TcpFilter>, FilterError> {
        Ok(Box::new(Self::parse(config)?))
    }

    /// Parse and validate YAML into an unboxed filter.
    fn parse(config: &serde_yaml::Value) -> Result<Self, FilterError> {
        Ok(Self::from_validated(&Self::validated_config(config)?))
    }

    /// Validate the YAML before allocating a table for this filter.
    fn validated_config(config: &serde_yaml::Value) -> Result<BandwidthLimitConfig, FilterError> {
        let cfg = parse_filter_config("bandwidth_limit", config)?;
        validate_rates(&cfg)?;
        Ok(cfg)
    }

    /// Build the shared budgets for a supported configuration.
    fn from_validated(cfg: &BandwidthLimitConfig) -> Self {
        let table = BandwidthTable::new(cfg.upload_bytes_per_sec, cfg.download_bytes_per_sec, cfg.burst_bytes);
        let mut filter = Self::from_table(cfg.mode, Arc::new(table));
        filter.ipv6_prefix_len = cfg.ipv6_prefix_len;
        filter
    }

    /// Wrap a table that this instance owns.
    fn from_table(mode: BandwidthMode, table: Arc<BandwidthTable>) -> Self {
        Self {
            mode,
            ipv6_prefix_len: None,
            instance: pointer_key(Arc::as_ptr(&table).addr()),
            table,
            fallback_ids: AtomicU64::new(1),
        }
    }

    /// Start a fresh body while preserving the parent's per-body counters.
    pub(crate) fn enter_body_scope(extensions: &mut RequestExtensions) {
        let counters = extensions
            .get::<BandwidthAttachments>()
            .map_or_else(Vec::new, |attachments| {
                attachments
                    .items
                    .iter()
                    .filter(|item| item.active)
                    .map(|item| (item.instance, item.paced_upload, item.paced_download))
                    .collect()
            });
        let generated = GeneratedDownloadScope::capture(extensions);
        extensions
            .get_or_insert_with(BodyScopes::default)
            .0
            .push(BodyScope { counters, generated });
        Self::reset_body_counters(extensions, &[]);
    }

    /// Restore the parent counters without replacing any shared byte budget.
    pub(crate) fn leave_body_scope(extensions: &mut RequestExtensions) {
        if let Some(scope) = extensions.get_mut::<BodyScopes>().and_then(|scopes| scopes.0.pop()) {
            Self::reset_body_counters(extensions, &scope.counters);
            if let Some(attachments) = extensions.get_mut::<BandwidthAttachments>() {
                for item in &mut attachments.items {
                    item.active = scope.counters.iter().any(|saved| saved.0 == item.instance);
                }
            }
            scope.generated.restore(extensions);
        }
    }

    /// Discard a withheld response before its body hooks can charge a recovery body.
    pub(crate) fn discard_buffered_download(extensions: &mut RequestExtensions) {
        crate::cancel_download_pace(extensions);
        if let Some(attachments) = extensions.get_mut::<BandwidthAttachments>() {
            for item in attachments.items.iter_mut().filter(|item| item.active) {
                item.paced_download = 0;
            }
        }
    }

    /// Restore known counters, or start fresh counters when entering a nested body.
    fn reset_body_counters(extensions: &mut RequestExtensions, counters: &[(u64, u64, u64)]) {
        if let Some(attachments) = extensions.get_mut::<BandwidthAttachments>() {
            for item in &mut attachments.items {
                let saved = counters.iter().find(|saved| saved.0 == item.instance);
                item.paced_upload = saved.map_or(0, |saved| saved.1);
                item.paced_download = saved.map_or(0, |saved| saved.2);
            }
        }
    }

    /// Attach this instance once per request.
    fn ensure(&self, ctx: &mut HttpFilterContext<'_>) -> Result<(), FilterAction> {
        if attached(&ctx.extensions, self.instance) {
            return Ok(());
        }
        let key = self
            .http_key(ctx)
            .map_err(|reason| close_http(&mut ctx.extensions, reason))?;
        let lease = connection_lease(ctx, key);
        let acquired = self.table.acquire(key, lease).map_err(|error| {
            request_connection_close(&mut ctx.extensions, CLOSE_TABLE_FULL);
            acquire_failed(error)
        })?;
        store_attachment(&mut ctx.extensions, self.instance, acquired);
        Ok(())
    }

    /// Choose the HTTP budget key.
    fn http_key(&self, ctx: &HttpFilterContext<'_>) -> Result<BudgetKey, &'static str> {
        match self.mode {
            BandwidthMode::PerConnection => Self::connection_id(ctx).map(BudgetKey::Connection),
            BandwidthMode::PerIp => {
                if let Some(ip) = ctx.client_addr {
                    Ok(BudgetKey::Ip(self.group_ip(ip)))
                } else {
                    warn!("bandwidth_limit: per_ip requires a client address; closing the connection");
                    Err(CLOSE_MISSING_ADDRESS)
                }
            },
        }
    }

    /// Require the host's stable downstream identity rather than weakening the scope.
    fn connection_id(ctx: &HttpFilterContext<'_>) -> Result<u64, &'static str> {
        if !ctx
            .extensions
            .get::<ConnectionAlive>()
            .is_some_and(ConnectionAlive::is_alive)
        {
            warn!("bandwidth_limit: per_connection requires a live connection watch");
            return Err(CLOSE_MISSING_CONNECTION);
        }
        ctx.extensions
            .get::<DownstreamConnectionId>()
            .map(|id| id.0)
            .ok_or_else(|| {
                warn_missing_connection_id();
                CLOSE_MISSING_CONNECTION
            })
    }

    /// Normalize mapped IPv4 and optionally group native IPv6 source addresses.
    fn group_ip(&self, ip: IpAddr) -> IpAddr {
        let ip = normalize_mapped_ipv4(ip);
        match (ip, self.ipv6_prefix_len) {
            (IpAddr::V6(address), Some(prefix)) => {
                let shift = 128_u32.saturating_sub(u32::from(prefix.0));
                let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
                IpAddr::V6(std::net::Ipv6Addr::from(address.to_bits() & mask))
            },
            _ => ip,
        }
    }

    /// Reserve this chunk on the attached schedule.
    fn pace(&self, ctx: &mut HttpFilterContext<'_>, chunk: PaceChunk) -> FilterAction {
        if let Err(action) = self.ensure(ctx) {
            return action;
        }
        if let Some(grant) = take_grant(&mut ctx.extensions, self.instance, &chunk) {
            match chunk.direction {
                ChargeDirection::Upload => push_upload(&mut ctx.extensions, grant),
                ChargeDirection::Download => push_download(&mut ctx.extensions, grant),
            }
        }
        FilterAction::Continue
    }

    /// Install this connection's leg on the TCP pacer.
    fn install_tcp(state: &mut crate::TcpConnectState, acquired: Acquired) {
        let pacer = state
            .bandwidth
            .get_or_insert_with(|| Arc::new(TcpBandwidthPacer::empty()));
        pacer.push(acquired);
    }

    /// Budget key for a TCP connection.
    fn tcp_key(&self, ctx: &TcpFilterContext<'_>) -> Result<BudgetKey, &'static str> {
        match self.mode {
            BandwidthMode::PerConnection => {
                Ok(BudgetKey::Connection(self.fallback_ids.fetch_add(1, Ordering::Relaxed)))
            },
            BandwidthMode::PerIp => {
                if let Some(ip) = peer_ip(ctx.remote_addr) {
                    Ok(BudgetKey::Ip(self.group_ip(ip)))
                } else {
                    warn!(
                        remote = ctx.remote_addr,
                        "bandwidth_limit: per_ip could not parse the client address; closing the connection"
                    );
                    Err(CLOSE_UNPARSEABLE_ADDRESS)
                }
            },
        }
    }
}

#[async_trait]
impl HttpFilter for BandwidthLimitFilter {
    fn name(&self) -> &'static str {
        "bandwidth_limit"
    }

    fn request_body_access(&self) -> BodyAccess {
        if self.table.has_upload() {
            BodyAccess::ReadOnly(BodyRequirement::Required)
        } else {
            BodyAccess::None
        }
    }

    fn response_body_access(&self) -> BodyAccess {
        if self.table.has_download() {
            BodyAccess::ReadOnly(BodyRequirement::Required)
        } else {
            BodyAccess::None
        }
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        match self.ensure(ctx) {
            Ok(()) => Ok(FilterAction::Continue),
            Err(action) => Ok(action),
        }
    }

    async fn on_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        Ok(self.pace(ctx, upload_chunk(body.as_ref(), end_of_stream, ctx.request_body_mode)))
    }

    async fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        Ok(self.pace(
            ctx,
            download_chunk(body.as_ref(), end_of_stream, ctx.response_body_mode),
        ))
    }
}

#[async_trait]
impl TcpFilter for BandwidthLimitFilter {
    fn name(&self) -> &'static str {
        "bandwidth_limit"
    }

    async fn on_connect(&self, _ctx: &mut TcpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Err("bandwidth_limit: use the bandwidth-aware TCP connect executor".into())
    }

    async fn on_connect_with_state(
        &self,
        ctx: &mut TcpFilterContext<'_>,
        state: &mut crate::TcpConnectState,
    ) -> Result<FilterAction, FilterError> {
        let key = match self.tcp_key(ctx) {
            Ok(key) => key,
            Err(reason) => return Ok(close_http(&mut state.extensions, reason)),
        };
        match self.table.acquire(key, None) {
            Ok(acquired) => {
                Self::install_tcp(state, acquired);
                Ok(FilterAction::Continue)
            },
            Err(error) => {
                request_connection_close(&mut state.extensions, CLOSE_TABLE_FULL);
                Ok(acquire_failed(error))
            },
        }
    }
}

/// Reject a config that does not name a positive rate.
fn validate_rates(cfg: &BandwidthLimitConfig) -> Result<(), FilterError> {
    if cfg.upload_bytes_per_sec.is_none() && cfg.download_bytes_per_sec.is_none() {
        return Err("bandwidth_limit: set upload_bytes_per_sec or download_bytes_per_sec".into());
    }
    if cfg.upload_bytes_per_sec == Some(0) || cfg.download_bytes_per_sec == Some(0) {
        return Err("bandwidth_limit: byte rates must be greater than 0".into());
    }
    if cfg.ipv6_prefix_len.is_some() && cfg.mode != BandwidthMode::PerIp {
        return Err("bandwidth_limit: ipv6_prefix_len requires mode per_ip".into());
    }
    Ok(())
}

/// Describe an upload chunk.
fn upload_chunk(body: Option<&Bytes>, end_of_stream: bool, mode: BodyMode) -> PaceChunk {
    PaceChunk {
        len: body_len(body),
        end_of_stream,
        buffering: is_buffering(mode),
        direction: ChargeDirection::Upload,
    }
}

/// Describe a download chunk.
fn download_chunk(body: Option<&Bytes>, end_of_stream: bool, mode: BodyMode) -> PaceChunk {
    PaceChunk {
        len: body_len(body),
        end_of_stream,
        buffering: is_buffering(mode),
        direction: ChargeDirection::Download,
    }
}

/// Payload length, saturated to `u64`.
fn body_len(body: Option<&Bytes>) -> u64 {
    u64::try_from(body.map_or(0, Bytes::len)).unwrap_or(u64::MAX)
}

/// Whether this mode replays the whole buffer at end of stream.
fn is_buffering(mode: BodyMode) -> bool {
    matches!(mode, BodyMode::StreamBuffer { .. })
}

/// Bytes to reserve for this call.
///
/// A buffered end-of-stream delivery repeats bytes the filter already
/// saw as chunks, so only the unseen tail is charged. A streaming
/// chunk is charged in full, including a final chunk whose size equals
/// the sum of earlier chunks.
fn bytes_to_charge(already: u64, body_len: u64, end_of_stream: bool, buffering: bool) -> u64 {
    if buffering && end_of_stream {
        body_len.saturating_sub(already)
    } else {
        body_len
    }
}

/// Per-connection watch supplied by the protocol, when it has one.
fn connection_lease(ctx: &HttpFilterContext<'_>, key: BudgetKey) -> Option<ConnectionAlive> {
    if matches!(key, BudgetKey::Connection(_)) {
        ctx.extensions.get::<ConnectionAlive>().cloned()
    } else {
        None
    }
}

/// Whether this filter instance already has a claim on the request.
fn attached(extensions: &RequestExtensions, instance: u64) -> bool {
    extensions
        .get::<BandwidthAttachments>()
        .is_some_and(|items| items.items.iter().any(|item| item.instance == instance && item.active))
}

/// Remember a new claim.
fn store_attachment(extensions: &mut RequestExtensions, instance: u64, acquired: Acquired) {
    if let Some(schedule) = acquired.download.as_ref() {
        extensions.insert(DownloadLimited);
        push_download_schedule(extensions, Arc::clone(schedule));
    }
    let attachments = extensions.get_or_insert_with(BandwidthAttachments::default);
    let attachment = BandwidthAttachment::from_acquired(instance, acquired);
    if let Some(previous) = attachments.items.iter_mut().find(|item| item.instance == instance) {
        *previous = attachment;
    } else {
        attachments.items.push(attachment);
    }
}

/// Reserve the chunk and advance the per-request counters.
fn take_grant(extensions: &mut RequestExtensions, instance: u64, chunk: &PaceChunk) -> Option<BandwidthGrant> {
    let items = extensions.get_mut::<BandwidthAttachments>()?;
    let attachment = items
        .items
        .iter_mut()
        .find(|item| item.instance == instance && item.active)?;
    let (schedule, paced) = match chunk.direction {
        ChargeDirection::Upload => (attachment.upload.as_ref(), &mut attachment.paced_upload),
        ChargeDirection::Download => (attachment.download.as_ref(), &mut attachment.paced_download),
    };
    let schedule = schedule?;
    let charge = bytes_to_charge(*paced, chunk.len, chunk.end_of_stream, chunk.buffering);
    if charge == 0 {
        return None;
    }
    *paced = paced.saturating_add(charge);
    Some(schedule.prepare(charge))
}

impl BandwidthAttachment {
    /// Move a table claim into the request.
    fn from_acquired(instance: u64, acquired: Acquired) -> Self {
        Self {
            instance,
            active: true,
            upload: acquired.upload,
            download: acquired.download,
            paced_upload: 0,
            paced_download: 0,
            _guard: acquired.guard,
        }
    }
}

/// Map a full table to a connection close.
fn acquire_failed(error: AcquireError) -> FilterAction {
    match error {
        AcquireError::Full => {
            warn!("bandwidth_limit: tracking table is full; closing the connection");
            close_action(CLOSE_TABLE_FULL)
        },
    }
}

/// Warn once when HTTP requests have no connection identity.
fn warn_missing_connection_id() {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        warn!("bandwidth_limit: missing downstream connection id; closing instead of creating a per-request budget");
    }
}

/// Rejection the protocol turns into a close with no response body.
fn close_action(reason: &'static str) -> FilterAction {
    warn!(%reason, "bandwidth_limit: closing connection");
    FilterAction::Reject(Rejection::status(503))
}

/// Retain trusted close metadata outside the released `Rejection` literal.
fn close_http(extensions: &mut RequestExtensions, reason: &'static str) -> FilterAction {
    request_connection_close(extensions, reason);
    close_action(reason)
}

/// Parse a TCP peer string into a normalized address.
fn peer_ip(remote: &str) -> Option<IpAddr> {
    let ip = remote
        .parse::<SocketAddr>()
        .map(|addr| addr.ip())
        .or_else(|_| remote.parse::<IpAddr>())
        .ok()?;
    Some(normalize_mapped_ipv4(ip))
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests"
)]
mod tests {
    use std::time::Duration;

    use http::Method;

    use super::*;
    use crate::{
        bandwidth::{commit_upload_pace, connection_close_reason, upload_pace_delay},
        test_utils::{make_filter_context, make_request},
    };

    /// Fixed schedule instant, in nanoseconds, for debt checks.
    ///
    /// It never advances and precedes every real-clock commit, so a scheduling
    /// pause cannot refill the bytes an assertion expects to delay.
    const RESERVED_AT: i128 = 0;

    fn parse(yaml: &str) -> BandwidthLimitFilter {
        let value = serde_yaml::from_str(yaml).unwrap();
        BandwidthLimitFilter::parse(&value).unwrap()
    }

    fn tcp_ctx(remote_addr: &str) -> TcpFilterContext<'_> {
        TcpFilterContext {
            remote_addr,
            local_addr: "127.0.0.1:443",
            sni: None,
            upstream_addr: None,
            lb_selection: None,
            cluster: None,
            fallback_from: None,
            health_registry: None,
            kv_stores: None,
            connect_time: std::time::Instant::now(),
            bytes_in: 0,
            bytes_out: 0,
        }
    }

    fn remember_connection(ctx: &mut HttpFilterContext<'_>, id: u64, socket: &Arc<()>) {
        ctx.extensions.insert(DownstreamConnectionId(id));
        ctx.extensions.insert(ConnectionAlive::watch(socket));
    }

    /// Upload schedule this filter attached while handling `ctx`.
    fn upload_schedule(ctx: &HttpFilterContext<'_>) -> Arc<Schedule> {
        ctx.extensions
            .get::<BandwidthAttachments>()
            .and_then(|items| items.items.iter().find_map(|item| item.upload.as_ref().map(Arc::clone)))
            .expect("the filter attached an upload schedule")
    }

    /// Download schedule this filter attached while handling `ctx`.
    fn download_schedule(ctx: &HttpFilterContext<'_>) -> Arc<Schedule> {
        ctx.extensions
            .get::<BandwidthAttachments>()
            .and_then(|items| {
                items
                    .items
                    .iter()
                    .find_map(|item| item.download.as_ref().map(Arc::clone))
            })
            .expect("the filter attached a download schedule")
    }

    fn close_reason_of(action: &FilterAction, extensions: &RequestExtensions) -> Option<&'static str> {
        match action {
            FilterAction::Reject(_) => connection_close_reason(extensions),
            FilterAction::Continue
            | FilterAction::Release
            | FilterAction::BodyDone
            | FilterAction::TerminalResponse(_)
            | FilterAction::StreamingTerminalResponse(_) => {
                panic!("expected a rejection");
            },
        }
    }

    fn expect_continue(action: &FilterAction) {
        assert!(
            matches!(action, FilterAction::Continue),
            "bandwidth pacing continues the transfer"
        );
    }

    fn parse_error(yaml: &str) -> FilterError {
        let value = serde_yaml::from_str(yaml).unwrap();
        match BandwidthLimitFilter::parse(&value) {
            Err(err) => err,
            Ok(_) => panic!("config should be rejected: {yaml}"),
        }
    }

    #[test]
    fn ipv6_grouping_is_opt_in_and_normalizes_mapped_ipv4() {
        let full = parse("mode: per_ip\nupload_bytes_per_sec: 1000\n");
        let grouped = parse("mode: per_ip\nupload_bytes_per_sec: 1000\nipv6_prefix_len: 64\n");
        let first: IpAddr = "2001:db8:1234:5678::1".parse().unwrap();
        let second: IpAddr = "2001:db8:1234:5678::2".parse().unwrap();
        assert_ne!(
            full.group_ip(first),
            full.group_ip(second),
            "default budgets use complete addresses"
        );
        assert_eq!(
            grouped.group_ip(first),
            grouped.group_ip(second),
            "an explicit prefix shares one budget"
        );
        assert_ne!(
            grouped.group_ip(first),
            grouped.group_ip("2001:db8:1234:5679::1".parse().unwrap())
        );
        assert_eq!(
            grouped.group_ip("::ffff:192.0.2.1".parse().unwrap()),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn ipv6_prefix_configuration_is_validated() {
        assert!(
            parse_error("mode: per_ip\nupload_bytes_per_sec: 1\nipv6_prefix_len: 129")
                .to_string()
                .contains("128")
        );
        assert!(
            parse_error("mode: per_connection\nupload_bytes_per_sec: 1\nipv6_prefix_len: 64")
                .to_string()
                .contains("per_ip")
        );
        let all = parse("mode: per_ip\nupload_bytes_per_sec: 1\nipv6_prefix_len: 0");
        assert_eq!(
            all.group_ip("2001:db8::1".parse().unwrap()),
            "::".parse::<IpAddr>().unwrap()
        );
        let exact = parse("mode: per_ip\nupload_bytes_per_sec: 1\nipv6_prefix_len: 128");
        let ip = "2001:db8::1".parse().unwrap();
        assert_eq!(exact.group_ip(ip), ip);
    }

    #[tokio::test]
    async fn missing_connection_identity_is_rejected_instead_of_weakening_the_budget() {
        let filter = parse("mode: per_connection\nupload_bytes_per_sec: 1000");
        let request = make_request(Method::POST, "/");
        let mut ctx = make_filter_context(&request);
        assert_eq!(
            close_reason_of(&filter.on_request(&mut ctx).await.unwrap(), &ctx.extensions),
            Some(CLOSE_MISSING_CONNECTION)
        );
    }

    #[test]
    fn config_requires_one_positive_rate() {
        let missing = parse_error("mode: per_ip");
        assert!(
            missing.to_string().contains("upload_bytes_per_sec"),
            "a direction is required"
        );
        let zero = parse_error("mode: per_ip\nupload_bytes_per_sec: 0\n");
        assert!(zero.to_string().contains("greater than 0"), "a zero rate is rejected");
    }

    #[test]
    fn buffered_end_of_stream_charges_only_the_unseen_tail() {
        assert_eq!(
            bytes_to_charge(400, 1_000, true, true),
            600,
            "the aggregate skips paced bytes"
        );
        assert_eq!(
            bytes_to_charge(400, 400, true, false),
            400,
            "a streaming final chunk is charged in full"
        );
    }

    #[tokio::test]
    async fn per_connection_keeps_a_spent_burst_for_the_next_request() {
        let filter = parse("mode: per_connection\nupload_bytes_per_sec: 1000\nburst_bytes: 1000\n");
        let socket = Arc::new(());
        let req = make_request(Method::POST, "/");
        let mut first = make_filter_context(&req);
        remember_connection(&mut first, 7, &socket);
        expect_continue(&filter.on_request(&mut first).await.unwrap());
        let burst = upload_schedule(&first).reserve_at(1_000, RESERVED_AT);
        assert_eq!(burst.delay(), Duration::ZERO, "the burst covers the first body");
        burst.commit();
        drop(first);

        let mut second = make_filter_context(&req);
        remember_connection(&mut second, 7, &socket);
        expect_continue(&filter.on_request(&mut second).await.unwrap());
        let next = upload_schedule(&second).reserve_at(1, RESERVED_AT);
        assert!(
            next.delay() > Duration::ZERO,
            "the same connection does not get a new burst"
        );
    }

    #[tokio::test]
    async fn a_closed_connection_gets_a_new_burst() {
        let filter = parse("mode: per_connection\nupload_bytes_per_sec: 1000\nburst_bytes: 1000\n");
        let socket = Arc::new(());
        {
            let req = make_request(Method::POST, "/");
            let mut ctx = make_filter_context(&req);
            remember_connection(&mut ctx, 7, &socket);
            let mut body = Some(Bytes::from(vec![1_u8; 1_000]));
            expect_continue(&filter.on_request_body(&mut ctx, &mut body, true).await.unwrap());
            commit_upload_pace(&mut ctx.extensions);
        }
        drop(socket);

        let req = make_request(Method::POST, "/");
        let mut ctx = make_filter_context(&req);
        let replacement = Arc::new(());
        remember_connection(&mut ctx, 7, &replacement);
        let mut body = Some(Bytes::from(vec![1_u8; 1_000]));
        expect_continue(&filter.on_request_body(&mut ctx, &mut body, true).await.unwrap());
        assert_eq!(
            upload_pace_delay(&ctx.extensions),
            Some(Duration::ZERO),
            "a closed connection does not leave its burst behind"
        );
    }

    #[tokio::test]
    async fn stable_identity_without_a_live_watch_is_rejected() {
        let filter = parse("mode: per_connection\nupload_bytes_per_sec: 1000\nburst_bytes: 1000\n");
        for expired in [false, true] {
            let req = make_request(Method::POST, "/");
            let mut ctx = make_filter_context(&req);
            ctx.extensions.insert(DownstreamConnectionId(7));
            if expired {
                ctx.extensions.insert(ConnectionAlive::watch(&Arc::new(())));
            }
            let action = filter.on_request(&mut ctx).await.unwrap();
            assert_eq!(
                close_reason_of(&action, &ctx.extensions),
                Some(CLOSE_MISSING_CONNECTION)
            );
            assert!(crate::bandwidth::take_upload(&mut ctx.extensions).is_none());
        }
    }

    struct ShrinkResponse;

    #[async_trait]
    impl HttpFilter for ShrinkResponse {
        fn name(&self) -> &'static str {
            "shrink_test_response"
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn response_body_access(&self) -> BodyAccess {
            BodyAccess::ReadWrite(BodyRequirement::Optional)
        }

        async fn on_response_body(
            &self,
            _ctx: &mut HttpFilterContext<'_>,
            body: &mut Option<Bytes>,
            _end: bool,
        ) -> Result<FilterAction, FilterError> {
            *body = Some(Bytes::from(vec![b'x'; 100]));
            Ok(FilterAction::Continue)
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one pipeline trace validates both limiter positions across a shrinking filter"
    )]
    async fn shrinking_pipeline_preserves_different_limiter_position_charges() {
        let before = parse("mode: per_ip\ndownload_bytes_per_sec: 1000\nburst_bytes: 1000\n");
        let after = parse("mode: per_ip\ndownload_bytes_per_sec: 1000\nburst_bytes: 1000\n");
        let ip = IpAddr::from([192, 0, 2, 1]);
        let first = before.table.acquire(BudgetKey::Ip(ip), None).unwrap().download.unwrap();
        let second = after.table.acquire(BudgetKey::Ip(ip), None).unwrap().download.unwrap();
        let filters: Vec<Box<dyn HttpFilter>> = vec![Box::new(after), Box::new(ShrinkResponse), Box::new(before)];
        let pipeline = crate::FilterPipeline::from_filters(
            filters
                .into_iter()
                .enumerate()
                .map(|(id, filter)| {
                    crate::pipeline::filter::PipelineFilter::new(
                        id,
                        crate::any_filter::AnyFilter::Http(filter),
                        vec![],
                        vec![],
                    )
                })
                .collect(),
        );
        let request = make_request(Method::GET, "/");
        let mut ctx = make_filter_context(&request);
        ctx.client_addr = Some(ip);
        ctx.response_body_mode = BodyMode::Stream;
        expect_continue(&pipeline.execute_http_request(&mut ctx).await.unwrap());
        let mut body = Some(Bytes::from(vec![b'x'; 1000]));
        expect_continue(
            &pipeline
                .execute_http_response_body(&mut ctx, &mut body, false)
                .await
                .unwrap(),
        );
        let output = body.unwrap();
        assert_eq!(output.len(), 100);
        let mut plan = crate::bandwidth::take_download(&mut ctx.extensions).unwrap();
        let (bytes, permit) = plan.acquire_prefix(output.len(), None).await.unwrap();
        permit.commit_bytes(bytes);
        assert_eq!(plan.remaining(), 0);
        assert!(first.reserve_at(1000, RESERVED_AT).delay() >= Duration::from_millis(900));
        assert!(second.reserve_at(1000, RESERVED_AT).delay() < Duration::from_millis(200));
    }

    #[tokio::test]
    async fn a_different_connection_gets_its_own_burst() {
        let filter = parse("mode: per_connection\nupload_bytes_per_sec: 1000\nburst_bytes: 1000\n");
        let req = make_request(Method::POST, "/");
        let mut first = make_filter_context(&req);
        let first_socket = Arc::new(());
        remember_connection(&mut first, 1, &first_socket);
        let mut body = Some(Bytes::from(vec![1_u8; 1_000]));
        expect_continue(&filter.on_request_body(&mut first, &mut body, true).await.unwrap());

        let mut second = make_filter_context(&req);
        let second_socket = Arc::new(());
        remember_connection(&mut second, 2, &second_socket);
        let mut body = Some(Bytes::from(vec![1_u8; 1_000]));
        expect_continue(&filter.on_request_body(&mut second, &mut body, true).await.unwrap());
        assert_eq!(
            upload_pace_delay(&second.extensions),
            Some(Duration::ZERO),
            "another connection has its own burst"
        );
    }

    #[tokio::test]
    async fn per_ip_without_an_address_closes_the_connection() {
        let filter = parse("mode: per_ip\ndownload_bytes_per_sec: 1000\n");
        let req = make_request(Method::GET, "/");
        let mut ctx = make_filter_context(&req);
        let action = filter.on_request(&mut ctx).await.unwrap();
        assert_eq!(
            close_reason_of(&action, &ctx.extensions),
            Some(CLOSE_MISSING_ADDRESS),
            "a missing address closes the connection"
        );
    }

    #[tokio::test]
    async fn per_ip_with_an_unparseable_address_closes_the_connection() {
        let filter = parse("mode: per_ip\nupload_bytes_per_sec: 1000\n");
        let mut ctx = tcp_ctx("not-an-address");
        let mut state = crate::TcpConnectState::default();
        let action = filter.on_connect_with_state(&mut ctx, &mut state).await.unwrap();
        assert_eq!(
            close_reason_of(&action, &state.extensions),
            Some(CLOSE_UNPARSEABLE_ADDRESS),
            "an unparseable address closes the connection"
        );
    }

    #[tokio::test]
    async fn a_full_per_ip_table_closes_a_new_address() {
        let table = Arc::new(BandwidthTable::with_limits(None, Some(1_000), 0, 2, 2));
        let filter = BandwidthLimitFilter::from_table(BandwidthMode::PerIp, table);
        let req = make_request(Method::GET, "/");
        let mut held = Vec::new();
        for address in ["2001:db8:1234:5678::1", "2001:db8:1234:5678::2"] {
            let mut ctx = make_filter_context(&req);
            ctx.client_addr = Some(address.parse().unwrap());
            expect_continue(&filter.on_request(&mut ctx).await.unwrap());
            held.push(ctx);
        }
        let mut newcomer = make_filter_context(&req);
        newcomer.client_addr = Some("2001:db8:1234:5678::3".parse().unwrap());
        let action = filter.on_request(&mut newcomer).await.unwrap();
        assert_eq!(close_reason_of(&action, &newcomer.extensions), Some(CLOSE_TABLE_FULL));
        assert!(crate::bandwidth::take_download(&mut newcomer.extensions).is_none());
        let mut existing = make_filter_context(&req);
        existing.client_addr = Some("2001:db8:1234:5678::1".parse().unwrap());
        expect_continue(&filter.on_request(&mut existing).await.unwrap());
        drop(held);
    }

    #[tokio::test]
    async fn buffered_chunks_are_not_charged_twice() {
        let filter = parse("mode: per_connection\nupload_bytes_per_sec: 1000\n");
        let req = make_request(Method::POST, "/");
        let mut ctx = make_filter_context(&req);
        let socket = Arc::new(());
        remember_connection(&mut ctx, 4, &socket);
        ctx.request_body_mode = BodyMode::StreamBuffer {
            max_bytes: Some(10_000),
        };
        let mut part = Some(Bytes::from(vec![1_u8; 400]));
        expect_continue(&filter.on_request_body(&mut ctx, &mut part, false).await.unwrap());
        let first = crate::bandwidth::take_upload(&mut ctx.extensions).unwrap();
        assert_eq!(first.remaining(), 400, "the streamed chunk is charged in full");
        first.commit();
        let mut all = Some(Bytes::from(vec![1_u8; 1_000]));
        expect_continue(&filter.on_request_body(&mut ctx, &mut all, true).await.unwrap());
        assert_eq!(
            crate::bandwidth::take_upload(&mut ctx.extensions).unwrap().remaining(),
            600,
            "the aggregate charges only the unseen tail"
        );
    }

    #[tokio::test]
    async fn tcp_per_ip_installs_a_shared_pacer() {
        let filter = parse("mode: per_ip\nupload_bytes_per_sec: 1000\nburst_bytes: 1000\n");
        let mut ctx = tcp_ctx("192.0.2.10:40000");
        let mut state = crate::TcpConnectState::default();
        expect_continue(&filter.on_connect_with_state(&mut ctx, &mut state).await.unwrap());
        let pacer = state.bandwidth.as_ref().unwrap();
        let first = pacer.reserve_upload_at(1_000, RESERVED_AT);
        assert_eq!(first.delay(), Duration::ZERO, "the burst covers the first upload");
        first.commit();

        let mut again = tcp_ctx("192.0.2.10:40001");
        let mut again_state = crate::TcpConnectState::default();
        expect_continue(
            &filter
                .on_connect_with_state(&mut again, &mut again_state)
                .await
                .unwrap(),
        );
        let second = again_state
            .bandwidth
            .as_ref()
            .unwrap()
            .reserve_upload_at(1, RESERVED_AT);
        assert!(
            second.delay() > Duration::ZERO,
            "the same address shares the upload budget"
        );
    }
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one scope trace verifies sibling isolation, tracking, and reentry debt"
    )]
    async fn sibling_body_does_not_inherit_a_nested_limiter_but_reentry_keeps_its_debt() {
        let filter = parse("mode: per_connection\ndownload_bytes_per_sec: 1\nburst_bytes: 1000\n");
        let req = make_request(Method::GET, "/");
        let mut ctx = make_filter_context(&req);
        let socket = Arc::new(());
        remember_connection(&mut ctx, 23, &socket);
        BandwidthLimitFilter::enter_body_scope(&mut ctx.extensions);
        expect_continue(&filter.on_request(&mut ctx).await.unwrap());
        crate::bandwidth::reserve_generated_download(&mut ctx.extensions, 1000);
        crate::bandwidth::take_download(&mut ctx.extensions).unwrap().commit();
        BandwidthLimitFilter::leave_body_scope(&mut ctx.extensions);
        BandwidthLimitFilter::enter_body_scope(&mut ctx.extensions);
        crate::bandwidth::reserve_generated_download(&mut ctx.extensions, 1000);
        assert!(!attached(&ctx.extensions, filter.instance));
        assert_eq!(
            ctx.extensions.get::<BandwidthAttachments>().unwrap().items.len(),
            1,
            "inactive attachments keep queued plans' shared table slots tracked"
        );
        assert!(!crate::bandwidth::limits_download(&ctx.extensions));
        assert!(
            crate::bandwidth::take_download(&mut ctx.extensions).is_none_or(|plan| plan.remaining() == 0),
            "unlimited sibling has no charge"
        );
        BandwidthLimitFilter::leave_body_scope(&mut ctx.extensions);
        BandwidthLimitFilter::enter_body_scope(&mut ctx.extensions);
        expect_continue(&filter.on_request(&mut ctx).await.unwrap());
        crate::bandwidth::reserve_generated_download(&mut ctx.extensions, 1);
        assert_eq!(
            ctx.extensions.get::<BandwidthAttachments>().unwrap().items.len(),
            1,
            "reentry reuses the same attachment instead of accumulating inactive guards"
        );
        assert_eq!(
            crate::bandwidth::take_download(&mut ctx.extensions)
                .unwrap()
                .remaining(),
            1,
            "the reattached limiter charges the generated body"
        );
        assert!(
            download_schedule(&ctx).reserve_at(1, RESERVED_AT).delay() > Duration::ZERO,
            "reattaching the limiter must preserve the shared table's debt"
        );
        BandwidthLimitFilter::leave_body_scope(&mut ctx.extensions);
    }

    #[tokio::test]
    async fn repeated_nested_buffered_bodies_charge_again_without_resetting_the_shared_budget() {
        let filter = parse("mode: per_connection\nupload_bytes_per_sec: 1000\nburst_bytes: 2000\n");
        let req = make_request(Method::POST, "/");
        let mut ctx = make_filter_context(&req);
        let socket = Arc::new(());
        remember_connection(&mut ctx, 22, &socket);
        ctx.request_body_mode = BodyMode::StreamBuffer { max_bytes: Some(10000) };
        expect_continue(&filter.on_request(&mut ctx).await.unwrap());
        for _step in 0..2 {
            BandwidthLimitFilter::enter_body_scope(&mut ctx.extensions);
            let mut body = Some(Bytes::from(vec![1_u8; 1000]));
            expect_continue(&filter.on_request_body(&mut ctx, &mut body, true).await.unwrap());
            let plan = crate::bandwidth::take_upload(&mut ctx.extensions).unwrap();
            assert_eq!(plan.remaining(), 1000, "each body must be charged independently");
            plan.commit();
            BandwidthLimitFilter::leave_body_scope(&mut ctx.extensions);
        }
        assert!(
            upload_schedule(&ctx).reserve_at(1, RESERVED_AT).delay() > Duration::ZERO,
            "both nested bodies depleted the same burst"
        );
    }
}
