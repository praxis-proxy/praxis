// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Deferred records for incomplete listener requests.

use std::sync::Mutex;

use super::*;
use crate::{
    HttpFilterContext,
    test_utils::{make_filter_context, make_request, make_response},
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn independent_producers_honor_scope_and_continue_after_a_declined_record() {
    let calls = Calls::default();
    let pipeline = make_pipeline_with_conditions(vec![
        (probe(&calls, false), vec![]),
        (
            probe(&calls, true),
            serde_yaml::from_str("- unless: {path_prefix: /api}").unwrap(),
        ),
        (
            probe(&calls, true),
            serde_yaml::from_str("- when: {methods: [POST]}").unwrap(),
        ),
        (probe(&calls, true), vec![]),
    ]);
    assert!(pipeline.has_deferred_record_producer());
    assert!(!pipeline.has_request_completion_observer());
    let request = make_request(Method::POST, "/api");
    let mut ctx = make_filter_context(&request);
    ctx.current_filter_id = Some(99);

    pipeline.emit_deferred_records(&mut ctx, 0);
    pipeline.emit_deferred_records(&mut ctx, 503);

    assert_eq!(ctx.current_filter_id, Some(99));
    assert_eq!(*calls.lock().unwrap(), [(0, 0), (2, 0), (3, 0)]);
}

#[test]
fn deferred_access_claim_is_independent_of_other_producers() {
    let calls = Calls::default();
    let pipeline = make_pipeline(vec![
        probe(&calls, true),
        access_log(&calls),
        access_log(&calls),
        probe(&calls, false),
    ]);
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);

    pipeline.emit_deferred_records(&mut ctx, 502);
    let mut recorded = calls.lock().unwrap().clone();
    recorded.sort_unstable();
    assert_eq!(recorded, [(0, 502), (1, 502), (3, 502)]);

    calls.lock().unwrap().clear();
    let mut logged = make_filter_context(&request);
    crate::mark_access_record_emitted(&mut logged);
    pipeline.emit_deferred_records(&mut logged, 200);
    assert_eq!(*calls.lock().unwrap(), [(0, 200), (3, 200)]);
}

#[test]
fn declined_access_claim_uses_the_fixed_record_once_despite_a_successful_publisher() {
    let calls = Calls::default();
    let pipeline = make_pipeline(vec![
        probe(&calls, true),
        Box::new(NamedNoopFilter("access_log")),
        access_log(&calls),
    ]);
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);
    let log = tempfile::NamedTempFile::new().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(log.reopen().unwrap())
        .finish();

    tracing::subscriber::with_default(subscriber, || {
        pipeline.emit_deferred_records(&mut ctx, 502);
        pipeline.emit_deferred_records(&mut ctx, 503);
    });

    let records = std::fs::read_to_string(log.path()).unwrap();
    assert_eq!(records.lines().count(), 1);
    assert!(
        records.contains("status=502"),
        "the first status must reach the fallback"
    );
    assert_eq!(
        *calls.lock().unwrap(),
        [(0, 502)],
        "no second access logger may claim it"
    );
}

#[test]
fn deferred_producers_require_opt_in_and_incomplete_delivery() {
    let calls = Calls::default();
    let ordinary = make_pipeline(vec![Box::new(Probe {
        name: "ordinary",
        calls: Arc::clone(&calls),
        claimed: true,
    })]);
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);

    assert!(!ordinary.has_deferred_record_producer());
    ordinary.emit_deferred_records(&mut ctx, 503);

    let mut delivered = make_filter_context(&request);
    delivered.response_delivery_complete = Some(true);
    make_pipeline(vec![probe(&calls, true)]).emit_deferred_records(&mut delivered, 200);
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn deferred_branch_producer_requires_an_executed_branch() {
    let calls = Calls::default();
    let pipeline = pipeline_with_branch(vec![PipelineFilter::new(
        1,
        AnyFilter::Http(probe(&calls, true)),
        vec![],
        vec![],
    )]);
    let request = make_request(Method::GET, "/");
    assert!(pipeline.has_deferred_record_producer());

    pipeline.emit_deferred_records(&mut make_filter_context(&request), 503);
    let mut ctx = make_filter_context(&request);
    drop(pipeline.execute_http_request(&mut ctx).await.unwrap());
    pipeline.emit_deferred_records(&mut ctx, 200);

    assert_eq!(*calls.lock().unwrap(), [(1, 200)]);
}

#[test]
fn deferred_producers_match_the_final_selected_upstream() {
    let calls = Calls::default();
    let scoped = serde_yaml::from_str("- when: {selected_upstream: {application_provider: vllm}}").unwrap();
    let pipeline = make_pipeline_with_conditions(vec![(probe(&calls, true), scoped)]);
    let request = make_request(Method::GET, "/");

    pipeline.emit_deferred_records(&mut make_filter_context(&request), 503);
    let mut ctx = make_filter_context(&request);
    ctx.publish_selected_application(None, Some(Arc::from("vllm")), None);
    pipeline.emit_deferred_records(&mut ctx, 502);

    assert_eq!(*calls.lock().unwrap(), [(0, 502)]);
}

#[tokio::test]
async fn deferred_response_scope_uses_final_headers_or_known_status_only() {
    let calls = Calls::default();
    let mut pipeline = make_pipeline(vec![probe(&calls, true), probe(&calls, true)]);
    pipeline.filters[0].response_conditions = serde_yaml::from_str("- when: {headers_present: [x-accepted]}").unwrap();
    pipeline.filters[1].response_conditions = serde_yaml::from_str("- when: {status: [502]}").unwrap();
    let request = make_request(Method::GET, "/");
    let mut response = make_response();
    response.headers.insert("x-accepted", "yes".parse().unwrap());
    let mut ctx = make_filter_context(&request);
    drop(pipeline.execute_http_request(&mut ctx).await.unwrap());
    ctx.response_header = Some(&mut response);
    drop(pipeline.execute_http_response(&mut ctx).await.unwrap());
    ctx.response_header = None;

    pipeline.emit_deferred_records(&mut ctx, 502);
    assert_eq!(*calls.lock().unwrap(), [(0, 502)]);
    pipeline.emit_deferred_records(&mut make_filter_context(&request), 502);
    pipeline.emit_deferred_records(&mut make_filter_context(&request), 0);
    assert_eq!(*calls.lock().unwrap(), [(0, 502), (1, 502)]);
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Invocation IDs and written statuses.
type Calls = Arc<Mutex<Vec<(usize, u16)>>>;

/// A producer which can also stand in for a legacy access logger.
struct Probe {
    /// Reported filter type.
    name: &'static str,
    /// All observed attempts, including declined ones.
    calls: Calls,
    /// Whether the sink claims this record.
    claimed: bool,
}

#[async_trait]
impl HttpFilter for Probe {
    fn name(&self) -> &'static str {
        self.name
    }

    fn emit_deferred_record(&self, ctx: &HttpFilterContext<'_>, status: u16) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push((ctx.current_filter_id.unwrap(), status));
        self.claimed
    }

    async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn produces_deferred_records(&self) -> bool {
        self.name == "producer"
    }
}

/// An access logger implementing the original claim hook only.
fn access_log(calls: &Calls) -> Box<dyn HttpFilter> {
    Box::new(Probe {
        name: "access_log",
        calls: Arc::clone(calls),
        claimed: true,
    })
}

/// An independent producer.
fn probe(calls: &Calls, claimed: bool) -> Box<dyn HttpFilter> {
    Box::new(Probe {
        name: "producer",
        calls: Arc::clone(calls),
        claimed,
    })
}
