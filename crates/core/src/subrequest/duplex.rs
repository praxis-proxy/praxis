// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Runtime admission and circuit accounting for duplex callouts.

use bytes::Bytes;
use http::{Request, Response};
use hyper::body::Body;
use tokio::{sync::OwnedSemaphorePermit, time::Instant};

use super::{SubRequestConnector, SubRequestError, internals::CircuitGuard};
use crate::{
    circuit::{CircuitBreakerRegistry, CircuitCheck, PeerKey},
    egress::{
        Connector, PeerSpec,
        hyper::{DuplexBody, DuplexError, HyperConnector},
    },
};

/// One authorized duplex exchange. Only the transport can report its result.
pub struct DuplexAdmission<'call> {
    /// Send only to the peer whose circuit admitted this request.
    peer: &'call PeerSpec,
    /// One setup budget, including the wait for capacity.
    deadline: Instant,
    /// Resolve the shared circuit at response headers, like streaming HTTP.
    circuit: Option<CircuitGuard<'call>>,
}

impl<'call> DuplexAdmission<'call> {
    /// Reserve an exchange and a capacity permit to hold through both stream halves.
    ///
    /// # Errors
    ///
    /// Returns a circuit or admission refusal before a connection can be opened.
    pub async fn acquire<C: Connector>(
        connector: Option<&'call SubRequestConnector<C>>,
        peer: &'call PeerSpec,
        deadline: Instant,
    ) -> Result<(Self, Option<OwnedSemaphorePermit>), SubRequestError> {
        let pending = connector
            .and_then(|shared| shared.circuit_breakers.as_deref())
            .map(|registry| (registry, peer.circuit_key()));
        if let Some((registry, key)) = &pending
            && !registry.precheck(key)
        {
            return Err(SubRequestError::CircuitOpen { peer: key.to_string() });
        }
        let wait = deadline.saturating_duration_since(Instant::now());
        let permit = match connector {
            Some(shared) => shared.try_acquire_permit(wait).await?,
            None => None,
        };
        // A permit can win on a late poll. Never claim a recovery probe in that case.
        if Instant::now() >= deadline {
            return Err(SubRequestError::DeadlineExceeded);
        }
        let circuit = pending
            .map(|(registry, key)| Self::reserve(registry, key))
            .transpose()?;
        let admission = Self {
            peer,
            deadline,
            circuit,
        };
        Ok((admission, permit))
    }

    /// Recheck after the capacity wait and leave cancelled attempts neutral.
    fn reserve(registry: &'call CircuitBreakerRegistry, key: PeerKey) -> Result<CircuitGuard<'call>, SubRequestError> {
        let CircuitCheck::Allowed(token) = registry.try_acquire(key.clone()) else {
            return Err(SubRequestError::CircuitOpen { peer: key.to_string() });
        };
        let mut guard = CircuitGuard::new(registry, key, token);
        guard.abandon_as_neutral();
        Ok(guard)
    }

    /// Send once to the admitted peer and settle its circuit before handing off the body.
    ///
    /// # Errors
    ///
    /// Preserves the connection or exchange error from [`HyperConnector::send_duplex`].
    pub async fn send<B>(
        self,
        connector: &HyperConnector,
        request: Request<B>,
    ) -> Result<Response<DuplexBody>, DuplexError>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let result = connector.send_duplex(self.peer, request, self.deadline).await;
        if let Some(guard) = self.circuit {
            match &result {
                Ok(_) => guard.finalize_success(),
                Err(error) if error.is_peer_failure() => guard.finalize_failure(),
                Err(_) => {},
            }
        }
        result
    }
}
