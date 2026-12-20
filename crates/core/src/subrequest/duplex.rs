// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Runtime admission and circuit accounting for duplex callouts.

use std::sync::{Arc, Mutex, PoisonError};

use tokio::{sync::OwnedSemaphorePermit, time::Instant};

use super::{SubRequestConnector, SubRequestError};
use crate::{
    circuit::{CircuitBreakerRegistry, CircuitCheck, CircuitToken, PeerKey},
    egress::{Connector, PeerSpec},
};

/// A duplex request holds its runtime slot until both stream halves finish.
pub struct DuplexAdmission {
    /// Capacity shared with ordinary HTTP subrequests.
    _permit: Option<OwnedSemaphorePermit>,
    /// A peer probe lives until a transport result or cancellation.
    circuit: Option<DuplexCircuit>,
}

/// A duplex stream can outlive the connector borrowed to start the call.
struct DuplexCircuit {
    /// The same registry that admits HTTP subrequests.
    registry: Arc<CircuitBreakerRegistry>,
    /// Socket and TLS identity used to acquire the token.
    peer: PeerKey,
    /// Exactly one stream result can consume the probe.
    token: Mutex<Option<CircuitToken>>,
}

impl DuplexAdmission {
    /// Check the peer before waiting for capacity and acquire a probe after the wait.
    ///
    /// # Errors
    ///
    /// Returns a circuit or admission refusal before a connection can be opened.
    pub async fn acquire<C: Connector>(
        connector: &SubRequestConnector<C>,
        peer: &PeerSpec,
        deadline: Instant,
    ) -> Result<Self, SubRequestError> {
        let circuit = connector
            .circuit_breakers
            .as_ref()
            .map(|registry| (registry, peer.circuit_key()));
        if let Some((registry, key)) = &circuit
            && !registry.precheck(key)
        {
            return Err(SubRequestError::CircuitOpen { peer: key.to_string() });
        }
        let wait = deadline.saturating_duration_since(Instant::now());
        let permit = connector.try_acquire_permit(wait).await?;
        // A permit can win on a late poll. Never claim a recovery probe in that case.
        if Instant::now() >= deadline {
            return Err(SubRequestError::DeadlineExceeded);
        }
        Ok(Self {
            _permit: permit,
            circuit: circuit
                .map(|(registry, key)| DuplexCircuit::reserve(registry, key))
                .transpose()?,
        })
    }

    /// Record the first transport result without releasing stream capacity.
    pub fn report_transport(&self, failed: bool) {
        let Some(circuit) = &self.circuit else { return };
        let Some(token) = circuit.token.lock().unwrap_or_else(PoisonError::into_inner).take() else {
            return;
        };
        if failed {
            circuit.registry.record_failure(&circuit.peer, token);
        } else {
            circuit.registry.record_success(&circuit.peer, token);
        }
    }
}

impl DuplexCircuit {
    /// Recheck the circuit after waiting for runtime capacity.
    fn reserve(registry: &Arc<CircuitBreakerRegistry>, peer: PeerKey) -> Result<Self, SubRequestError> {
        let CircuitCheck::Allowed(token) = registry.try_acquire(peer.clone()) else {
            return Err(SubRequestError::CircuitOpen { peer: peer.to_string() });
        };
        Ok(Self {
            registry: Arc::clone(registry),
            peer,
            token: Mutex::new(Some(token)),
        })
    }
}

impl Drop for DuplexCircuit {
    fn drop(&mut self) {
        if let Some(token) = self.token.get_mut().unwrap_or_else(PoisonError::into_inner).take() {
            self.registry.release(&self.peer, token);
        }
    }
}
