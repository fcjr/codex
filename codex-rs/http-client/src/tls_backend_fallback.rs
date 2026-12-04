//! Narrow TLS backend fallback for delegated requests that select their route per destination.
//!
//! Rustls is the default. A recognized connection-time TLS failure can select the transport's
//! native TLS backend for one HTTPS origin and outbound route without changing other
//! destinations. Certificate validation failures never enable the fallback, so it cannot be
//! used to bypass certificate checks.

use std::collections::HashMap;
use std::collections::HashSet;
use std::error::Error;
use std::io;
use std::sync::Arc;
use std::sync::Mutex;

use rustls::AlertDescription;

use crate::OutboundProxyRoute;
use crate::client::TransportClient;

const MAX_CACHED_NATIVE_TLS_DESTINATIONS: usize = 16;

#[derive(Clone, Default)]
pub(crate) struct NativeTlsClientCache {
    state: Arc<Mutex<NativeTlsClientCacheState>>,
}

#[derive(Default)]
struct NativeTlsClientCacheState {
    destinations: HashSet<DestinationRoute>,
    clients: HashMap<OutboundProxyRoute, TransportClient>,
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct DestinationRoute {
    host: String,
    port: u16,
    route: OutboundProxyRoute,
}

impl NativeTlsClientCache {
    pub(crate) fn requires_native_tls(
        &self,
        url: &reqwest::Url,
        route: &OutboundProxyRoute,
    ) -> bool {
        let Some(destination) = DestinationRoute::new(url, route) else {
            return false;
        };
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .destinations
            .contains(&destination)
    }

    pub(crate) fn client_for_route(&self, route: &OutboundProxyRoute) -> Option<TransportClient> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clients
            .get(route)
            .cloned()
    }

    pub(crate) fn remember(
        &self,
        url: &reqwest::Url,
        route: &OutboundProxyRoute,
        client: TransportClient,
    ) {
        let Some(destination) = DestinationRoute::new(url, route) else {
            return;
        };
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.destinations.contains(&destination) {
            return;
        }
        if state.destinations.len() >= MAX_CACHED_NATIVE_TLS_DESTINATIONS
            && let Some(destination_to_evict) = state.destinations.iter().next().cloned()
        {
            state.destinations.remove(&destination_to_evict);
            if !state
                .destinations
                .iter()
                .any(|destination| destination.route == destination_to_evict.route)
            {
                state.clients.remove(&destination_to_evict.route);
            }
        }
        state.clients.entry(route.clone()).or_insert(client);
        state.destinations.insert(destination);
    }
}

impl DestinationRoute {
    fn new(url: &reqwest::Url, route: &OutboundProxyRoute) -> Option<Self> {
        if url.scheme() != "https" {
            return None;
        }
        Some(Self {
            host: url.host_str()?.to_ascii_lowercase(),
            port: url.port_or_known_default()?,
            route: route.clone(),
        })
    }
}

pub(crate) fn should_retry_with_native_tls(error: &reqwest::Error) -> bool {
    error.is_connect() && !error.is_timeout() && error.source().is_some_and(has_retryable_tls_error)
}

fn has_retryable_tls_error(error: &(dyn Error + 'static)) -> bool {
    let mut source = Some(error);
    let mut recognized_negotiation_failure = false;

    while let Some(error) = source {
        let message = error.to_string().to_ascii_lowercase();
        if [
            "certificate",
            "unknown issuer",
            "unknown ca",
            "untrusted",
            "self signed",
            "self-signed",
            "hostname",
            "expired",
            "revoked",
        ]
        .iter()
        .any(|marker| message.contains(marker))
        {
            return false;
        }

        if error
            .downcast_ref::<rustls::Error>()
            .is_some_and(is_negotiation_failure)
        {
            recognized_negotiation_failure = true;
        }
        // io::Error::source skips its inner error, which may itself be the rustls error.
        source = match error
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
        {
            Some(inner) => Some(inner),
            None => error.source(),
        };
    }

    recognized_negotiation_failure
}

/// Only failures to agree on protocol parameters qualify. Other alerts and malformed records
/// can be forged by an on-path attacker to force a weaker backend.
fn is_negotiation_failure(error: &rustls::Error) -> bool {
    matches!(
        error,
        rustls::Error::PeerIncompatible(_)
            | rustls::Error::AlertReceived(
                AlertDescription::ProtocolVersion
                    | AlertDescription::HandshakeFailure
                    | AlertDescription::InsufficientSecurity
            )
    )
}

#[cfg(test)]
#[path = "tls_backend_fallback_tests.rs"]
mod tests;
