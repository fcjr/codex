use std::io;

use pretty_assertions::assert_eq;
use rustls::AlertDescription;

use super::MAX_CACHED_NATIVE_TLS_DESTINATIONS;
use super::NativeTlsClientCache;
use super::has_retryable_tls_error;
use crate::HttpClientBuilder;
use crate::OutboundProxyRoute;

#[test]
fn recognizes_rustls_negotiation_failures() {
    let errors = [
        (
            rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOfferedOrEnabled),
            true,
        ),
        (
            rustls::Error::AlertReceived(AlertDescription::ProtocolVersion),
            true,
        ),
        (
            rustls::Error::AlertReceived(AlertDescription::HandshakeFailure),
            true,
        ),
        (
            rustls::Error::AlertReceived(AlertDescription::InsufficientSecurity),
            true,
        ),
        (
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
            false,
        ),
        (
            rustls::Error::AlertReceived(AlertDescription::BadCertificate),
            false,
        ),
        (
            rustls::Error::AlertReceived(AlertDescription::UnknownCA),
            false,
        ),
        (
            rustls::Error::AlertReceived(AlertDescription::AccessDenied),
            false,
        ),
        (
            rustls::Error::AlertReceived(AlertDescription::DecryptError),
            false,
        ),
        (
            rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::TooManyEmptyFragments),
            false,
        ),
        (
            rustls::Error::General("handshake failed".to_string()),
            false,
        ),
    ];

    for (error, expected) in errors {
        let message = error.to_string();
        // tokio-rustls surfaces handshake failures as an io::Error wrapping the rustls error.
        let error = io::Error::other(error);
        assert_eq!(has_retryable_tls_error(&error), expected, "{message}");
    }
}

#[test]
fn untyped_errors_never_enable_fallback() {
    for message in [
        "received fatal alert: ProtocolVersion",
        "peer is incompatible: Tls12NotOfferedOrEnabled",
        "bad protocol version",
        "connection refused",
        "connection reset",
        "operation timed out",
        "407 Proxy Authentication Required",
    ] {
        let error = io::Error::other(message);
        assert!(!has_retryable_tls_error(&error), "{message}");
    }
}

#[test]
fn certificate_errors_in_an_error_source_never_enable_fallback() {
    for message in [
        "certificate verification failed",
        "unknown issuer",
        "self-signed chain",
        "hostname mismatch",
    ] {
        let error = io::Error::other(ErrorWithSource {
            message,
            source: rustls::Error::AlertReceived(AlertDescription::HandshakeFailure),
        });

        assert!(!has_retryable_tls_error(&error), "{message}");
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct ErrorWithSource {
    message: &'static str,
    #[source]
    source: rustls::Error,
}

#[test]
fn native_tls_fallback_decisions_are_scoped_to_origin_and_outbound_route() {
    let cache = NativeTlsClientCache::default();
    let destination = reqwest::Url::parse("https://mcp.example.com/first").expect("valid URL");
    let same_origin = reqwest::Url::parse("https://mcp.example.com/second").expect("valid URL");
    let another_host = reqwest::Url::parse("https://another.example.com/first").expect("valid URL");
    let another_port =
        reqwest::Url::parse("https://mcp.example.com:8443/first").expect("valid URL");
    let insecure = reqwest::Url::parse("http://mcp.example.com/first").expect("valid URL");
    let direct = OutboundProxyRoute::Direct;
    let proxy = OutboundProxyRoute::Proxy {
        url: "http://proxy.example.com".to_string(),
        no_proxy: None,
    };

    let client = direct_native_tls_client();
    cache.remember(&destination, &direct, client);

    assert_eq!(
        [
            cache.requires_native_tls(&destination, &direct),
            cache.requires_native_tls(&same_origin, &direct),
            cache.requires_native_tls(&another_host, &direct),
            cache.requires_native_tls(&another_port, &direct),
            cache.requires_native_tls(&destination, &proxy),
            cache.requires_native_tls(&insecure, &direct),
        ],
        [true, true, false, false, false, false]
    );
}

#[test]
fn cached_native_tls_clients_are_reused_for_the_same_outbound_route() {
    let cache = NativeTlsClientCache::default();
    let first_destination =
        reqwest::Url::parse("https://first.example.com").expect("valid first URL");
    let second_destination =
        reqwest::Url::parse("https://second.example.com").expect("valid second URL");
    let direct = OutboundProxyRoute::Direct;
    let client = direct_native_tls_client();

    cache.remember(&first_destination, &direct, client.clone());
    cache.remember(&second_destination, &direct, client);

    assert_eq!(
        (
            cache.requires_native_tls(&first_destination, &direct),
            cache.requires_native_tls(&second_destination, &direct),
            cache.client_for_route(&direct).is_some(),
            cache
                .state
                .lock()
                .expect("native TLS client cache lock")
                .clients
                .len(),
        ),
        (true, true, true, 1)
    );
}

#[test]
fn cached_native_tls_destinations_remain_bounded_while_sharing_a_route_client() {
    let cache = NativeTlsClientCache::default();
    let client = direct_native_tls_client();

    for index in 0..=MAX_CACHED_NATIVE_TLS_DESTINATIONS {
        let destination =
            reqwest::Url::parse(&format!("https://mcp-{index}.example.com")).expect("valid URL");
        cache.remember(&destination, &OutboundProxyRoute::Direct, client.clone());
    }

    let state = cache.state.lock().expect("native TLS client cache lock");
    assert_eq!(
        (state.destinations.len(), state.clients.len()),
        (MAX_CACHED_NATIVE_TLS_DESTINATIONS, 1)
    );
}

#[test]
fn evicting_a_destination_removes_its_unshared_route_client() {
    let cache = NativeTlsClientCache::default();
    let client = direct_native_tls_client();

    for index in 0..=MAX_CACHED_NATIVE_TLS_DESTINATIONS {
        let destination =
            reqwest::Url::parse(&format!("https://mcp-{index}.example.com")).expect("valid URL");
        let route = OutboundProxyRoute::Proxy {
            url: format!("http://proxy-{index}.example.com"),
            no_proxy: None,
        };
        cache.remember(&destination, &route, client.clone());
    }

    let state = cache.state.lock().expect("native TLS client cache lock");
    assert_eq!(
        (
            state.destinations.len(),
            state.clients.len(),
            state
                .destinations
                .iter()
                .all(|destination| state.clients.contains_key(&destination.route)),
        ),
        (
            MAX_CACHED_NATIVE_TLS_DESTINATIONS,
            MAX_CACHED_NATIVE_TLS_DESTINATIONS,
            true,
        )
    );
}

fn direct_native_tls_client() -> crate::client::TransportClient {
    HttpClientBuilder::new()
        .with_native_tls()
        .build_for_resolved_route(
            &crate::HttpClientFactory::new(crate::OutboundProxyPolicy::ReqwestDefault),
            crate::ClientRouteClass::Api,
            &OutboundProxyRoute::Direct,
        )
        .expect("native TLS client should build without proxy autodiscovery")
}
