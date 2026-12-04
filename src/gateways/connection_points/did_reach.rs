//! Whether a mediator can resolve the DIDs this gateway mints.
//!
//! A did:web or did:webvh names the host its DID document is served from, this
//! gateway's DID domain. A mediator fetches that document to authenticate the DID.
//! On a loopback DID domain (`localhost`, `127.0.0.1`) a mediator elsewhere can
//! never fetch it, so such a DID is refused. A did:web on a `localhost` name is
//! refused for every mediator: resolvers fetch it over HTTPS, while the gateway's
//! DID domain names its plain-HTTP listener, which its own did:webvh needs. On a
//! private, link-local, shared or
//! `*.local` DID domain it likely can't either, but a mediator on the same network
//! might, so a new Connection Point only defaults to did:peer there. A did:peer
//! carries its keys inside the DID and needs no fetch.

use axum::{Extension, Json, http::StatusCode, response::IntoResponse};
use serde::Serialize;

use super::types::ConnectionPointDidMethod;
use crate::url_validation::{is_local_did_domain, is_local_url, is_loopback_did_domain, is_loopback_name_did_domain};

/// A did:web or did:webvh on a loopback DID domain, refused because a mediator that
/// is not local can't fetch its document, or a did:web on a `localhost` name, which
/// nothing can fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidMethodUnreachable {
    /// `web` or `webvh`.
    pub did_method: &'static str,
    /// This gateway's DID domain, as configured.
    pub did_host: String,
    /// The `host[:port]` of the hosted mediator's endpoint; `None` for a did:web on a
    /// `localhost` name, which no mediator can resolve.
    pub mediator_host: Option<String>,
}

impl DidMethodUnreachable {
    pub fn message(&self) -> String {
        match &self.mediator_host {
            Some(mediator_host) => format!(
                "This gateway's DIDs are on {}, which the mediator at {} can't reach, so a did:{} can't sign in to it. \
                 Use did:peer, or run the gateway on a public domain.",
                self.did_host, mediator_host, self.did_method
            ),
            None => format!(
                "This gateway's DIDs are on {}, which serves them over plain HTTP, but a did:web is always fetched \
                 over HTTPS, so no mediator or gateway can resolve it. Use did:peer or did:webvh, or run the gateway \
                 on a public domain.",
                self.did_host
            ),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "code": "did_method_unreachable",
            "did_method": self.did_method,
            "did_host": self.did_host,
            "mediator_host": self.mediator_host,
            "message": self.message(),
        })
    }
}

impl IntoResponse for DidMethodUnreachable {
    fn into_response(self) -> axum::response::Response {
        (StatusCode::BAD_REQUEST, Json(self.to_json())).into_response()
    }
}

/// The `host[:port]` of `endpoint`, else the endpoint as given.
fn endpoint_host(endpoint: &str) -> String {
    url::Url::parse(endpoint)
        .ok()
        .and_then(|url| {
            let host = url.host_str()?.to_string();
            Some(match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host,
            })
        })
        .unwrap_or_else(|| endpoint.to_string())
}

/// Refuses a did:web on a `localhost` or `*.localhost` DID domain, which nothing can
/// fetch, and a did:web or did:webvh on a loopback DID domain when any of
/// `mediator_endpoints`, the mediators the new DIDs must sign in to, is not local.
/// Only those cases are certain to fail: a local mediator may fetch a did:webvh, or a
/// did:web on a loopback address served over HTTPS, and on a private DID domain a
/// mediator on the same network may too.
pub fn check_did_method_reach(
    did_method: &ConnectionPointDidMethod,
    did_domain: &str,
    mediator_endpoints: &[&str],
) -> Result<(), DidMethodUnreachable> {
    let did_method = match did_method {
        ConnectionPointDidMethod::Peer => return Ok(()),
        ConnectionPointDidMethod::Web => "web",
        #[cfg(feature = "didwebvh")]
        ConnectionPointDidMethod::Webvh => "webvh",
    };
    if !is_loopback_did_domain(did_domain) {
        return Ok(());
    }
    // A hosted mediator is named first: it rules out did:webvh too.
    if let Some(endpoint) = mediator_endpoints
        .iter()
        .find(|endpoint| !is_local_url(endpoint))
    {
        return Err(DidMethodUnreachable {
            did_method,
            did_host: did_domain.to_string(),
            mediator_host: Some(endpoint_host(endpoint)),
        });
    }
    if did_method == "web" && is_loopback_name_did_domain(did_domain) {
        return Err(DidMethodUnreachable {
            did_method,
            did_host: did_domain.to_string(),
            mediator_host: None,
        });
    }
    Ok(())
}

/// Whether a mediator's HTTP endpoint is on this machine or a private network;
/// `false` when its endpoint can't be resolved.
pub fn mediator_endpoint_is_local(
    mediator_did: &str,
    did_document: Option<&serde_json::Value>,
) -> bool {
    super::handlers::resolve_mediator_endpoint(mediator_did, did_document).is_ok_and(|endpoint| is_local_url(&endpoint))
}

/// The DID methods a new Connection Point can use on this gateway.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DidMethodsResponse {
    /// This gateway's DID domain, which a did:web or did:webvh is served from.
    pub did_host: String,
    /// Whether `did_host` is likely out of a hosted mediator's reach: on this
    /// machine, a private, link-local or shared (`100.64.0.0/10`) network, or an
    /// mDNS `*.local` name.
    pub did_host_is_local: bool,
    /// Whether `did_host` is on this machine only, so a did:web or did:webvh is
    /// refused unless every mediator it signs in to is local.
    pub did_host_is_loopback: bool,
    /// Whether a did:web is refused whatever the mediator: `did_host` is a
    /// `localhost` or `*.localhost` name, served over plain HTTP, and a did:web is
    /// always fetched over HTTPS.
    pub did_web_unresolvable: bool,
    /// The method a new Connection Point should default to: `peer` when
    /// `did_host_is_local`, else `web`.
    pub recommended: &'static str,
}

impl DidMethodsResponse {
    pub fn for_domain(did_domain: &str) -> Self {
        let did_host_is_local = is_local_did_domain(did_domain);
        Self {
            did_host: did_domain.to_string(),
            did_host_is_local,
            did_host_is_loopback: is_loopback_did_domain(did_domain),
            did_web_unresolvable: is_loopback_name_did_domain(did_domain),
            recommended: if did_host_is_local {
                "peer"
            } else {
                "web"
            },
        }
    }
}

/// `GET /v1/connection-points/did-methods`: this gateway's DID domain and the DID
/// method a new Connection Point should default to.
pub async fn get_did_methods(
    Extension(network_config): Extension<std::sync::Arc<crate::config::NetworkConfig>>
) -> Json<DidMethodsResponse> {
    Json(DidMethodsResponse::for_domain(&network_config.did.domain))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTED: &str = "https://mediator.example.com";

    #[test]
    fn a_did_web_on_localhost_is_refused_for_a_hosted_mediator() {
        let refused = check_did_method_reach(&ConnectionPointDidMethod::Web, "localhost:8451", &[HOSTED]).unwrap_err();
        assert_eq!(refused.did_method, "web");
        assert_eq!(refused.did_host, "localhost:8451");
        assert_eq!(
            refused
                .mediator_host
                .as_deref(),
            Some("mediator.example.com")
        );
        assert_eq!(
            refused.message(),
            "This gateway's DIDs are on localhost:8451, which the mediator at \
             mediator.example.com can't reach, so a did:web can't sign in to it. \
             Use did:peer, or run the gateway on a public domain."
        );
    }

    #[cfg(feature = "didwebvh")]
    #[test]
    fn a_did_webvh_on_a_loopback_address_is_refused_when_any_mediator_is_hosted() {
        let refused = check_did_method_reach(
            &ConnectionPointDidMethod::Webvh,
            "127.0.0.1:9000",
            &["http://localhost:7037", "https://mediator.example:8443/mediator/v1"],
        )
        .unwrap_err();
        assert_eq!(refused.did_method, "webvh");
        assert_eq!(
            refused
                .mediator_host
                .as_deref(),
            Some("mediator.example:8443")
        );
    }

    /// A mediator on the same private network may fetch the DID document, so only a
    /// loopback DID domain is refused.
    #[test]
    fn a_did_web_on_a_private_shared_or_mdns_domain_is_never_refused() {
        for did_domain in ["192.168.1.2:9000", "10.0.0.5", "[fd00::1]:443", "100.64.0.1:8451", "gateway.local"] {
            assert!(
                check_did_method_reach(&ConnectionPointDidMethod::Web, did_domain, &[HOSTED]).is_ok(),
                "{did_domain} is not refused"
            );
        }
    }

    #[test]
    fn a_did_peer_is_never_refused() {
        assert!(check_did_method_reach(&ConnectionPointDidMethod::Peer, "localhost:8451", &[HOSTED]).is_ok());
    }

    /// A did:webvh on a `localhost` name is fetched over HTTP from the gateway's HTTP
    /// listener, and a did:web on a loopback address over HTTPS, so a local mediator
    /// may resolve either.
    #[test]
    fn a_local_mediator_can_resolve_a_local_did() {
        let local = ["http://localhost:7037", "http://127.0.0.1:7038"];
        #[cfg(feature = "didwebvh")]
        assert!(check_did_method_reach(&ConnectionPointDidMethod::Webvh, "localhost:8451", &local).is_ok());
        assert!(check_did_method_reach(&ConnectionPointDidMethod::Web, "127.0.0.1:8443", &local).is_ok());
    }

    #[test]
    fn a_did_web_on_a_localhost_name_is_refused_for_every_mediator() {
        for did_domain in ["localhost:8451", "gw.localhost:8451", "LOCALHOST."] {
            let refused =
                check_did_method_reach(&ConnectionPointDidMethod::Web, did_domain, &["http://localhost:7037"])
                    .unwrap_err();
            assert_eq!(refused.mediator_host, None, "{did_domain}");
            assert_eq!(refused.to_json()["mediator_host"], serde_json::Value::Null);
        }
        let refused =
            check_did_method_reach(&ConnectionPointDidMethod::Web, "localhost:8451", &["http://127.0.0.1:7037"])
                .unwrap_err();
        assert_eq!(
            refused.message(),
            "This gateway's DIDs are on localhost:8451, which serves them over plain HTTP, but a did:web is \
             always fetched over HTTPS, so no mediator or gateway can resolve it. Use did:peer or did:webvh, \
             or run the gateway on a public domain."
        );
    }

    #[test]
    fn a_public_did_domain_is_never_refused() {
        assert!(check_did_method_reach(&ConnectionPointDidMethod::Web, "gateway.example.com", &[HOSTED]).is_ok());
    }

    #[tokio::test]
    async fn the_refusal_answers_400_with_its_reason() {
        let refused = check_did_method_reach(&ConnectionPointDidMethod::Web, "localhost:8451", &[HOSTED]).unwrap_err();
        let response = refused.into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "did_method_unreachable");
        assert_eq!(body["did_method"], "web");
        assert_eq!(body["did_host"], "localhost:8451");
        assert_eq!(body["mediator_host"], "mediator.example.com");
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .starts_with("This gateway's DIDs are on localhost:8451")
        );
    }

    #[test]
    fn a_loopback_did_domain_recommends_did_peer() {
        assert_eq!(
            DidMethodsResponse::for_domain("localhost:8451"),
            DidMethodsResponse {
                did_host: "localhost:8451".to_string(),
                did_host_is_local: true,
                did_host_is_loopback: true,
                did_web_unresolvable: true,
                recommended: "peer",
            }
        );
    }

    /// A loopback address is fetched over HTTPS, so a did:web there can still resolve.
    #[test]
    fn a_loopback_address_leaves_did_web_resolvable() {
        let response = DidMethodsResponse::for_domain("127.0.0.1:8443");
        assert!(response.did_host_is_loopback);
        assert!(!response.did_web_unresolvable);
    }

    #[test]
    fn a_private_did_domain_recommends_did_peer_without_being_loopback() {
        for did_domain in ["192.168.1.2:9000", "100.64.0.1", "gateway.local"] {
            assert_eq!(
                DidMethodsResponse::for_domain(did_domain),
                DidMethodsResponse {
                    did_host: did_domain.to_string(),
                    did_host_is_local: true,
                    did_host_is_loopback: false,
                    did_web_unresolvable: false,
                    recommended: "peer",
                }
            );
        }
    }

    #[test]
    fn a_public_did_domain_recommends_did_web() {
        assert_eq!(
            DidMethodsResponse::for_domain("gateway.example.com"),
            DidMethodsResponse {
                did_host: "gateway.example.com".to_string(),
                did_host_is_local: false,
                did_host_is_loopback: false,
                did_web_unresolvable: false,
                recommended: "web",
            }
        );
    }

    #[test]
    fn the_did_methods_response_has_exactly_its_five_fields() {
        assert_eq!(
            serde_json::to_value(DidMethodsResponse::for_domain("localhost:8451")).unwrap(),
            serde_json::json!({
                "did_host": "localhost:8451",
                "did_host_is_local": true,
                "did_host_is_loopback": true,
                "did_web_unresolvable": true,
                "recommended": "peer",
            })
        );
    }

    #[test]
    fn a_mediator_endpoint_is_local_by_its_resolved_host() {
        let local = serde_json::json!({
            "service": [{"serviceEndpoint": [{"uri": "http://localhost:7037/mediator/v1"}]}],
        });
        assert!(mediator_endpoint_is_local("did:web:localhost%3A7037", Some(&local)));
        assert!(mediator_endpoint_is_local("did:web:localhost%3A7037", None));
        assert!(!mediator_endpoint_is_local("did:web:mediator.example", None));
        assert!(!mediator_endpoint_is_local("did:peer:2.unresolvable", None));
    }

    #[test]
    fn an_object_service_endpoint_decides_a_mediators_locality() {
        let local = serde_json::json!({
            "service": [{"serviceEndpoint": {"uri": "http://127.0.0.1:7037"}}],
        });
        let hosted = serde_json::json!({
            "service": [{"serviceEndpoint": {"uri": "https://mediator.example"}}],
        });
        assert!(mediator_endpoint_is_local("did:web:mediator.example", Some(&local)));
        assert!(!mediator_endpoint_is_local("did:web:localhost%3A7037", Some(&hosted)));
    }
}
