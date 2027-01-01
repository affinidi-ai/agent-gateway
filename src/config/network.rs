//! Network configuration types for defining listeners, routes, and paths

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use url::Url;

/// Network configuration containing all listeners and their routes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// DID configuration
    pub did: DidConfig,

    /// Require human users to accept applicable Terms before product access.
    #[serde(default)]
    pub terms: bool,

    /// Affinidi Well endpoint serving the current Affinidi T&C metadata.
    #[serde(default)]
    pub affinidi_terms_url: Option<Url>,

    /// WebAuthn configuration
    pub webauthn: WebAuthnConfig,

    /// Integration configuration (types and categories with metadata)
    pub integration: crate::config::IntegrationConfig,

    /// x402 facilitator mode configuration (gateway-level control)
    #[serde(default)]
    pub facilitator_mode: Option<crate::config::types::FacilitatorMode>,

    /// Encryption at rest configuration
    #[serde(default)]
    pub encryption: Option<crate::config::EncryptionConfig>,

    /// CORS origins allowed to access the API
    #[serde(default)]
    pub cors: Vec<String>,

    /// List of port listeners to bind
    pub listeners: Vec<Listener>,

    /// Available channel prefixes for proxy routes
    #[serde(default)]
    pub channels: Vec<ChannelPrefix>,

    /// Available MCP proxy prefixes for MCP tool routes.
    /// Authoritative home for MCP-proxy route prefixes (declared in `gateway.json`).
    #[serde(default)]
    pub mcp_proxies: Option<Vec<ChannelPrefix>>,

    /// Route categories available across all listeners
    pub routes: HashMap<String, RouteCategory>,

    /// OAuth callback route prefix (e.g. "/oauth/callback")
    /// Defaults to "/v1/identity/oauth/callback" if not set
    #[serde(default = "default_oauth_callback_route")]
    pub oauth_callback_route: String,

    /// The resource origins permitted, beyond the issuer's own host and its
    /// subdomains, for the credential providers of external consent of each
    /// issuer: an issuer origin, such as `https://accounts.google.com`, maps to
    /// the resource origins its providers may name, such as
    /// `https://www.googleapis.com`. Only this file sets it; no tenant or API
    /// caller can add to it. An entry that is not an `https` origin permits
    /// nothing and is named at startup.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub external_consent_resource_origins: HashMap<String, Vec<String>>,

    /// The only issuers the credential providers of external consent may name,
    /// when set: each issuer identifier, compared exactly, maps to the origins
    /// its authorization, token and revocation endpoints and its `jwks_uri` may
    /// use beyond the issuer's own host, such as
    /// `{"https://accounts.google.com": ["https://oauth2.googleapis.com"]}`.
    /// Unset, any issuer whose metadata the provider matches is permitted. Only
    /// this file sets it; no tenant or API caller can add to it. An entry that
    /// is not a plain `https` issuer or origin permits nothing and is named at
    /// startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_consent_issuers: Option<HashMap<String, Vec<String>>>,

    /// Issuers the credential providers of external consent may name besides
    /// those of `external_consent_issuers`, one pattern per vendor whose
    /// issuer carries the customer's tenant, such as
    /// `https://login.microsoftonline.com/{tenant}/v2.0`. Set, even empty, it
    /// limits issuers as `external_consent_issuers` does. Only this file sets
    /// it; no tenant or API caller can add to it. A pattern that is not valid
    /// matches nothing and is named at startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_consent_issuer_patterns: Option<Vec<IssuerPattern>>,

    /// How many refreshes of a grant by binding the authorization server may
    /// refuse, by an answer other than `invalid_grant`, since the last that
    /// succeeded, before a call whose grant cannot be used answers
    /// `connect_required` rather than `connector_unavailable`. The grant is
    /// kept. From 1 to 20; a value outside is taken as the nearer bound; 3 when
    /// unset.
    #[serde(default = "default_external_consent_refresh_refusals")]
    pub external_consent_refresh_refusals: u32,

    /// Logging overrides (only redaction rules are used from gateway.json;
    /// level/json/log_directory/delegation_events come from config.toml)
    #[serde(default)]
    pub logging: Option<crate::config::LoggingConfig>,

    /// STS (`/oauth2/token`) runtime controls (replay-protection backend, throttle).
    #[serde(default)]
    pub sts: crate::config::types::StsRuntimeConfig,

    /// Per-client-IP limit on each `fabric` CLI login endpoint.
    #[serde(default)]
    pub cli_login_throttle: crate::config::types::LoginThrottleConfig,

    /// Per-client-IP limit on starting a passkey sign-in or registration.
    #[serde(default)]
    pub passkey_login_throttle: crate::config::types::LoginThrottleConfig,

    /// Per-client-IP limit on asking a DID Auth surface for a challenge and on answering one.
    #[serde(default)]
    pub didauth_throttle: crate::config::types::LoginThrottleConfig,

    /// Proxies trusted to report the caller's address for per-client-IP limits.
    #[serde(default)]
    pub client_ip: crate::config::types::ClientIpConfig,

    /// The longest lifetime, in seconds, a surface may set for its transit
    /// tokens (`transit.transit_token_lifetime_secs`), and the longest the
    /// Access Point issues, from 30 to 900; 300 when unset. The shortest, 30,
    /// is fixed. Read and checked once, when the gateway starts
    /// (`BootstrapConfig::pin_transit_token_max_lifetime`); a reload keeps that
    /// value, so a load reads a value that is not a whole number as 300 rather
    /// than failing.
    #[serde(
        default = "default_transit_token_max_lifetime_secs",
        deserialize_with = "deserialize_transit_token_max_lifetime_secs"
    )]
    pub transit_token_max_lifetime_secs: u64,

    /// The delegated payment gate's circuit breaker thresholds.
    #[serde(default)]
    pub payment_gate: crate::config::types::PaymentGateConfig,

    /// How long and how large the delegated payments ledger is kept.
    #[serde(default)]
    pub payment_ledger: crate::config::types::PaymentLedgerConfig,

    /// Where single-use records (redeemed ID-JAGs, processed Fabric envelopes,
    /// admitted agent presentation proofs, voided payment evidence) are kept: this node's disk, or a DynamoDB table
    /// shared by every node. Read at startup.
    #[serde(default, skip_serializing_if = "crate::storage::single_use::SingleUseStoreConfig::is_default")]
    pub single_use_store: crate::storage::single_use::SingleUseStoreConfig,

    /// The limits of the agent presentation replay record on this node. Read
    /// at startup.
    #[serde(default, skip_serializing_if = "crate::identity::ssi::vp_replay::VpReplayLimits::is_default")]
    pub presentation_replay: crate::identity::ssi::vp_replay::VpReplayLimits,

    /// Where the proofs of admitted agent presentations are recorded: the
    /// single-use store (`single_use`, the default) or a DynamoDB table of their
    /// own. Read at startup.
    #[serde(default, skip_serializing_if = "crate::identity::ssi::vp_replay::PresentationReplayStore::is_default")]
    pub presentation_replay_store: crate::identity::ssi::vp_replay::PresentationReplayStore,
}

/// One entry of `external_consent_issuer_patterns`: the issuers of one vendor
/// that differ only by the customer's tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerPattern {
    /// An `https` issuer with one `{tenant}` standing for a whole path segment
    /// or for the leftmost label of its host.
    pub issuer: String,
    /// What may stand for `{tenant}`.
    pub tenant: IssuerTenant,
    /// The origins the endpoints and `jwks_uri` of a matching issuer may use
    /// beyond its own host, as in `external_consent_issuers`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoint_origins: Vec<String>,
    /// The resource origins permitted beyond a matching issuer's own host, as
    /// in `external_consent_resource_origins`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_origins: Vec<String>,
}

/// What may stand for `{tenant}` in an [`IssuerPattern`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IssuerTenant {
    /// A UUID in its canonical 8-4-4-4-12 hex form, in either case.
    Uuid,
    /// A DNS label: 1 to 63 lower-case letters, digits and `-`, neither
    /// starting nor ending with `-`.
    Label,
}

fn default_external_consent_refresh_refusals() -> u32 {
    3
}

fn default_transit_token_max_lifetime_secs() -> u64 {
    crate::config::agent_surface::DEFAULT_TRANSIT_TOKEN_MAX_LIFETIME_SECS
}

fn deserialize_transit_token_max_lifetime_secs<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(serde_json::Value::deserialize(deserializer)?
        .as_u64()
        .unwrap_or_else(default_transit_token_max_lifetime_secs))
}

/// DID configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DidConfig {
    /// Domain used for did:web generation
    pub domain: String,

    /// The algorithm the gateway signs its own tokens, credentials and presentations with
    /// when no trust agent signs for it. It is fixed when the gateway creates its identity:
    /// `mldsa87` mints and publishes an ML-DSA-87 key, `ed25519` or unset does not. Set to the
    /// other algorithm than its identity has, the gateway refuses to start; unset, it signs
    /// with the key its identity was created with. An identity signing with ML-DSA-87 also
    /// gives new `did:web` and `did:webvh` connection points an ML-DSA-87 key for their
    /// DIDComm messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_algorithm: Option<crate::config::vta::ControlKeyAlgorithm>,

    /// The DIDComm key agreement a new `did:web` or `did:webvh` connection point or trust
    /// registry DID publishes. `mlkem1024` adds ML-KEM-1024 and ML-KEM-768 keys beside X25519 and
    /// accepts the hybrid post-quantum envelope; existing DIDs and `did:peer` keep their keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_agreement_algorithm: Option<KeyAgreementAlgorithm>,

    /// Refuse, instead of only alerting on, a classical DIDComm message from a peer that has
    /// sent the hybrid post-quantum envelope before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refuse_didcomm_downgrade: bool,
}

/// The key agreement new DIDComm identities publish.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyAgreementAlgorithm {
    #[default]
    X25519,
    /// X25519 plus ML-KEM-1024 and ML-KEM-768 under the `didcomm/v2;env=pq-hybrid` profile.
    Mlkem1024,
}

/// WebAuthn configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnConfig {
    /// Relying Party ID (typically the domain)
    pub rp_id: String,

    /// External origin URL (for WebAuthn when behind proxy)
    pub external_origin: String,
}

fn default_listener_type_inbound() -> String {
    "inbound".to_string()
}

fn default_oauth_callback_route() -> String {
    "/v1/identity/oauth/callback".to_string()
}

/// A single port listener configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Listener {
    /// Unique identifier for this listener
    pub id: String,

    /// Human-readable name
    pub name: String,

    /// Bind address (typically "0.0.0.0")
    pub bind_address: String,

    /// Port to bind to
    pub port: u16,

    /// Protocol: "http" or "https"
    pub protocol: String,

    /// External URLs that route to this listener (e.g., ngrok URLs)
    pub external_urls: Vec<String>,

    /// Listener direction: `"inbound"` (default) or `"outbound"`.
    /// Existing configs that omit this field default to `"inbound"`.
    #[serde(default = "default_listener_type_inbound")]
    pub listener_type: String,
}

const LISTENER_TYPES: [&str; 2] = ["inbound", "outbound"];

const LISTENER_PROTOCOLS: [&str; 2] = ["http", "https"];

/// The IP address of a listener `bind_address`: an IPv4 or IPv6 address, the
/// IPv6 one optionally in brackets (`[::1]`). Host names are not accepted.
pub(crate) fn parse_bind_address(bind_address: &str) -> Result<std::net::IpAddr, std::net::AddrParseError> {
    match bind_address
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
    {
        Some(inner) => inner
            .parse::<std::net::Ipv6Addr>()
            .map(std::net::IpAddr::V6),
        None => bind_address.parse(),
    }
}

/// A channel prefix configuration for proxy routes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelPrefix {
    /// Unique identifier for this channel prefix
    pub id: String,

    /// Human-readable name (displayed in UI dropdown)
    pub name: String,

    /// Route prefix (e.g., "/agents", "/billing")
    pub prefix: String,
}

/// Type of route handler
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum RouteType {
    /// Proxy requests to backend channels
    Proxy,
    /// Serve the Identity API endpoints
    IdentityApi,
    /// Serve static files from a directory
    Static,
    /// Serve connection point DID documents
    ConnectionPoint,
    /// Redirect to another path
    Redirect,
    /// Serve onboarding endpoints
    Onboarding,
}

impl RouteType {
    /// The name `gateway.json` gives this type.
    pub fn as_str(&self) -> &'static str {
        match self {
            RouteType::Proxy => "proxy",
            RouteType::IdentityApi => "identity_api",
            RouteType::Static => "static",
            RouteType::ConnectionPoint => "connection_point",
            RouteType::Redirect => "redirect",
            RouteType::Onboarding => "onboarding",
        }
    }
}

/// A category of routes (e.g., "channels", "agents", "routes")
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteCategory {
    /// Type of route handler
    #[serde(rename = "type")]
    pub route_type: RouteType,

    /// Prefix for this category (e.g., "/channels")
    pub prefix: String,

    /// For static routes: filesystem path to serve
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,

    /// For redirect routes: target URL to redirect to
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,

    /// For static routes: whether this should be the fallback handler
    #[serde(default)]
    pub fallback: bool,
}

/// Whether two host names are the same, ignoring case and a trailing root dot.
fn same_host_name(
    a: &str,
    b: &str,
) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

impl NetworkConfig {
    /// The route prefixes this configuration registers ahead of the dashboard:
    /// every channel prefix, every MCP proxy prefix, every `proxy` route and
    /// every `redirect` route that has a target. These are what must not shadow
    /// a dashboard page.
    pub fn dashboard_shadowing_prefixes(&self) -> Vec<&str> {
        self.channels
            .iter()
            .chain(
                self.mcp_proxies
                    .iter()
                    .flatten(),
            )
            .map(|channel| channel.prefix.as_str())
            .chain(
                self.routes
                    .values()
                    .filter(|route| match route.route_type {
                        RouteType::Proxy => true,
                        RouteType::Redirect => route.target.is_some(),
                        _ => false,
                    })
                    .map(|route| route.prefix.as_str()),
            )
            .collect()
    }

    /// Load network configuration from a JSON file
    /// `transit_token_max_lifetime_secs` exactly as the file at `path` holds
    /// it, whatever its type, or `None` when the file does not set it.
    pub fn transit_token_max_lifetime_in_file(path: &str) -> anyhow::Result<Option<serde_json::Value>> {
        let mut file: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
        Ok(file
            .get_mut("transit_token_max_lifetime_secs")
            .map(serde_json::Value::take))
    }

    pub fn load_from_file(path: &str) -> anyhow::Result<Self> {
        let contents = std::fs::read_to_string(path)?;
        let mut config: NetworkConfig = serde_json::from_str(&contents)?;
        config.normalize_route_prefixes();
        config.validate_listeners()?;
        config.validate_route_prefixes()?;
        config.validate_terms()?;
        if let Some(profile) = &config.sts.mcp_issuer {
            profile.validate_network(&config)?;
            config
                .sts
                .mcp_replay
                .validate()?;
        }
        Ok(config)
    }

    /// Reject configurations that would race the OS for the same socket or
    /// produce ambiguous id-based lookups. Two listeners on the same
    /// `bind_address:port` can never both bind, and duplicate `id` values
    /// silently shadow each other in routing tables — we surface both at
    /// startup rather than letting the second `bind()` fail mid-boot.
    fn validate_listeners(&self) -> anyhow::Result<()> {
        validate_listener_set(&self.listeners)
    }

    fn validate_terms(&self) -> anyhow::Result<()> {
        if !self.terms {
            return Ok(());
        }
        let url = self
            .affinidi_terms_url
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("affinidi_terms_url is required when terms are enabled"))?;
        validate_affinidi_terms_url(url, cfg!(debug_assertions))
    }

    /// Get all unique ports that should be bound, in listener order. Listeners
    /// sharing a port are served by one listener task, which binds each of
    /// their addresses.
    pub fn get_ports(&self) -> Vec<u16> {
        let mut ports = Vec::new();
        for listener in &self.listeners {
            if !ports.contains(&listener.port) {
                ports.push(listener.port);
            }
        }
        ports
    }

    /// The port of the first inbound listener whose `protocol` is `protocol`
    /// (`http` or `https`), in `listeners` order. The management API,
    /// onboarding, DID documents and delegation vault of that protocol are
    /// served on this port and on no other.
    pub fn management_port(
        &self,
        protocol: &str,
    ) -> Option<u16> {
        self.listeners
            .iter()
            .find(|l| l.listener_type == "inbound" && l.protocol.eq_ignore_ascii_case(protocol))
            .map(|l| l.port)
    }

    /// Get listener by port
    #[allow(dead_code)]
    pub fn get_listener_by_port(
        &self,
        port: u16,
    ) -> Option<&Listener> {
        self.listeners
            .iter()
            .find(|l| l.port == port)
    }

    /// Get all external URLs across all listeners
    pub fn get_all_external_urls(&self) -> Vec<String> {
        self.listeners
            .iter()
            .flat_map(|l| {
                l.external_urls
                    .iter()
                    .cloned()
            })
            .collect()
    }

    /// Get external URLs from inbound listeners only
    pub fn get_inbound_external_urls(&self) -> Vec<String> {
        self.listeners
            .iter()
            .filter(|l| l.listener_type == "inbound")
            .flat_map(|l| {
                l.external_urls
                    .iter()
                    .cloned()
            })
            .collect()
    }

    /// Get external URLs from outbound listeners only
    pub fn get_outbound_external_urls(&self) -> Vec<String> {
        self.listeners
            .iter()
            .filter(|l| l.listener_type == "outbound")
            .flat_map(|l| {
                l.external_urls
                    .iter()
                    .cloned()
            })
            .collect()
    }

    /// Normalize a `localhost` or `*.localhost` DID domain to a reachable inbound
    /// listener on the same host.
    ///
    /// DID domains do not carry a URL scheme, so when such a domain points at a
    /// listener that is not externally reachable we align it with a configured
    /// inbound external URL on that host. Resolvers look a did:webvh on a loopback
    /// name up over plain HTTP ([`crate::url_validation::did_webvh_fetch_scheme`]), so
    /// the HTTP listener is preferred: naming the HTTPS port would send that lookup to
    /// a TLS listener, it would fail, and peers would reject this gateway's issuer
    /// attestation. HTTPS is only a fallback when no inbound HTTP external URL on the
    /// host is configured. Other hosts, loopback addresses included, are left alone.
    pub fn normalize_localhost_did_domain(&mut self) -> Option<(String, String)> {
        let current = self.did.domain.clone();
        let current_url = Url::parse(&format!("http://{}", current)).ok()?;
        let host = current_url
            .host_str()?
            .to_string();
        if !crate::url_validation::is_loopback_host_name(&host) {
            return None;
        }
        let same_host = |url: &Url| {
            url.host_str()
                .is_some_and(|candidate| same_host_name(candidate, &host))
        };

        let replacement = ["http", "https"]
            .into_iter()
            .find_map(|scheme| {
                self.listeners
                    .iter()
                    .filter(|listener| listener.listener_type == "inbound")
                    .flat_map(|listener| listener.external_urls.iter())
                    .filter_map(|external_url| Url::parse(external_url).ok())
                    .find(|url| {
                        url.scheme()
                            .eq_ignore_ascii_case(scheme)
                            && same_host(url)
                    })
                    .map(|url| match url.port() {
                        Some(port) => format!("{host}:{port}"),
                        None => host.clone(),
                    })
            })?;

        if replacement == current {
            return None;
        }

        self.did.domain = replacement.clone();
        Some((current, replacement))
    }

    /// The `https` base URL for callbacks a browser or provider reaches, such as the
    /// credential delegation and OAuth callbacks, which must be HTTPS. It is
    /// `https://{did.domain}`, except on a `localhost` or `*.localhost` DID domain, which
    /// names the HTTP listener there: then it is the inbound HTTPS external URL on that
    /// host, when one is configured.
    pub fn https_base_url(&self) -> String {
        let domain = self
            .did
            .domain
            .trim_end_matches('/');
        let fallback = format!("https://{domain}");
        let Some(host) = Url::parse(&format!("http://{domain}"))
            .ok()
            .and_then(|url| {
                url.host_str()
                    .map(str::to_string)
            })
        else {
            return fallback;
        };
        if !crate::url_validation::is_loopback_host_name(&host) {
            return fallback;
        }
        self.listeners
            .iter()
            .filter(|listener| listener.listener_type == "inbound")
            .flat_map(|listener| listener.external_urls.iter())
            .filter_map(|external_url| Url::parse(external_url).ok())
            .find(|url| {
                url.scheme() == "https"
                    && url
                        .host_str()
                        .is_some_and(|candidate| same_host_name(candidate, &host))
            })
            .map(|url| match url.port() {
                Some(port) => format!("https://{host}:{port}"),
                None => format!("https://{host}"),
            })
            .unwrap_or(fallback)
    }

    /// The DID domain's host when it is an IP address. `didwebvh-rs` refuses a did:webvh
    /// on an IP address under every host policy, so the gateway's own DID can't be
    /// resolved there.
    pub fn did_domain_ip_address(&self) -> Option<String> {
        let domain = self
            .did
            .domain
            .trim_end_matches('/');
        match Url::parse(&format!("http://{domain}"))
            .ok()?
            .host()?
        {
            url::Host::Ipv4(address) => Some(address.to_string()),
            url::Host::Ipv6(address) => Some(address.to_string()),
            url::Host::Domain(_) => None,
        }
    }

    /// The URL other gateways fetch this gateway's did:webvh from, when no inbound
    /// listener's external URL serves it: same scheme and port, and the same host (or
    /// another loopback host). Only checked for a local DID domain (loopback, private,
    /// link-local, shared or `*.local`), where `external_urls` are expected to list the
    /// address; a public domain is often served through a proxy the config doesn't name.
    pub fn unserved_did_lookup(&self) -> Option<Url> {
        let domain = self
            .did
            .domain
            .trim_end_matches('/');
        // An IP address can't hold a did:webvh at all; `did_domain_ip_address` reports it.
        if !crate::url_validation::is_local_did_domain(domain)
            || self
                .did_domain_ip_address()
                .is_some()
        {
            return None;
        }
        let host = Url::parse(&format!("http://{domain}"))
            .ok()?
            .host_str()?
            .to_string();
        let scheme = crate::url_validation::did_webvh_fetch_scheme(&host);
        let lookup = Url::parse(&format!("{scheme}://{domain}/")).ok()?;
        let lookup_is_loopback = crate::url_validation::is_loopback_did_domain(domain);
        let served = self
            .listeners
            .iter()
            .filter(|listener| listener.listener_type == "inbound")
            .flat_map(|listener| listener.external_urls.iter())
            .filter_map(|external_url| Url::parse(external_url).ok())
            .any(|url| {
                url.scheme() == lookup.scheme()
                    && url.port_or_known_default() == lookup.port_or_known_default()
                    && url
                        .host_str()
                        .is_some_and(|candidate| {
                            same_host_name(candidate, &host)
                                || (lookup_is_loopback && crate::url_validation::is_loopback_did_domain(candidate))
                        })
            });
        (!served).then_some(lookup)
    }

    /// Get the ports of every outbound listener. Used to bucket outbound
    /// virtual channels: a VC whose effective `listen_address` resolves to
    /// a non-outbound port gets logged as misconfigured rather than
    /// silently dropped onto an inbound listener that won't serve it.
    pub fn get_outbound_ports(&self) -> Vec<u16> {
        self.listeners
            .iter()
            .filter(|l| l.listener_type == "outbound")
            .map(|l| l.port)
            .collect()
    }

    /// Get all route prefixes from the top-level routes
    #[allow(dead_code)]
    pub fn get_all_route_prefixes(&self) -> Vec<String> {
        self.routes
            .keys()
            .cloned()
            .collect()
    }

    /// Get channel prefixes (for UI dropdown)
    #[allow(dead_code)]
    pub fn get_channel_prefixes(&self) -> Vec<String> {
        self.channels
            .iter()
            .map(|c| c.prefix.clone())
            .collect()
    }

    /// Get channel prefix configurations (for UI dropdown with names)
    pub fn get_channel_prefix_configs(&self) -> &Vec<ChannelPrefix> {
        &self.channels
    }

    /// Map an external URL to its internal port
    pub fn map_url_to_port(
        &self,
        url: &str,
    ) -> Option<u16> {
        self.map_url_to_port_for_type(url, None)
    }

    /// Map an external URL to its internal port, restricted to listeners of
    /// the given type. When `preferred_type` is `None`, any listener match is
    /// returned. When `preferred_type` is `Some`, only listeners whose
    /// `listener_type` equals the preference are considered — never falls back
    /// to a listener of a different type, because callers asking for a
    /// specific kind (e.g. `"outbound"`) would otherwise receive (and later
    /// abort) the inbound listener that happens to share the URL.
    pub fn map_url_to_port_for_type(
        &self,
        url: &str,
        preferred_type: Option<&str>,
    ) -> Option<u16> {
        let normalized_url = url
            .trim_start_matches("https://")
            .trim_start_matches("http://");

        for listener in &self.listeners {
            if let Some(t) = preferred_type
                && listener.listener_type != t
            {
                continue;
            }
            for ext_url in &listener.external_urls {
                let normalized_ext = ext_url
                    .trim_start_matches("https://")
                    .trim_start_matches("http://");

                if normalized_ext == normalized_url || ext_url == url {
                    return Some(listener.port);
                }
            }
        }

        None
    }
}

fn validate_listener_set(listeners: &[Listener]) -> anyhow::Result<()> {
    use std::collections::HashSet;

    let mut ids: HashSet<&str> = HashSet::new();
    for l in listeners {
        if !ids.insert(l.id.as_str()) {
            anyhow::bail!("Invalid network config: duplicate listener id '{}'", l.id);
        }
        if !LISTENER_TYPES.contains(&l.listener_type.as_str()) {
            anyhow::bail!(
                "Invalid network config: listener '{}' listener_type '{}' is not one of {}",
                l.id,
                l.listener_type,
                LISTENER_TYPES.join(", ")
            );
        }
        if !LISTENER_PROTOCOLS
            .iter()
            .any(|protocol| l.protocol.eq_ignore_ascii_case(protocol))
        {
            anyhow::bail!(
                "Invalid network config: listener '{}' protocol '{}' is not one of {}",
                l.id,
                l.protocol,
                LISTENER_PROTOCOLS.join(", ")
            );
        }
    }

    let mut sockets: HashSet<(std::net::IpAddr, u16)> = HashSet::new();
    for l in listeners {
        let Ok(ip) = parse_bind_address(&l.bind_address) else {
            anyhow::bail!(
                "Invalid network config: listener '{}' bind_address '{}' is not an IP address (IPv6 may be \
                 written in brackets; host names are not accepted)",
                l.id,
                l.bind_address
            );
        };
        if !sockets.insert((ip, l.port)) {
            anyhow::bail!(
                "Invalid network config: duplicate listener bind address {}:{} (listener id '{}')",
                l.bind_address,
                l.port,
                l.id
            );
        }
    }

    Ok(())
}

/// Warns about each listener external URL with no host that parses, through
/// which no listener shares `/outbound`, naming it by its listener and
/// position, never its value, which may hold a credential. Listeners change
/// only on a restart, so startup calls this once.
pub(crate) fn warn_about_unparsed_external_urls(listeners: &[Listener]) {
    for l in listeners {
        for (index, _) in l
            .external_urls
            .iter()
            .enumerate()
            .filter(|(_, url)| !Url::parse(url).is_ok_and(|url| url.has_host()))
        {
            tracing::warn!(
                listener = %l.id,
                external_url_index = index,
                "Listener external URL has no host that parses, so no listener shares /outbound through it"
            );
        }
    }
}

/// Warns about each listener external URL on this machine (`localhost`, a
/// `*.localhost` name or a loopback address) whose port or scheme is not its
/// listener's: unless something on the machine forwards it, the URL answers on
/// another port than the listener binds, or speaks the other protocol. Names the URL by its listener and position, never its value, which may
/// hold a credential. Listeners change only on a restart, so startup calls
/// this once.
pub(crate) fn warn_about_loopback_external_url_mismatches(listeners: &[Listener]) {
    for l in listeners {
        for (index, url) in l
            .external_urls
            .iter()
            .enumerate()
            .filter_map(|(index, url)| Url::parse(url).ok().map(|url| (index, url)))
            .filter(|(_, url)| crate::url_validation::is_loopback_url(url))
        {
            let url_port = url.port_or_known_default();
            let scheme_differs = !url
                .scheme()
                .eq_ignore_ascii_case(&l.protocol);
            if url_port == Some(l.port) && !scheme_differs {
                continue;
            }
            tracing::warn!(
                listener = %l.id,
                external_url_index = index,
                external_url_scheme = url.scheme(),
                external_url_port = url_port,
                listener_protocol = %l.protocol,
                listener_port = l.port,
                "Listener external URL on this machine names another port or scheme than its listener; it reaches the listener only through a forward such as a container port mapping"
            );
        }
    }
}

/// Warns once when no inbound listener lists an external URL, since an agent
/// presentation at an Access Point must name an origin of those URLs.
/// Listeners change only on a restart, so startup calls this once.
pub(crate) fn warn_about_missing_inbound_external_urls(listeners: &[Listener]) {
    if listeners
        .iter()
        .filter(|l| l.listener_type == "inbound")
        .all(|l| l.external_urls.is_empty())
    {
        tracing::warn!(
            "No inbound listener lists external_urls, so every agent presentation at an Access Point is refused"
        );
    }
}

#[cfg(test)]
mod listener_validation_tests {
    use super::*;

    fn listener(
        id: &str,
        bind: &str,
        port: u16,
    ) -> Listener {
        Listener {
            id: id.to_string(),
            name: id.to_string(),
            bind_address: bind.to_string(),
            port,
            protocol: "http".to_string(),
            external_urls: vec![],
            listener_type: "inbound".to_string(),
        }
    }

    #[test]
    fn duplicate_port_is_rejected() {
        let err = validate_listener_set(&[listener("a", "0.0.0.0", 8080), listener("b", "0.0.0.0", 8080)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate listener bind address 0.0.0.0:8080"), "got: {err}");
    }

    #[test]
    fn an_external_url_without_a_host_is_named_by_its_position_not_its_value() {
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();
        let mut outbound = listener("outbound-http", "0.0.0.0", 9000);
        outbound.external_urls = vec![
            "https://shared.example.com".into(),
            "https://secret-user:secret-pass@shared.example.com:99999".into(),
            "no-scheme".into(),
        ];

        warn_about_unparsed_external_urls(&[listener("inbound-http", "0.0.0.0", 8080), outbound]);

        let text = logs.text();
        let warnings: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("Listener external URL has no host that parses"))
            .collect();
        assert_eq!(warnings.len(), 2, "{text}");
        assert!(
            warnings
                .iter()
                .all(|line| line.contains("outbound-http")),
            "{text}"
        );
        assert!(warnings[0].contains("external_url_index=1"), "{}", warnings[0]);
        assert!(warnings[1].contains("external_url_index=2"), "{}", warnings[1]);
        assert!(!text.contains("secret-pass"), "a log holds the URL: {text}");
    }

    #[test]
    fn no_inbound_external_urls_warns_once() {
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();
        let mut outbound = listener("outbound-http", "0.0.0.0", 9000);
        outbound.listener_type = "outbound".to_string();
        outbound.external_urls = vec!["https://shared.example.com".into()];

        warn_about_missing_inbound_external_urls(&[listener("inbound-http", "0.0.0.0", 8080), outbound]);

        let text = logs.text();
        let count = text
            .lines()
            .filter(|line| line.contains("No inbound listener lists external_urls"))
            .count();
        assert_eq!(count, 1, "{text}");
    }

    #[test]
    fn an_inbound_external_url_does_not_warn() {
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();
        let mut inbound = listener("inbound-http", "0.0.0.0", 8080);
        inbound.external_urls = vec!["https://gw.example.com".into()];

        warn_about_missing_inbound_external_urls(&[inbound]);

        let text = logs.text();
        assert!(!text.contains("No inbound listener lists external_urls"), "{text}");
    }

    fn network_with(listeners: Vec<Listener>) -> NetworkConfig {
        let mut config: NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": {"domain": "gw.example.com"},
            "webauthn": {"rp_id": "gw.example.com", "external_origin": "https://gw.example.com"},
            "integration": {"types": [], "categories": []},
            "listeners": [],
            "routes": {}
        }))
        .expect("minimal network config");
        config.listeners = listeners;
        config
    }

    #[test]
    fn the_management_port_is_the_first_inbound_listener_of_its_protocol() {
        let mut outbound_https = listener("out", "0.0.0.0", 9443);
        outbound_https.listener_type = "outbound".to_string();
        outbound_https.protocol = "https".to_string();
        let mut first_https = listener("https-a", "0.0.0.0", 8443);
        first_https.protocol = "HTTPS".to_string();
        let mut second_https = listener("https-b", "0.0.0.0", 8444);
        second_https.protocol = "https".to_string();
        let config = network_with(vec![
            outbound_https,
            listener("http-a", "0.0.0.0", 8080),
            first_https,
            listener("http-b", "0.0.0.0", 8081),
            second_https,
        ]);

        assert_eq!(config.management_port("http"), Some(8080));
        assert_eq!(config.management_port("https"), Some(8443));
    }

    #[test]
    fn no_inbound_listener_of_a_protocol_has_no_management_port() {
        let mut outbound_http = listener("out", "0.0.0.0", 9000);
        outbound_http.listener_type = "outbound".to_string();
        let config = network_with(vec![outbound_http]);

        assert_eq!(config.management_port("http"), None);
        assert_eq!(config.management_port("https"), None);
    }

    const LOOPBACK_MISMATCH: &str = "Listener external URL on this machine names another port or scheme";

    #[test]
    fn a_loopback_external_url_on_another_port_or_scheme_warns_by_position() {
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();
        let mut inbound = listener("inbound-http", "0.0.0.0", 8081);
        inbound.external_urls = vec![
            "http://localhost:8081".into(),
            "http://secret-user:secret-pass@localhost:8080".into(),
            "https://127.0.0.1:8081".into(),
            "http://[::1]".into(),
        ];

        warn_about_loopback_external_url_mismatches(&[inbound]);

        let text = logs.text();
        let warnings: Vec<&str> = text
            .lines()
            .filter(|line| line.contains(LOOPBACK_MISMATCH))
            .collect();
        assert_eq!(warnings.len(), 3, "{text}");
        assert!(warnings[0].contains("external_url_index=1"), "{}", warnings[0]);
        assert!(warnings[0].contains("external_url_port=8080"), "{}", warnings[0]);
        assert!(warnings[0].contains("listener_port=8081"), "{}", warnings[0]);
        assert!(warnings[1].contains("external_url_index=2"), "{}", warnings[1]);
        assert!(warnings[1].contains("external_url_scheme=\"https\""), "{}", warnings[1]);
        assert!(warnings[2].contains("external_url_index=3"), "{}", warnings[2]);
        assert!(warnings[2].contains("external_url_port=80"), "{}", warnings[2]);
        assert!(!text.contains("secret-pass"), "a log holds the URL: {text}");
    }

    #[test]
    fn a_matching_loopback_or_a_public_external_url_does_not_warn() {
        let logs = crate::component_tests::helpers::formatted_logs::FormattedLogs::capture();
        let mut https = listener("inbound-https", "0.0.0.0", 8443);
        https.protocol = "HTTPS".to_string();
        https.external_urls = vec![
            "https://localhost:8443".into(),
            "https://gw.example.com".into(),
            "http://gw.example.com:9999".into(),
        ];

        warn_about_loopback_external_url_mismatches(&[https]);

        let text = logs.text();
        assert!(!text.contains(LOOPBACK_MISMATCH), "{text}");
    }

    #[test]
    fn a_protocol_other_than_http_or_https_is_rejected() {
        for protocol in ["tls", "", "htps", "tcp"] {
            let mut l = listener("a", "0.0.0.0", 8080);
            l.protocol = protocol.to_string();
            let err = validate_listener_set(&[l])
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(&format!("listener 'a' protocol '{protocol}' is not one of http, https")),
                "{protocol}: {err}"
            );
        }
        let mut upper = listener("b", "0.0.0.0", 8443);
        upper.protocol = "HTTPS".to_string();
        validate_listener_set(&[listener("a", "0.0.0.0", 8080), upper]).unwrap();
    }

    #[test]
    fn duplicate_id_is_rejected() {
        let err = validate_listener_set(&[listener("same", "0.0.0.0", 8080), listener("same", "0.0.0.0", 9090)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate listener id 'same'"), "got: {err}");
    }

    #[test]
    fn distinct_ports_and_ids_pass() {
        validate_listener_set(&[listener("a", "0.0.0.0", 8080), listener("b", "0.0.0.0", 9090)]).unwrap();
    }

    #[test]
    fn same_port_on_different_bind_addresses_passes() {
        validate_listener_set(&[listener("a", "127.0.0.1", 8080), listener("b", "10.0.0.1", 8080)]).unwrap();
    }

    #[test]
    fn a_bind_address_that_is_not_an_ip_address_is_rejected() {
        for bind in ["localhost", "", "0.0.0.0:8080", "gateway.internal"] {
            let err = validate_listener_set(&[listener("a", bind, 8080)])
                .unwrap_err()
                .to_string();
            assert!(err.contains("is not an IP address"), "{bind}: {err}");
        }
        validate_listener_set(&[listener("a", "::1", 8080), listener("b", "127.0.0.1", 8081)]).unwrap();
    }

    #[test]
    fn a_bracketed_ipv6_bind_address_is_accepted() {
        validate_listener_set(&[listener("a", "[::1]", 8080), listener("b", "[::]", 8081)]).unwrap();
        assert_eq!(parse_bind_address("[::1]"), Ok(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)));
        assert_eq!(parse_bind_address("::1"), Ok(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn a_bracketed_non_ipv6_bind_address_is_rejected() {
        for bind in ["[1.2.3.4]", "[localhost]", "[[::1]]", "[::1", "::1]", "localhost"] {
            let err = validate_listener_set(&[listener("a", bind, 8080)])
                .unwrap_err()
                .to_string();
            assert!(err.contains(&format!("bind_address '{bind}' is not an IP address")), "{bind}: {err}");
            assert!(err.contains("host names are not accepted"), "{bind}: {err}");
        }
    }

    #[test]
    fn the_bracketed_and_bare_forms_of_one_address_are_one_socket() {
        let err = validate_listener_set(&[listener("a", "[::1]", 8080), listener("b", "::1", 8080)])
            .unwrap_err()
            .to_string();
        assert!(err.contains("duplicate listener bind address ::1:8080"), "got: {err}");
    }

    #[test]
    fn an_unknown_listener_type_is_rejected() {
        for listener_type in ["Outbound", "INBOUND", "", "egress"] {
            let mut unknown = listener("a", "0.0.0.0", 8080);
            unknown.listener_type = listener_type.to_string();
            let err = validate_listener_set(&[unknown])
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(&format!("listener 'a' listener_type '{listener_type}' is not one of inbound, outbound")),
                "{listener_type}: {err}"
            );
        }
        let mut outbound = listener("b", "127.0.0.1", 9000);
        outbound.listener_type = "outbound".to_string();
        validate_listener_set(&[listener("a", "0.0.0.0", 8080), outbound]).unwrap();
    }
}

fn validate_affinidi_terms_url(
    url: &Url,
    allow_loopback_http: bool,
) -> anyhow::Result<()> {
    let loopback_http = allow_loopback_http
        && url.scheme() == "http"
        && url
            .host()
            .is_some_and(|host| match host {
                url::Host::Domain(host) => host == "localhost",
                url::Host::Ipv4(address) => address.is_loopback(),
                url::Host::Ipv6(address) => address.is_loopback(),
            });
    if (url.scheme() != "https" && !loopback_http)
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        anyhow::bail!("affinidi_terms_url must be an absolute HTTPS URL without credentials");
    }
    Ok(())
}

#[cfg(test)]
mod url_mapping_tests {
    use super::*;

    fn cfg_with_listeners(listeners_json: serde_json::Value) -> NetworkConfig {
        let cfg = serde_json::json!({
            "did": { "domain": "test.local" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": listeners_json,
            "routes": {},
        });
        serde_json::from_value(cfg).expect("test network config should deserialize")
    }

    #[test]
    fn the_cli_login_throttle_is_off_and_no_client_ip_proxy_is_trusted_by_default() {
        let cfg = cfg_with_listeners(serde_json::json!([]));

        assert!(!cfg.cli_login_throttle.enabled);
        assert_eq!(
            cfg.cli_login_throttle
                .per_ip
                .requests,
            20
        );
        assert!(
            cfg.client_ip
                .trusted_proxies
                .is_empty()
        );
    }

    #[test]
    fn the_didauth_throttle_is_off_by_default_and_reads_its_settings() {
        let defaults = cfg_with_listeners(serde_json::json!([]));
        let mut configured = serde_json::to_value(&defaults).unwrap();
        configured["didauth_throttle"] =
            serde_json::json!({"enabled": true, "per_ip": {"requests": 7, "window_secs": 10}});
        let configured: NetworkConfig = serde_json::from_value(configured).unwrap();

        assert!(
            !defaults
                .didauth_throttle
                .enabled
        );
        assert!(
            configured
                .didauth_throttle
                .enabled
        );
        assert_eq!(
            configured
                .didauth_throttle
                .per_ip
                .requests,
            7
        );
        assert_eq!(
            configured
                .didauth_throttle
                .per_ip
                .window_secs,
            10
        );
    }

    #[test]
    fn the_passkey_login_throttle_is_off_by_default_and_reads_its_settings() {
        let defaults = cfg_with_listeners(serde_json::json!([]));
        let mut configured = serde_json::to_value(&defaults).unwrap();
        configured["passkey_login_throttle"] =
            serde_json::json!({"enabled": true, "per_ip": {"requests": 5, "window_secs": 30}});
        let configured: NetworkConfig = serde_json::from_value(configured).unwrap();

        assert!(
            !defaults
                .passkey_login_throttle
                .enabled
        );
        assert_eq!(
            defaults
                .passkey_login_throttle
                .per_ip
                .requests,
            20
        );
        assert_eq!(
            defaults
                .passkey_login_throttle
                .per_ip
                .window_secs,
            60
        );
        assert!(
            configured
                .passkey_login_throttle
                .enabled
        );
        assert_eq!(
            configured
                .passkey_login_throttle
                .per_ip
                .requests,
            5
        );
        assert_eq!(
            configured
                .passkey_login_throttle
                .per_ip
                .window_secs,
            30
        );
    }

    #[test]
    fn the_payment_gate_breaker_defaults_to_five_failures_and_thirty_seconds_and_reads_its_overrides() {
        let defaults = cfg_with_listeners(serde_json::json!([]));
        assert_eq!(
            defaults
                .payment_gate
                .breaker_failures(),
            5
        );
        assert_eq!(
            defaults
                .payment_gate
                .breaker_open_for(),
            std::time::Duration::from_secs(30)
        );

        let cfg: NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": "test.local" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "routes": {},
            "payment_gate": { "breaker_failures": 3, "breaker_open_secs": 90 },
        }))
        .unwrap();
        assert_eq!(
            cfg.payment_gate
                .breaker_failures(),
            3
        );
        assert_eq!(
            cfg.payment_gate
                .breaker_open_for(),
            std::time::Duration::from_secs(90)
        );

        let clamped = crate::config::types::PaymentGateConfig {
            breaker_failures: Some(0),
            breaker_open_secs: Some(86_400),
        };
        assert_eq!(clamped.breaker_failures(), 1);
        assert_eq!(clamped.breaker_open_for(), std::time::Duration::from_secs(3600));

        let unknown = serde_json::from_value::<crate::config::types::PaymentGateConfig>(
            serde_json::json!({ "breaker_threshold": 3 }),
        );
        assert!(unknown.is_err(), "a misspelt key is refused");
    }

    #[test]
    fn client_ip_trusted_proxies_deserialize_from_gateway_json() {
        let cfg: NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": "test.local" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "routes": {},
            "client_ip": { "trusted_proxies": ["10.0.0.0/8"] },
            "cli_login_throttle": { "enabled": true },
        }))
        .expect("network config with client_ip should deserialize");

        assert_eq!(
            cfg.client_ip.trusted_proxies,
            vec![
                "10.0.0.0/8"
                    .parse::<ipnet::IpNet>()
                    .unwrap()
            ]
        );
        assert!(cfg.cli_login_throttle.enabled);
    }

    #[test]
    fn terms_defaults_to_disabled() {
        assert!(!cfg_with_listeners(serde_json::json!([])).terms);
    }

    #[test]
    fn local_testing_allows_a_loopback_http_metadata_url() {
        let url = Url::parse("http://127.0.0.1:8080/terms").unwrap();

        validate_affinidi_terms_url(&url, true).unwrap();
    }

    #[test]
    fn production_terms_reject_a_loopback_http_metadata_url() {
        let url = Url::parse("http://127.0.0.1:8080/terms").unwrap();

        let error = validate_affinidi_terms_url(&url, false)
            .unwrap_err()
            .to_string();

        assert!(error.contains("absolute HTTPS URL"), "got: {error}");
    }

    #[test]
    fn enabled_terms_require_an_affinidi_metadata_url() {
        let mut config = cfg_with_listeners(serde_json::json!([]));
        config.terms = true;

        let error = config
            .validate_terms()
            .unwrap_err()
            .to_string();

        assert!(error.contains("affinidi_terms_url"), "got: {error}");
    }

    /// Regression: a surface with `outbound_listen_address` matching an
    /// **inbound** listener's URL must NOT map to that inbound port when
    /// the caller asks specifically for an outbound listener. Otherwise
    /// the dynamic outbound-rebuild path will abort the inbound listener
    /// (dashboard + channel proxies go dark after save).
    #[test]
    fn preferred_outbound_does_not_fall_back_to_inbound() {
        let cfg = cfg_with_listeners(serde_json::json!([
            {
                "id": "dashboard",
                "name": "dashboard",
                "bind_address": "0.0.0.0",
                "port": 8443,
                "protocol": "https",
                "external_urls": ["https://gw.example.com"],
                "listener_type": "inbound"
            }
        ]));

        assert_eq!(cfg.map_url_to_port_for_type("https://gw.example.com", Some("outbound")), None);
        assert_eq!(cfg.map_url_to_port_for_type("https://gw.example.com", Some("inbound")), Some(8443));
        assert_eq!(cfg.map_url_to_port("https://gw.example.com"), Some(8443));
    }

    #[test]
    fn preferred_outbound_picks_outbound_when_both_share_url() {
        let cfg = cfg_with_listeners(serde_json::json!([
            {
                "id": "in", "name": "in", "bind_address": "0.0.0.0", "port": 8443,
                "protocol": "https", "external_urls": ["https://gw.example.com"], "listener_type": "inbound"
            },
            {
                "id": "out", "name": "out", "bind_address": "0.0.0.0", "port": 9443,
                "protocol": "https", "external_urls": ["https://gw.example.com"], "listener_type": "outbound"
            }
        ]));

        assert_eq!(cfg.map_url_to_port_for_type("https://gw.example.com", Some("outbound")), Some(9443));
        assert_eq!(cfg.map_url_to_port_for_type("https://gw.example.com", Some("inbound")), Some(8443));
    }

    #[test]
    fn unspecified_preference_returns_any_match() {
        let cfg = cfg_with_listeners(serde_json::json!([
            {
                "id": "out", "name": "out", "bind_address": "0.0.0.0", "port": 9443,
                "protocol": "https", "external_urls": ["https://gw.example.com"], "listener_type": "outbound"
            }
        ]));
        assert_eq!(cfg.map_url_to_port("https://gw.example.com"), Some(9443));
    }

    #[test]
    fn normalize_localhost_did_domain_prefers_http_listener() {
        let mut cfg = cfg_with_listeners(serde_json::json!([
            {
                "id": "http", "name": "http", "bind_address": "0.0.0.0", "port": 8080,
                "protocol": "http", "external_urls": ["http://localhost:8080"], "listener_type": "inbound"
            },
            {
                "id": "https", "name": "https", "bind_address": "0.0.0.0", "port": 8443,
                "protocol": "https", "external_urls": ["https://localhost:8443"], "listener_type": "inbound"
            }
        ]));
        cfg.did.domain = "localhost:8443".to_string();

        let change = cfg.normalize_localhost_did_domain();

        assert_eq!(change, Some(("localhost:8443".to_string(), "localhost:8080".to_string())));
        assert_eq!(cfg.did.domain, "localhost:8080");
    }

    #[test]
    fn normalize_localhost_did_domain_falls_back_to_https_listener() {
        let mut cfg = cfg_with_listeners(serde_json::json!([
            {
                "id": "https", "name": "https", "bind_address": "0.0.0.0", "port": 8443,
                "protocol": "https", "external_urls": ["https://localhost:8443"], "listener_type": "inbound"
            }
        ]));
        cfg.did.domain = "localhost:8080".to_string();

        let change = cfg.normalize_localhost_did_domain();

        assert_eq!(change, Some(("localhost:8080".to_string(), "localhost:8443".to_string())));
        assert_eq!(cfg.did.domain, "localhost:8443");
    }

    /// A second local gateway looks this gateway's DID up at `base_url_for_domain(did.domain)`,
    /// which is `http://` for `localhost`. The domain must name a listener that answers that
    /// scheme on that port, or the lookup fails and pairing ends in "Invalid issuer attestation".
    #[cfg(feature = "didwebvh")]
    #[test]
    fn normalize_localhost_did_domain_names_a_listener_serving_the_lookup_scheme() {
        // The inbound listeners `scripts/_prepare.sh` writes for a local instance with no public URL.
        let mut cfg = cfg_with_listeners(serde_json::json!([
            {
                "id": "http-listener", "name": "http", "bind_address": "0.0.0.0", "port": 8080,
                "protocol": "http", "external_urls": ["http://localhost:8080", "http://localhost:8080"],
                "listener_type": "inbound"
            },
            {
                "id": "https-listener", "name": "https", "bind_address": "0.0.0.0", "port": 8443,
                "protocol": "https", "external_urls": ["http://localhost:8080", "https://localhost:8443"],
                "listener_type": "inbound"
            }
        ]));
        cfg.did.domain = "localhost".to_string();

        cfg.normalize_localhost_did_domain();

        let lookup = Url::parse(&crate::identity::didwebvh::base_url_for_domain(&cfg.did.domain))
            .expect("the lookup URL should parse");
        let served = cfg
            .listeners
            .iter()
            .filter(|listener| listener.listener_type == "inbound")
            .flat_map(|listener| listener.external_urls.iter())
            .filter_map(|url| Url::parse(url).ok())
            .any(|url| {
                url.scheme() == lookup.scheme() && url.port_or_known_default() == lookup.port_or_known_default()
            });
        assert!(served, "no inbound listener serves the DID lookup {lookup}");
    }

    /// `didwebvh-rs` fetches a `*.localhost` name over HTTP too, so it moves to the HTTP
    /// listener on the same name, never to one on another host.
    #[test]
    fn normalize_localhost_did_domain_handles_a_localhost_subdomain() {
        let mut cfg = cfg_with_listeners(serde_json::json!([
            { "id": "http", "name": "http", "bind_address": "0.0.0.0", "port": 8080, "protocol": "http",
              "external_urls": ["http://localhost:8080", "http://gw.localhost:8080"], "listener_type": "inbound" },
            { "id": "https", "name": "https", "bind_address": "0.0.0.0", "port": 8443, "protocol": "https",
              "external_urls": ["https://gw.localhost:8443"], "listener_type": "inbound" }
        ]));
        cfg.did.domain = "gw.localhost:8443".to_string();

        assert_eq!(
            cfg.normalize_localhost_did_domain(),
            Some(("gw.localhost:8443".to_string(), "gw.localhost:8080".to_string()))
        );
        assert!(
            cfg.unserved_did_lookup()
                .is_none()
        );
    }

    /// A loopback address is fetched over HTTPS, so it is not moved to the HTTP listener.
    #[test]
    fn normalize_localhost_did_domain_leaves_a_loopback_address_alone() {
        let mut cfg = cfg_with_listeners(serde_json::json!([
            { "id": "http", "name": "http", "bind_address": "0.0.0.0", "port": 8080, "protocol": "http",
              "external_urls": ["http://127.0.0.1:8080"], "listener_type": "inbound" }
        ]));
        cfg.did.domain = "127.0.0.1:8443".to_string();
        assert_eq!(cfg.normalize_localhost_did_domain(), None);
    }

    /// The fresh local instance `_prepare.sh` writes serves its DID lookup once normalized,
    /// and the domain it used to pick, the HTTPS port, is reported.
    #[test]
    fn unserved_did_lookup_reports_a_localhost_domain_on_the_https_port() {
        let listeners = serde_json::json!([
            { "id": "http-listener", "name": "http", "bind_address": "0.0.0.0", "port": 8080, "protocol": "http",
              "external_urls": ["http://localhost:8080", "http://localhost:8080"], "listener_type": "inbound" },
            { "id": "https-listener", "name": "https", "bind_address": "0.0.0.0", "port": 8443, "protocol": "https",
              "external_urls": ["http://localhost:8080", "https://localhost:8443"], "listener_type": "inbound" }
        ]);
        let mut cfg = cfg_with_listeners(listeners);
        cfg.did.domain = "localhost:8443".to_string();
        assert_eq!(
            cfg.unserved_did_lookup()
                .map(String::from),
            Some("http://localhost:8443/".to_string())
        );

        cfg.normalize_localhost_did_domain();
        assert_eq!(cfg.unserved_did_lookup(), None);
    }

    /// Callbacks must be HTTPS, so on a localhost DID domain, which names the HTTP
    /// listener, they use the HTTPS listener on the same host.
    #[test]
    fn https_base_url_uses_the_https_listener_on_a_localhost_domain() {
        let mut cfg = cfg_with_listeners(serde_json::json!([
            { "id": "http-listener", "name": "http", "bind_address": "0.0.0.0", "port": 8080, "protocol": "http",
              "external_urls": ["http://localhost:8080", "http://localhost:8080"], "listener_type": "inbound" },
            { "id": "https-listener", "name": "https", "bind_address": "0.0.0.0", "port": 8443, "protocol": "https",
              "external_urls": ["http://localhost:8080", "https://localhost:8443"], "listener_type": "inbound" }
        ]));
        cfg.did.domain = "localhost:8080".to_string();
        assert_eq!(cfg.https_base_url(), "https://localhost:8443");

        cfg.did.domain = "gw.example.com".to_string();
        assert_eq!(cfg.https_base_url(), "https://gw.example.com");
    }

    /// With no HTTPS listener on the host it keeps the old `https://{did.domain}`.
    #[test]
    fn https_base_url_falls_back_to_the_did_domain() {
        let mut cfg = cfg_with_listeners(serde_json::json!([
            { "id": "http", "name": "http", "bind_address": "0.0.0.0", "port": 8080, "protocol": "http",
              "external_urls": ["http://localhost:8080"], "listener_type": "inbound" }
        ]));
        cfg.did.domain = "localhost:8080".to_string();
        assert_eq!(cfg.https_base_url(), "https://localhost:8080");
    }

    /// A local host name other than a `localhost` one is fetched over HTTPS.
    #[test]
    fn unserved_did_lookup_needs_https_for_a_local_host_name() {
        let mut cfg = cfg_with_listeners(serde_json::json!([
            { "id": "http", "name": "http", "bind_address": "0.0.0.0", "port": 8080, "protocol": "http",
              "external_urls": ["http://gateway.local:8080"], "listener_type": "inbound" },
            { "id": "https", "name": "https", "bind_address": "0.0.0.0", "port": 8443, "protocol": "https",
              "external_urls": ["https://gateway.local:8443"], "listener_type": "inbound" }
        ]));
        for (domain, unserved) in [
            ("gateway.local:8080", Some("https://gateway.local:8080/")),
            ("gateway.local:8443", None),
            // A public domain is often behind a proxy the config doesn't name: not checked.
            ("gw.example.com", None),
        ] {
            cfg.did.domain = domain.to_string();
            assert_eq!(
                cfg.unserved_did_lookup()
                    .map(String::from)
                    .as_deref(),
                unserved,
                "{domain}"
            );
        }
    }

    /// `didwebvh-rs` refuses a did:webvh on an IP address, so an IP DID domain is
    /// reported as such, not as an unserved lookup.
    #[test]
    fn an_ip_address_did_domain_is_reported() {
        let mut cfg = cfg_with_listeners(serde_json::json!([
            { "id": "http", "name": "http", "bind_address": "0.0.0.0", "port": 8080, "protocol": "http",
              "external_urls": ["http://192.168.1.2:8080"], "listener_type": "inbound" }
        ]));
        for (domain, address) in [
            ("127.0.0.1:8080", Some("127.0.0.1")),
            ("192.168.1.2:8080", Some("192.168.1.2")),
            ("[::1]:8443", Some("::1")),
            ("localhost:8080", None),
            ("gw.example.com", None),
        ] {
            cfg.did.domain = domain.to_string();
            assert_eq!(
                cfg.did_domain_ip_address()
                    .as_deref(),
                address,
                "{domain}"
            );
            if address.is_some() {
                assert_eq!(cfg.unserved_did_lookup(), None, "{domain}");
            }
        }
    }

    #[test]
    fn normalize_localhost_did_domain_noops_for_non_localhost() {
        let mut cfg = cfg_with_listeners(serde_json::json!([
            {
                "id": "http", "name": "http", "bind_address": "0.0.0.0", "port": 8080,
                "protocol": "http", "external_urls": ["http://localhost:8080"], "listener_type": "inbound"
            }
        ]));
        cfg.did.domain = "gateway.example.com".to_string();

        assert_eq!(cfg.normalize_localhost_did_domain(), None);
        assert_eq!(cfg.did.domain, "gateway.example.com");
    }

    #[test]
    fn mcp_proxies_deserialize_from_top_level_field() {
        let cfg: NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": "test.local" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "routes": {},
            "mcp_proxies": [
                { "id": "mcp", "name": "mcp", "prefix": "/mcp" },
                { "id": "tools", "name": "tools", "prefix": "/tools" }
            ],
        }))
        .expect("network config with top-level mcp_proxies should deserialize");

        let prefixes = cfg
            .mcp_proxies
            .expect("mcp_proxies should be present");
        assert_eq!(prefixes.len(), 2);
        assert_eq!(prefixes[0].id, "mcp");
        assert_eq!(prefixes[0].prefix, "/mcp");
        assert_eq!(prefixes[1].id, "tools");
        assert_eq!(prefixes[1].prefix, "/tools");
    }

    #[test]
    fn mcp_proxies_absent_deserializes_to_none() {
        let cfg: NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": "test.local" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "routes": {},
        }))
        .expect("network config without mcp_proxies should deserialize");

        assert!(cfg.mcp_proxies.is_none());
    }

    fn load_with_max_lifetime(max_secs: Option<serde_json::Value>) -> anyhow::Result<NetworkConfig> {
        let mut cfg = serde_json::json!({
            "did": { "domain": "test.local" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "routes": {},
        });
        if let Some(max_secs) = max_secs {
            cfg["transit_token_max_lifetime_secs"] = max_secs;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join("gateway.json");
        std::fs::write(&path, cfg.to_string()).unwrap();
        NetworkConfig::load_from_file(path.to_str().unwrap())
    }

    #[test]
    fn the_longest_transit_token_lifetime_defaults_to_300_seconds_and_gateway_json_may_set_it() {
        assert_eq!(
            load_with_max_lifetime(None)
                .unwrap()
                .transit_token_max_lifetime_secs,
            300
        );
        for max_secs in [30, 600, 900] {
            assert_eq!(
                load_with_max_lifetime(Some(serde_json::json!(max_secs)))
                    .unwrap()
                    .transit_token_max_lifetime_secs,
                max_secs
            );
        }
    }

    /// A load does not judge the longest lifetime: only the startup pin does
    /// (`BootstrapConfig::pin_transit_token_max_lifetime`), so a reload never
    /// fails on it, and reads a value that is not a whole number as 300.
    #[test]
    fn a_load_never_fails_on_the_longest_transit_token_lifetime() {
        for max_secs in [0, 901] {
            assert_eq!(
                load_with_max_lifetime(Some(serde_json::json!(max_secs)))
                    .unwrap()
                    .transit_token_max_lifetime_secs,
                max_secs
            );
        }
        for not_whole in
            [serde_json::json!("ten"), serde_json::json!(-1), serde_json::json!(60.5), serde_json::Value::Null]
        {
            assert_eq!(
                load_with_max_lifetime(Some(not_whole.clone()))
                    .unwrap()
                    .transit_token_max_lifetime_secs,
                300,
                "{not_whole}"
            );
        }
    }

    #[test]
    fn a_route_type_name_is_the_one_gateway_json_uses() {
        for route_type in [
            RouteType::Proxy,
            RouteType::IdentityApi,
            RouteType::Static,
            RouteType::ConnectionPoint,
            RouteType::Redirect,
            RouteType::Onboarding,
        ] {
            assert_eq!(serde_json::to_value(&route_type).unwrap(), route_type.as_str());
        }
    }

    #[test]
    fn dashboard_shadowing_prefixes_are_the_channels_mcp_proxies_and_proxy_and_redirect_routes() {
        let cfg: NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": "test.local" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "channels": [{ "id": "agents", "name": "agents", "prefix": "/agents" }],
            "mcp_proxies": [{ "id": "mcp", "name": "mcp", "prefix": "/mcp" }],
            "routes": {
                "channels": { "type": "proxy", "prefix": "/svc" },
                "legacy": { "type": "redirect", "prefix": "/old", "target": "/new" },
                "api": { "type": "identity_api", "prefix": "/api" },
                "dashboard": { "type": "static", "prefix": "/", "path": "www", "fallback": true }
            },
        }))
        .expect("network config should deserialize");

        let mut prefixes = cfg.dashboard_shadowing_prefixes();
        prefixes.sort_unstable();
        assert_eq!(prefixes, vec!["/agents", "/mcp", "/old", "/svc"]);
    }

    #[test]
    fn a_redirect_route_without_a_target_shadows_nothing() {
        let cfg: NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": "test.local" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "channels": [],
            "routes": {
                "dead": { "type": "redirect", "prefix": "/settings" },
                "live": { "type": "redirect", "prefix": "/policies", "target": "/new" }
            },
        }))
        .expect("network config should deserialize");

        assert_eq!(cfg.dashboard_shadowing_prefixes(), vec!["/policies"]);
    }

    #[test]
    fn dashboard_shadowing_prefixes_without_mcp_proxies_are_the_channels_and_routes() {
        let cfg: NetworkConfig = serde_json::from_value(serde_json::json!({
            "did": { "domain": "test.local" },
            "webauthn": { "rp_id": "localhost", "external_origin": "https://localhost" },
            "integration": { "types": [], "categories": [] },
            "listeners": [],
            "channels": [{ "id": "agents", "name": "agents", "prefix": "/agents" }],
            "routes": {},
        }))
        .expect("network config should deserialize");

        assert_eq!(cfg.dashboard_shadowing_prefixes(), vec!["/agents"]);
    }
}
