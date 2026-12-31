use std::collections::HashMap;

use crate::bdd_support::config::config_tree::PolicyDefinitionFixture;

/// The id the single-surface fixture stores its surface under.
pub const SEEDED_SURFACE_ID: &str = "bdd-surface";

/// The public https origin a surface's protected resource is published under.
pub const PROTECTED_RESOURCE_PUBLIC_ORIGIN: &str = "https://gateway.bdd.example";

/// RFC 9728 discovery settings of the surface's caller authentication.
#[derive(Debug, Clone)]
pub struct ProtectedResourceFixture {
    pub authorization_server: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SurfaceConfigBuilder {
    pub protocol: String,
    pub route: String,
    pub surface_name: Option<String>,
    pub registered_routes: Vec<String>,
    pub seed_surface: bool,
    pub source_auth: Option<SurfaceSourceAuthConfig>,
    /// Source authentication methods after `source_auth`, in order.
    pub additional_source_auth: Vec<SurfaceSourceAuthConfig>,
    pub alternate_variant_source_auth: Option<SurfaceSourceAuthConfig>,
    pub alternate_variant_target_timeout_secs: Option<u64>,
    pub alternate_variant_complete_mode: bool,
    pub managed_identity: bool,
    pub managed_identity_strip_raw: bool,
    pub mcp_inbound_identity: bool,
    pub mcp_inbound_identity_strip_raw: bool,
    /// The inbound identity is the `sub` claim of the caller's JWT (`from_jwt_claim`).
    pub jwt_claim_inbound_identity: bool,
    /// The inbound identity is the DID of the API key the caller presents
    /// (`from_api_key`), presented to the Target in an identity presentation.
    pub api_key_inbound_identity: bool,
    /// The Access Point maps this caller header into the identity binding
    /// extension's `verifiablePresentation`.
    pub identity_binding_header: Option<String>,
    pub target_auth: Option<SurfaceTargetAuthConfig>,
    pub target_auth_provider: Option<SurfaceTargetAuthProviderConfig>,
    pub mcp_tool_policy: Option<McpToolPolicyFixture>,
    pub mcp_tool_gating: Option<serde_json::Value>,
    pub mcp_tool_gating_condition_policy: Option<RequestPolicyFixture>,
    pub mcp_wildcard_tool_policy: Option<McpWildcardToolPolicyFixture>,
    pub request_policy: Option<RequestPolicyFixture>,
    pub response_policy: Option<RequestPolicyFixture>,
    /// The Access Point's own (inbound) policy, evaluated before the request policy.
    pub inbound_policy: Option<RequestPolicyFixture>,
    /// The inline Rego of the gateway-level policy the gateway starts with.
    pub gateway_policy: Option<String>,
    pub alternate_variant_inbound_policy: Option<VariantInboundPolicyFixture>,
    pub alternate_variant_target_policy: Option<VariantTargetPolicyFixture>,
    pub custom_response_headers: HashMap<String, String>,
    pub override_target_url: Option<String>,
    /// The path the Target endpoint, or the MCP proxy base URL, adds to the target's address.
    pub target_base_path: Option<String>,
    pub mcp_proxy_target: Option<McpProxyTargetFixture>,
    /// Aliases of surface variants that take every setting from the base surface.
    pub inheriting_variant_aliases: Vec<String>,
    pub a2a_proxy_target: Option<A2aProxyTargetFixture>,
    /// The gateway runs without `AG_ALLOW_LOCAL_A2A_PROXY`, so the A2A proxy's loopback Target
    /// service is a host outside the Direct Line service, as a proxy stored before the host rule
    /// can be.
    pub a2a_proxy_without_local_dial: bool,
    pub custom_metadata: Option<SurfaceCustomMetadataConfig>,
    pub credential_delegation: Option<SurfaceCredentialDelegationConfig>,
    pub oauth_provider_base_url: Option<String>,
    pub oauth_callback_base_url: Option<String>,
    /// The RFC 9207 `iss` the surface's OAuth provider records as its authorization server's.
    pub oauth_authorization_response_issuer: Option<String>,
    /// The seconds the surface's OAuth provider lets a consent be used.
    pub oauth_max_consent_age_secs: Option<u64>,
    /// How the surface's OAuth provider authenticates its client at the token endpoint.
    pub oauth_client_authentication: Option<TargetAuthClientAuthentication>,
    /// OAuth providers the gateway has besides the surface's own, by provider id.
    pub additional_oauth_providers: Vec<String>,
    /// Credential providers stored exactly as given, as a record an older gateway wrote.
    pub stored_credential_providers: Vec<crate::bdd_support::config::config_tree::CredentialProviderFixture>,
    /// The surface's OAuth provider is stored as the admin API now creates one: with a
    /// record id of its own, which its callback path ends in, instead of its provider id.
    pub oauth_callback_path_ends_in_record_id: bool,
    /// The callers' identity provider runs, and the gateway has an identity hash pepper.
    pub identity_provider: bool,
    /// The authorization and token endpoints of the callers' identity provider, once it runs.
    pub identity_provider_endpoints: Option<IdentityProviderEndpoints>,
    /// The surface's OAuth provider has its caller sign in at the identity provider first.
    pub consent_confirmation: bool,
    /// That provider refuses a consent link to a caller it cannot confirm.
    pub consent_confirmation_required: bool,
    /// The gateway runs without an identity hash pepper, even with the callers' identity provider.
    pub identity_hash_pepper_unset: bool,
    pub mcp_identity_payload_schema: Option<serde_json::Value>,
    pub required_mcp_identity_field: Option<String>,
    pub constrained_mcp_identity_field: Option<String>,
    pub agent_card_path: Option<String>,
    pub transit_points: Vec<SurfaceTransitPointConfig>,
    /// The surface sets `transit.source_auth`, as one stored before the admin
    /// API refused it does.
    pub transit_source_auth: bool,
    /// How long the surface's transit tokens live, in seconds.
    pub transit_token_lifetime_secs: Option<u64>,
    /// The appliance's `transit_token_max_lifetime_secs` in `gateway.json`.
    pub transit_token_max_lifetime_secs: Option<u64>,
    /// `gateway.json` limits each client address to this many DID Auth challenge requests, and as
    /// many answers, a minute, and trusts a loopback proxy to report the client's address.
    pub didauth_requests_per_minute: Option<u32>,
    /// `sts.id_jag_max_lifetime_secs` in `gateway.json`: the longest remaining lifetime an
    /// ID-JAG presented for redemption may have.
    pub sts_id_jag_max_lifetime_secs: Option<u64>,
    /// `sts.mcp_issuer` in `gateway.json`, with the inbound listener published at
    /// [`PROTECTED_RESOURCE_PUBLIC_ORIGIN`], the https origin the issuer must use.
    pub mcp_issuer: bool,
    pub didwebvh_identity: Option<DidWebVhIdentityFixture>,
    pub caller_trust_check_list: Vec<serde_json::Value>,
    pub trust_recorder_entries: Vec<serde_json::Value>,
    pub transit_shared_policy: Option<RequestPolicyFixture>,
    pub mcp_http: Option<serde_json::Value>,
    pub browser_origins: Vec<String>,
    /// The `network.cors` origins `gateway.json` lists.
    pub network_cors: Vec<String>,
    pub protected_resource: Option<ProtectedResourceFixture>,
    /// The outbound listener is also published at [`PROTECTED_RESOURCE_PUBLIC_ORIGIN`], the
    /// https origin a Transit Point's `mcp_http.authorization` resource must use.
    pub outbound_public_origin: bool,
    /// The outbound listener serves https and asks each caller for a client certificate.
    pub outbound_client_certificates: Option<OutboundClientCertificatesFixture>,
    pub a2a_settings: Option<serde_json::Value>,
    /// The stored `access_point.public`; `None` stores what the admin API
    /// writes (see [`AccessPointFixture::public`](crate::bdd_support::config::agent_surface::AccessPointFixture)).
    pub access_point_public: Option<bool>,
    /// Store no `access_point.public`, as a legacy surface does.
    pub legacy_access_point: bool,
    /// The stored `target.networking.mirror.endpoint`, mirroring every request and waiting for the copy.
    pub mirror_endpoint: Option<String>,
    /// The stored `target.networking.retry`.
    pub target_retry: Option<serde_json::Value>,
    /// Requests the Access Point admits per minute.
    pub rate_limit_per_minute: Option<u32>,
    /// The gateway starts with the VP Audit Log keeping every audit event.
    pub audit_log_keeps_every_event: bool,
    /// System feature flags the gateway starts with turned on.
    pub feature_flags_on: Vec<String>,
    /// The gateway logs at info level, which shows its `audit` target events and its
    /// delegation events.
    pub logs_at_info: bool,
    /// The gateway's `did.signing_key_algorithm`; the harness pins `ed25519` when absent.
    pub signing_key_algorithm: Option<&'static str>,
    /// The gateway's `did.key_agreement_algorithm`; the gateway's default when absent.
    pub key_agreement_algorithm: Option<&'static str>,
    /// The tenant that owns the surface; appliance-wide when absent.
    pub tenant_id: Option<String>,
    /// The `[credential_policy]` rules the gateway starts with set to `enforce`.
    pub enforced_credential_rules: Vec<String>,
    pub token_request_timeout_secs: Option<u64>,
    /// `[credential_policy] default_max_consent_age_secs`: the time limit on a consent to a
    /// provider that sets none.
    pub default_max_consent_age_secs: Option<u64>,
    /// `[credential_policy] max_consent_age_ceiling_secs`: the time limit no consent reaches past.
    pub max_consent_age_ceiling_secs: Option<u64>,
    /// The gateway logs warnings and keeps its log for the scenario to read.
    pub keeps_gateway_log: bool,
    /// `[logging] delegation_events = false`: the gateway writes no per-call delegation event
    /// to its log.
    pub logs_no_delegation_events: bool,
    /// The delegation vault holds, before the gateway starts, a consent to the surface's OAuth
    /// provider given this many seconds ago, with no end stored.
    pub stored_consent_age_secs: Option<i64>,
    /// The gateway writes its log files to `_storage/logs`, the directory the log routes act on.
    pub writes_log_directory: bool,
    /// The gateway starts with a `[vta]` block that points at a mock trust agent.
    pub control_key_trust_agent: Option<ControlKeyTrustAgentSetup>,
    /// `[vta] control_key_rotation_days` of that block.
    pub control_key_rotation_days: Option<u32>,
    /// `[vta] control_key_algorithm` of that block.
    pub control_key_algorithm: Option<&'static str>,
    /// `[vta] connection_key_switch_timeout_secs`, so a rotation the trust agent refuses rolls back quickly.
    pub connection_key_switch_timeout_secs: Option<u64>,
    /// `[vta] context_did_method = "did_webvh"` with this `context_did_hosting`: `vta_server`
    /// (the trust agent's webvh server `host-1`) or `gateway`.
    pub context_did_webvh_hosting: Option<&'static str>,
    /// The gateway serves a dashboard build from `www/` at `/`, falling back to its
    /// `index.html` for every path no other route takes, as a deployed dashboard does.
    pub serves_dashboard: bool,
    /// Channel, MCP proxy and redirect prefixes `gateway.json` adds to the surface's.
    pub gateway_prefixes: Vec<GatewayPrefixFixture>,
    /// API key records stored before the gateway starts.
    pub stored_api_keys: Vec<StoredApiKeyFixture>,
    /// Further stored surfaces, disabled, by id.
    pub other_stored_surfaces: Vec<String>,
    /// Further stored surfaces, each on its own route and with its own status.
    pub stored_surfaces_on_routes: Vec<StoredSurfaceFixture>,
    /// The key id the seeded surface's protected Identity takes its DID from.
    pub protected_identity_api_key_id: Option<String>,
    /// The seeded surface's identity slot (`inbound` or `protected`) that is `from_mtls`
    /// naming no stored certificate.
    pub unnamed_certificate_identity_slot: Option<String>,
    /// The seeded surface's inbound Identity gives every caller this static DID.
    pub inbound_static_did: Option<String>,
    /// The seeded surface's managed agent has this static DID (`protected` slot).
    pub protected_static_did: Option<String>,
    /// An enabled variant, by alias, whose Transit Points are the surface's but with the one
    /// named taking the managed agent's identity from its caller's API key.
    pub variant_caller_key_transit_point: Option<(String, String)>,
    /// When the API Key Provider's key was created; when the gateway starts if absent.
    pub api_key_provider_key_created_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The gateway starts in Standby mode.
    pub starts_standby: bool,
    /// The Redis URL an integration stored before the gateway starts streams sign-in events to.
    pub sign_in_event_stream: Option<String>,
    /// A second integration streams sign-in events with Agent Watch's record template.
    pub streams_sign_in_records: bool,
    /// Console users sign in with SAML rather than passkeys.
    pub signs_in_with_saml: bool,
    /// Further `saml.json` settings, key to JSON value, written over the SAML fixture's.
    pub saml_settings: serde_json::Map<String, serde_json::Value>,
    /// The SAML identity provider certificate file also holds a certificate of another key, after
    /// the one the identity provider signs with.
    pub saml_idp_cert_file_holds_another: bool,
    /// Console users sign in with OpenID Connect at the provider with this issuer.
    pub signs_in_with_oidc: Option<String>,
    /// Further `oidc.json` settings, key to JSON value, written over the OIDC fixture's.
    pub oidc_settings: serde_json::Map<String, serde_json::Value>,
    /// The appliance limit on human users, when the scenario sets one.
    pub human_user_limit: Option<u64>,
    /// `session_max_lifetime_minutes` in `config.toml`, when the scenario sets one.
    pub session_max_lifetime_minutes: Option<u64>,
    /// The gateway is expected to exit at startup, so the harness waits for it to exit
    /// instead of waiting for it to serve.
    pub refuses_to_start: bool,
    /// `rbac.json` permissions the gateway starts with, feature name to required role,
    /// on top of the defaults.
    pub rbac_permissions: Vec<(String, String)>,
    /// Text written verbatim as `rbac.json` instead of `rbac_permissions`.
    pub rbac_file_text: Option<String>,
    /// The surface's `caller_key`, and the secret it names when that is stored.
    pub caller_key: Option<CallerKeyFixture>,
    /// The surface's `target.response_auth` by API key, and the secret it names.
    pub response_auth: Option<ResponseAuthFixture>,
}

/// A surface's `caller_key`: the secret its keys are derived from, stored with `secret_value`
/// unless that is `None`, and the header they are sent in, the default when `None`.
#[derive(Debug, Clone)]
pub struct CallerKeyFixture {
    pub secret_id: String,
    pub secret_value: Option<String>,
    pub header: Option<String>,
}

/// A surface's Target answers with a key of secret `secret_id`, stored with `secret_value`, in
/// header `header_name`.
#[derive(Debug, Clone)]
pub struct ResponseAuthFixture {
    pub secret_id: String,
    pub secret_value: String,
    pub header_name: String,
}

impl ResponseAuthFixture {
    /// The surface's `target.response_auth`.
    pub fn setting(&self) -> serde_json::Value {
        serde_json::json!({ "api_key": { "header_name": self.header_name, "secret_id": self.secret_id } })
    }
}

/// Where the gateway sends a person to sign in at the callers' identity provider, and
/// exchanges the code it gets back.
#[derive(Debug, Clone)]
pub struct IdentityProviderEndpoints {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
}

/// A prefix the operator adds to `gateway.json`.
#[derive(Debug, Clone)]
pub enum GatewayPrefixFixture {
    Channel(String),
    McpProxy(String),
    Redirect { prefix: String, target: String },
}

/// A surface stored before the gateway starts, on a route of its own that
/// `gateway.json` does not add as a prefix.
#[derive(Debug, Clone)]
pub struct StoredSurfaceFixture {
    pub id: String,
    pub route: String,
    /// `active` or `disabled`.
    pub status: String,
    /// A Transit Point of its own, as `(alias, listen_path)`, copied from the
    /// surface under test's first one and on the same outbound listener.
    pub transit_point: Option<(String, String)>,
    /// The tenant that owns it, or none for an operator's surface.
    pub tenant_id: Option<String>,
}

/// An API key record stored before the gateway starts.
#[derive(Debug, Clone)]
pub struct StoredApiKeyFixture {
    pub owner: String,
    pub key_id: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Whether the gateway can load the owner's key folder.
    pub loads: bool,
}

impl SurfaceConfigBuilder {
    /// The stored id of the credential provider `provider_id`, which is also the last
    /// segment of its callback path.
    pub fn provider_record_id(
        &self,
        provider_id: &str,
    ) -> String {
        let own = self
            .credential_delegation
            .as_ref()
            .filter(|delegation| delegation.provider_id == provider_id);
        match own {
            Some(_) if self.oauth_callback_path_ends_in_record_id => format!("0b6e4c2a-{provider_id}-record"),
            Some(delegation) => delegation
                .record_id()
                .to_string(),
            None => provider_id.to_string(),
        }
    }
}

/// The trust agent a gateway is configured against, and where it keeps its control key.
#[derive(Debug, Clone)]
pub struct ControlKeyTrustAgentSetup {
    pub base_url: String,
    pub key_path: std::path::PathBuf,
    pub control_did_method: &'static str,
}

impl Default for SurfaceConfigBuilder {
    fn default() -> Self {
        Self {
            protocol: "a2a".to_string(),
            route: "/smoke".to_string(),
            surface_name: None,
            registered_routes: vec!["/smoke".to_string()],
            seed_surface: true,
            source_auth: None,
            additional_source_auth: Vec::new(),
            alternate_variant_source_auth: None,
            alternate_variant_target_timeout_secs: None,
            alternate_variant_complete_mode: false,
            managed_identity: false,
            managed_identity_strip_raw: false,
            mcp_inbound_identity: false,
            mcp_inbound_identity_strip_raw: false,
            jwt_claim_inbound_identity: false,
            api_key_inbound_identity: false,
            identity_binding_header: None,
            target_auth: None,
            target_auth_provider: None,
            mcp_tool_policy: None,
            mcp_tool_gating: None,
            mcp_tool_gating_condition_policy: None,
            mcp_wildcard_tool_policy: None,
            request_policy: None,
            response_policy: None,
            inbound_policy: None,
            gateway_policy: None,
            alternate_variant_inbound_policy: None,
            alternate_variant_target_policy: None,
            custom_response_headers: HashMap::new(),
            override_target_url: None,
            target_base_path: None,
            mcp_proxy_target: None,
            inheriting_variant_aliases: Vec::new(),
            a2a_proxy_target: None,
            a2a_proxy_without_local_dial: false,
            protected_resource: None,
            outbound_public_origin: false,
            outbound_client_certificates: None,
            custom_metadata: None,
            credential_delegation: None,
            oauth_provider_base_url: None,
            oauth_callback_base_url: None,
            oauth_authorization_response_issuer: None,
            oauth_max_consent_age_secs: None,
            oauth_client_authentication: None,
            additional_oauth_providers: Vec::new(),
            stored_credential_providers: Vec::new(),
            oauth_callback_path_ends_in_record_id: false,
            identity_provider: false,
            identity_provider_endpoints: None,
            consent_confirmation: false,
            consent_confirmation_required: false,
            identity_hash_pepper_unset: false,
            mcp_identity_payload_schema: None,
            required_mcp_identity_field: None,
            constrained_mcp_identity_field: None,
            agent_card_path: None,
            access_point_public: None,
            legacy_access_point: false,
            mirror_endpoint: None,
            target_retry: None,
            transit_points: Vec::new(),
            transit_source_auth: false,
            transit_token_lifetime_secs: None,
            transit_token_max_lifetime_secs: None,
            didauth_requests_per_minute: None,
            sts_id_jag_max_lifetime_secs: None,
            mcp_issuer: false,
            didwebvh_identity: None,
            caller_trust_check_list: Vec::new(),
            trust_recorder_entries: Vec::new(),
            transit_shared_policy: None,
            mcp_http: None,
            browser_origins: Vec::new(),
            network_cors: Vec::new(),
            a2a_settings: None,
            rate_limit_per_minute: None,
            audit_log_keeps_every_event: false,
            feature_flags_on: Vec::new(),
            logs_at_info: false,
            signing_key_algorithm: None,
            key_agreement_algorithm: None,
            tenant_id: None,
            enforced_credential_rules: Vec::new(),
            token_request_timeout_secs: None,
            default_max_consent_age_secs: None,
            max_consent_age_ceiling_secs: None,
            keeps_gateway_log: false,
            logs_no_delegation_events: false,
            stored_consent_age_secs: None,
            writes_log_directory: false,
            control_key_trust_agent: None,
            control_key_rotation_days: None,
            control_key_algorithm: None,
            context_did_webvh_hosting: None,
            connection_key_switch_timeout_secs: None,
            serves_dashboard: false,
            gateway_prefixes: Vec::new(),
            stored_api_keys: Vec::new(),
            other_stored_surfaces: Vec::new(),
            stored_surfaces_on_routes: Vec::new(),
            protected_identity_api_key_id: None,
            unnamed_certificate_identity_slot: None,
            inbound_static_did: None,
            protected_static_did: None,
            variant_caller_key_transit_point: None,
            api_key_provider_key_created_at: None,
            starts_standby: false,
            sign_in_event_stream: None,
            streams_sign_in_records: false,
            signs_in_with_saml: false,
            saml_settings: serde_json::Map::new(),
            saml_idp_cert_file_holds_another: false,
            signs_in_with_oidc: None,
            oidc_settings: serde_json::Map::new(),
            human_user_limit: None,
            session_max_lifetime_minutes: None,
            refuses_to_start: false,
            rbac_permissions: Vec::new(),
            rbac_file_text: None,
            caller_key: None,
            response_auth: None,
        }
    }
}

/// Seed for a did:webvh managed identity that the BDD harness writes to
/// `{base_dir}/identities/didwebvh/{identity_id}.json` before the gateway
/// boots. The runtime reads this file via `FileSystemDidWebVhIdentityStore`
/// and surfaces `agent_dna` (when set) as the `agentDNA` field on the
/// agent card.
#[derive(Debug, Clone)]
pub struct DidWebVhIdentityFixture {
    pub identity_id: uuid::Uuid,
    pub did: String,
    pub agent_dna: Option<String>,
}

impl DidWebVhIdentityFixture {
    pub fn new(did: impl Into<String>) -> Self {
        Self {
            identity_id: uuid::Uuid::new_v4(),
            did: did.into(),
            agent_dna: None,
        }
    }

    pub fn with_agent_dna(
        mut self,
        agent_dna: impl Into<String>,
    ) -> Self {
        self.agent_dna = Some(agent_dna.into());
        self
    }
}

#[derive(Debug, Clone)]
pub struct A2aProxyTargetFixture {
    pub proxy_id: String,
    pub secret_id: String,
    pub secret_value: String,
    pub disabled: bool,
    pub no_answer: bool,
}

impl A2aProxyTargetFixture {
    pub fn new(
        proxy_id: impl Into<String>,
        secret_id: impl Into<String>,
        secret_value: impl Into<String>,
    ) -> Self {
        Self {
            proxy_id: proxy_id.into(),
            secret_id: secret_id.into(),
            secret_value: secret_value.into(),
            disabled: false,
            no_answer: false,
        }
    }

    pub fn with_disabled(mut self) -> Self {
        self.disabled = true;
        self
    }

    pub fn without_reply(mut self) -> Self {
        self.no_answer = true;
        self
    }
}

#[derive(Debug, Clone)]
pub struct McpProxyTargetFixture {
    pub proxy_id: String,
    pub openapi_spec: Option<String>,
    pub disabled: bool,
    /// The proxy's `base_url` names the REST API with `https://` instead of `http://`.
    pub https_base_url: bool,
}

impl McpProxyTargetFixture {
    pub fn new(proxy_id: impl Into<String>) -> Self {
        Self {
            proxy_id: proxy_id.into(),
            openapi_spec: None,
            disabled: false,
            https_base_url: false,
        }
    }

    pub fn with_openapi_spec(
        mut self,
        spec: impl Into<String>,
    ) -> Self {
        self.openapi_spec = Some(spec.into());
        self
    }

    pub fn with_disabled(mut self) -> Self {
        self.disabled = true;
        self
    }
}

#[derive(Debug, Clone)]
pub struct SurfaceTransitPointConfig {
    pub alias: String,
    pub protocol: String,
    pub header_metadata_mapping: TransitPointHeaderMetadataMappingConfig,
    pub managed_identity: Option<TransitPointManagedIdentityConfig>,
    pub trust_check_list: Vec<serde_json::Value>,
    /// The entries of the Transit Point's own `trust_recorder`.
    pub trust_recorder_entries: Vec<serde_json::Value>,
    pub policy: Option<RequestPolicyFixture>,
    pub require_transit_token: bool,
    /// The Transit Point's own `source_auth`.
    pub source_auth: Option<serde_json::Value>,
    /// Serves callers it does not authenticate when it requires no transit
    /// token and has no `source_auth`.
    pub allow_unauthenticated_callers: bool,
    /// The Transit Point's target is this MCP Proxy (`proxy://`), whose REST
    /// API is the Transit Point's destination.
    pub mcp_proxy: Option<McpProxyTargetFixture>,
    /// The surface's delegated credential is this Transit Point's own
    /// `transit_credentials` rather than the surface's `outbound_credentials`.
    pub delegated_credentials: bool,
    /// The Transit Point authenticates its target with the surface's
    /// `target_auth_provider`.
    pub target_auth_provider: bool,
    /// The `fallback` of the Transit Point's `target_auth`.
    pub target_auth_fallback: String,
    /// The Transit Point authenticates its target with a static secret that the gateway does
    /// not hold instead.
    pub target_auth_secret: Option<SurfaceTargetAuthConfig>,
    /// The path the Transit Point's target endpoint adds to its destination's address.
    pub target_base_path: Option<String>,
    /// Requests per minute the Transit Point admits from each caller
    /// (`per_caller_rate_limit`).
    pub per_caller_rate_limit_per_minute: Option<u32>,
    /// The Transit Point presents the surface's managed agent identity to its
    /// destination (`identity_injection.inject_vp`) without an identity of its own.
    pub inject_vp: bool,
    /// The managed agent's identity is the DID of the API key the Transit
    /// Point's caller presented (`from_api_key` with no `api_key_id`).
    pub identity_from_caller_api_key: bool,
    pub managed_identity_schema_invalid: bool,
    /// The managed agent's identity is the DID of this claim of the JWT the
    /// Transit Point's caller presented (`from_jwt_claim`).
    pub identity_from_jwt_claim: Option<String>,
    /// The managed agent's identity is the DID of the client certificate the
    /// Transit Point's caller presented (`from_mtls` with no `certificate_id`).
    pub identity_from_caller_certificate: bool,
    /// The caller claims the Transit Point's Workload Binding carries from the
    /// transit token (`workload_binding.caller_context_fields`); none means no
    /// Workload Binding.
    pub bound_caller_claims: Vec<String>,
    /// The Transit Point binds its managed agent's workload to each request
    /// (`workload_binding.enabled`).
    pub workload_binding: bool,
}

/// The outbound listener serves https with `server_certificate_pem` and asks each caller for a
/// client certificate (`[tls.client_auth] direct`), checked against the CA the certificate store
/// holds as `ca_id`.
#[derive(Debug, Clone)]
pub struct OutboundClientCertificatesFixture {
    pub ca_id: String,
    pub ca_certificate_pem: String,
    pub server_certificate_pem: String,
    pub server_private_key_pem: String,
}

impl SurfaceTransitPointConfig {
    pub fn new(
        alias: impl Into<String>,
        protocol: impl Into<String>,
    ) -> Self {
        Self {
            alias: alias.into(),
            protocol: protocol.into(),
            header_metadata_mapping: Default::default(),
            managed_identity: None,
            trust_check_list: Vec::new(),
            trust_recorder_entries: Vec::new(),
            policy: None,
            require_transit_token: false,
            source_auth: None,
            allow_unauthenticated_callers: true,
            mcp_proxy: None,
            delegated_credentials: false,
            target_auth_provider: false,
            target_auth_fallback: "reject".to_string(),
            target_auth_secret: None,
            target_base_path: None,
            per_caller_rate_limit_per_minute: None,
            inject_vp: false,
            identity_from_caller_api_key: false,
            managed_identity_schema_invalid: false,
            identity_from_jwt_claim: None,
            identity_from_caller_certificate: false,
            bound_caller_claims: Vec::new(),
            workload_binding: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransitPointHeaderMetadataMappingConfig {
    pub headers: Vec<TransitPointHeaderMetadataMappingRow>,
    pub strip_mapped_headers: bool,
}

impl Default for TransitPointHeaderMetadataMappingConfig {
    fn default() -> Self {
        Self {
            headers: Vec::new(),
            strip_mapped_headers: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransitPointHeaderMetadataMappingRow {
    pub header: String,
    pub field: String,
}

#[derive(Debug, Clone)]
pub struct TransitPointManagedIdentityConfig {
    pub fields: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum SurfaceSourceAuthConfig {
    JwtBearer(JwtSourceAuthConfig),
    ApiKey(ApiKeySourceAuthConfig),
    ApiKeyProvider(ApiKeyProviderSourceAuthConfig),
    DidAuth(DidAuthSourceAuthConfig),
}

#[derive(Debug, Clone)]
pub struct DidAuthSourceAuthConfig {
    pub header_name: String,
}

#[derive(Debug, Clone)]
pub struct JwtSourceAuthConfig {
    pub jwks_url: String,
    pub issuer: String,
    pub audiences: Vec<String>,
    /// The claim `audiences` is matched against; `None` stores no
    /// `audience_claim`, which the gateway reads as `aud`.
    pub audience_claim: Option<String>,
    pub forward_header: bool,
}

#[derive(Debug, Clone)]
pub struct ApiKeySourceAuthConfig {
    pub header_name: String,
    pub secret_id: String,
    pub valid_key: String,
}

#[derive(Debug, Clone)]
pub struct ApiKeyProviderSourceAuthConfig {
    pub header_name: String,
    pub agent_id: String,
    pub key_id: String,
    pub client_id: String,
    pub valid_key: String,
}

#[derive(Debug, Clone)]
pub struct SurfaceTargetAuthConfig {
    pub secret_id: String,
    pub header_name: String,
    pub header_format: String,
    pub fallback: String,
    pub secret_value: Option<String>,
}

/// A Target authenticated with a credential provider's token. The harness serves the
/// provider's token endpoint and sets `token_endpoint` before the gateway starts.
#[derive(Debug, Clone)]
pub struct SurfaceTargetAuthProviderConfig {
    pub grant: TargetAuthProviderGrant,
    pub fallback: String,
    pub token_status: u16,
    pub expires_in: u64,
    pub token_endpoint: Option<String>,
    /// The test allowlist admits the http token endpoint's origin for egress only, so the
    /// gateway holds it to the https rule as it would any http token endpoint.
    pub insecure_token_endpoint: bool,
    /// The surface's own Target authenticates with this provider; `false` when only a
    /// Transit Point or a delegated credential binding uses it.
    pub authenticates_surface_target: bool,
    /// A JWT Bearer provider's signing-key secret holds a whole service account JSON key
    /// file whose `private_key_id` names the key, and the provider sets no key id itself.
    pub signing_key_is_service_account_file: bool,
    /// The `jwt_subject` a JWT Bearer provider stores; the grant's `sub` claim.
    pub jwt_subject: Option<String>,
    pub client_authentication: Option<TargetAuthClientAuthentication>,
    /// A JWT Bearer provider stores a client ID and a client secret although it sets no
    /// client authentication.
    pub stores_unused_client_references: bool,
    /// The provider's stored record names no client secret, although its type needs one and
    /// the secrets store holds it.
    pub omits_client_secret_reference: bool,
    /// The gateway's `insecure_token_endpoints` names this provider's token endpoint.
    pub token_endpoint_listed_as_insecure: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetAuthProviderGrant {
    ClientCredentials,
    AuthorizationCode,
    JwtBearer,
}

/// How a credential provider's client identifies itself with its token requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetAuthClientAuthentication {
    ClientIdOnly,
    HttpBasic,
    FormBody,
}

impl TargetAuthClientAuthentication {
    /// The choice a scenario names: "the client ID only", "HTTP Basic" or "the form body".
    pub fn from_wording(wording: &str) -> Self {
        match wording {
            "the client ID only" => Self::ClientIdOnly,
            "HTTP Basic" => Self::HttpBasic,
            "the form body" => Self::FormBody,
            other => panic!(
                "unknown client authentication {other:?}: use \"the client ID only\", \"HTTP Basic\" or \"the form body\""
            ),
        }
    }

    /// The value the admin API takes for `client_authentication`.
    pub fn api_value(self) -> &'static str {
        match self {
            Self::ClientIdOnly => "none",
            Self::HttpBasic => "client_secret_basic",
            Self::FormBody => "client_secret_post",
        }
    }

    fn sends_secret(self) -> bool {
        self != Self::ClientIdOnly
    }
}

impl SurfaceTargetAuthProviderConfig {
    pub fn new(grant: TargetAuthProviderGrant) -> Self {
        Self {
            grant,
            fallback: "reject".to_string(),
            token_status: 200,
            expires_in: 3600,
            token_endpoint: None,
            insecure_token_endpoint: false,
            authenticates_surface_target: true,
            signing_key_is_service_account_file: false,
            jwt_subject: Some("bdd-subject@example.com".to_string()),
            client_authentication: None,
            stores_unused_client_references: false,
            omits_client_secret_reference: false,
            token_endpoint_listed_as_insecure: false,
        }
    }

    pub fn stores_client_id(&self) -> bool {
        self.grant != TargetAuthProviderGrant::JwtBearer
            || self.stores_unused_client_references
            || self
                .client_authentication
                .is_some()
    }

    /// The secrets store holds the client secret: the provider's record names it, or omits
    /// the reference to it.
    pub fn seeds_client_secret(&self) -> bool {
        self.stores_client_secret() || self.omits_client_secret_reference
    }

    pub fn stores_client_secret(&self) -> bool {
        !self.omits_client_secret_reference
            && (self.grant != TargetAuthProviderGrant::JwtBearer
                || self.stores_unused_client_references
                || self
                    .client_authentication
                    .is_some_and(TargetAuthClientAuthentication::sends_secret))
    }
}

#[derive(Debug, Clone)]
pub struct McpToolPolicyFixture {
    pub allowed_tool: String,
    pub policy_definition_id: String,
    pub rego: String,
}

/// A wildcard `*` tool policy entry. When present, the gateway falls back to
/// this policy for any tool call that has no explicit per-tool entry.
#[derive(Debug, Clone)]
pub struct McpWildcardToolPolicyFixture {
    pub policy_definition_id: String,
    pub rego: String,
}

pub type RequestPolicyFixture = PolicyDefinitionFixture;

/// Access-point (inbound) OPA policy applied to a variant override. The
/// harness seeds the policy definition to disk and the variant builder
/// writes `access_point.inbound_policy.policy_definition_id` into the
/// variant override JSON. The runtime evaluates this gate BEFORE the
/// target-side surface policy, so a deny here returns 403 to the caller
/// without ever forwarding upstream.
#[derive(Debug, Clone)]
pub struct VariantInboundPolicyFixture {
    pub policy_definition_id: String,
    pub rego: String,
}

impl VariantInboundPolicyFixture {
    /// A canonical deny-all inbound policy. The access-point inbound OPA
    /// query is `data.surface.policy.allow`, so a `default allow := false`
    /// package blocks every request that hits the variant.
    pub fn deny_all() -> Self {
        Self {
            policy_definition_id: "alternate-variant-inbound-policy".to_string(),
            rego: "package surface.policy\n\ndefault allow := false\n".to_string(),
        }
    }

    /// Denies only callers whose source authentication failed
    /// (`input.source_auth.method == "failed"`), allowing everything else. A
    /// caller-attributable source-auth failure is non-blocking and surfaces to
    /// policy this way; a caller with no source auth configured (method absent)
    /// is still allowed, so this fixture proves the variant *applied* source
    /// auth and the credential was rejected.
    pub fn deny_unverified_source_auth() -> Self {
        Self {
            policy_definition_id: "alternate-variant-inbound-policy".to_string(),
            rego: "package surface.policy\n\ndefault allow := true\n\nallow := false if {\n    input.source_auth.method == \"failed\"\n}\n".to_string(),
        }
    }
}

/// Target OPA policy applied to a variant override. The harness seeds the
/// policy definition to disk and the variant builder writes
/// `target.policy.policy_definition_id` into the variant override JSON.
#[derive(Debug, Clone)]
pub struct VariantTargetPolicyFixture {
    pub policy_definition_id: String,
    pub rego: String,
}

impl VariantTargetPolicyFixture {
    /// A canonical deny-all target policy. The surface OPA query is
    /// `data.surface.policy.allow`, so a `default allow := false` package
    /// blocks every request that hits the variant.
    pub fn deny_all() -> Self {
        Self {
            policy_definition_id: "alternate-variant-target-policy".to_string(),
            rego: "package surface.policy\n\ndefault allow := false\n".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SurfaceCustomMetadataConfig {
    pub key: String,
    pub value: String,
    pub injection_target: String,
}

#[derive(Debug, Clone)]
pub struct SurfaceCredentialDelegationConfig {
    /// The provider's `provider_id` slug, also its name.
    pub provider_id: String,
    /// The provider's record id, when it is not its slug.
    pub record_id: Option<String>,
    /// The tenant that owns the provider; appliance-wide when `None`.
    pub tenant_id: Option<String>,
    pub provider_kind: CredentialProviderKind,
    pub required_tool: Option<String>,
    pub inject_as: DelegatedCredentialInjection,
    pub scopes: Vec<String>,
}

impl SurfaceCredentialDelegationConfig {
    /// The record id the surface binds the provider by.
    pub fn record_id(&self) -> &str {
        self.record_id
            .as_deref()
            .unwrap_or(&self.provider_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialProviderKind {
    OAuth2AuthorizationCode,
    ApiKey {
        secret_id: String,
        secret_value: String,
    },
    /// A provider the gateway has no record of, as after it was deleted.
    Unknown,
    /// The client credentials provider the harness serves as the surface's
    /// `target_auth_provider`, whose fixture and secrets that config writes.
    ClientCredentials,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegatedCredentialInjection {
    BearerHeader,
    CustomHeader { name: String, format: String },
    Meta { field: String },
}

#[cfg(test)]
mod tests {
    #[test]
    fn surface_config_builder_defaults_to_seeded_a2a_smoke_surface() {
        let config = super::SurfaceConfigBuilder::default();

        assert_eq!(config.protocol, "a2a");
        assert_eq!(config.route, "/smoke");
        assert_eq!(config.registered_routes, vec!["/smoke"]);
        assert!(config.seed_surface);
        assert!(
            config
                .alternate_variant_source_auth
                .is_none(),
            "alternate_variant_source_auth defaults to None"
        );
        assert!(
            config
                .agent_card_path
                .is_none(),
            "agent_card_path defaults to None (default well-known path)"
        );
        assert!(
            config
                .alternate_variant_target_timeout_secs
                .is_none()
        );
        assert!(!config.alternate_variant_complete_mode);
        assert!(
            config
                .alternate_variant_inbound_policy
                .is_none()
        );
        assert!(
            config
                .alternate_variant_target_policy
                .is_none()
        );
    }

    #[test]
    fn variant_inbound_policy_fixture_deny_all_blocks_everything() {
        let f = super::VariantInboundPolicyFixture::deny_all();
        assert_eq!(f.policy_definition_id, "alternate-variant-inbound-policy");
        assert!(
            f.rego
                .contains("package surface.policy")
        );
        assert!(
            f.rego
                .contains("default allow := false")
        );
    }

    #[test]
    fn variant_target_policy_fixture_deny_all_blocks_everything() {
        let f = super::VariantTargetPolicyFixture::deny_all();
        assert_eq!(f.policy_definition_id, "alternate-variant-target-policy");
        assert!(
            f.rego
                .contains("package surface.policy")
        );
        assert!(
            f.rego
                .contains("default allow := false")
        );
    }

    #[test]
    fn surface_config_source_auth_fixtures_keep_values() {
        let jwt = super::SurfaceSourceAuthConfig::JwtBearer(super::JwtSourceAuthConfig {
            jwks_url: "https://issuer.example/.well-known/jwks.json".to_string(),
            issuer: "https://issuer.example".to_string(),
            audiences: Vec::new(),
            audience_claim: None,
            forward_header: false,
        });
        let api_key = super::SurfaceSourceAuthConfig::ApiKey(super::ApiKeySourceAuthConfig {
            header_name: "x-api-key".to_string(),
            secret_id: "secret".to_string(),
            valid_key: "valid".to_string(),
        });
        let api_key_provider = super::SurfaceSourceAuthConfig::ApiKeyProvider(super::ApiKeyProviderSourceAuthConfig {
            header_name: "x-api-key".to_string(),
            agent_id: "agent".to_string(),
            key_id: "key".to_string(),
            client_id: "client".to_string(),
            valid_key: "valid".to_string(),
        });

        match jwt {
            super::SurfaceSourceAuthConfig::JwtBearer(config) => {
                assert_eq!(config.jwks_url, "https://issuer.example/.well-known/jwks.json");
                assert_eq!(config.issuer, "https://issuer.example");
            }
            super::SurfaceSourceAuthConfig::ApiKey(_)
            | super::SurfaceSourceAuthConfig::ApiKeyProvider(_)
            | super::SurfaceSourceAuthConfig::DidAuth(_) => {
                panic!("expected JWT Bearer config");
            }
        }
        match api_key {
            super::SurfaceSourceAuthConfig::ApiKey(config) => {
                assert_eq!(config.header_name, "x-api-key");
                assert_eq!(config.secret_id, "secret");
                assert_eq!(config.valid_key, "valid");
            }
            super::SurfaceSourceAuthConfig::JwtBearer(_)
            | super::SurfaceSourceAuthConfig::ApiKeyProvider(_)
            | super::SurfaceSourceAuthConfig::DidAuth(_) => {
                panic!("expected API Key config");
            }
        }
        match api_key_provider {
            super::SurfaceSourceAuthConfig::ApiKeyProvider(config) => {
                assert_eq!(config.header_name, "x-api-key");
                assert_eq!(config.agent_id, "agent");
                assert_eq!(config.key_id, "key");
                assert_eq!(config.client_id, "client");
                assert_eq!(config.valid_key, "valid");
            }
            super::SurfaceSourceAuthConfig::JwtBearer(_)
            | super::SurfaceSourceAuthConfig::ApiKey(_)
            | super::SurfaceSourceAuthConfig::DidAuth(_) => {
                panic!("expected API Key Provider config")
            }
        }
    }
}
