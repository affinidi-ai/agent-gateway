use crate::bdd_support::config::a2a_proxy::A2aProxyFixture;
use crate::bdd_support::config::mcp_proxy::McpProxyFixture;
use crate::bdd_support::config::single_surface_fixture::{
    McpToolPolicyFixture, ResponseAuthFixture, SurfaceTargetAuthConfig, SurfaceTargetAuthProviderConfig,
};

#[derive(Debug, Clone)]
pub enum SourceAuthSpec {
    ApiKey { header_name: String, secret_id: String, valid_key: String },
}

pub type TargetAuthSpec = SurfaceTargetAuthConfig;

pub type McpToolPolicySpec = McpToolPolicyFixture;

pub type McpProxySpec = McpProxyFixture;

pub type A2aProxySpec = A2aProxyFixture;

#[derive(Debug, Clone)]
pub struct SurfaceSpec {
    pub surface_id: String,
    pub route: String,
    pub protocol: String,
    /// Target endpoint: a mock URL, `fabric://{gw}/{surface}`, or
    /// `proxy://{id}`. May be rewritten post-federation.
    pub target_endpoint: String,
    pub target_auth: Option<TargetAuthSpec>,
    /// Target Authentication with a credential provider's token. The harness serves the
    /// provider's token endpoint and sets `token_endpoint` before the gateway starts; one
    /// surface per gateway may use it.
    pub target_auth_provider: Option<SurfaceTargetAuthProviderConfig>,
    /// The surface's `target.response_auth` by API key, and the secret it names.
    pub response_auth: Option<ResponseAuthFixture>,
    pub source_auth: Option<SourceAuthSpec>,
    /// The Access Point authenticates callers by a JWT the shared BDD key
    /// signs for this audience.
    pub caller_jwt_audience: Option<String>,
    pub inbound_policy_rego: Option<String>,
    /// Surface-level request policy (`target.policy`) written into the config at boot.
    pub target_policy_rego: Option<String>,
    pub transit_policy_rego: Option<String>,
    /// Surface-level managed identity derived from the managed agent's
    /// `agent-identity/v1` payload; Transit Points inherit it and mint a VP.
    pub managed_identity: bool,
    /// Managed identity fixed to this DID, in the surface's protected
    /// identity slot.
    pub fixed_managed_identity: Option<String>,
    /// The inbound identity is derived from the API key the caller presents.
    pub inbound_identity_from_api_key: bool,
    pub mcp_tool_policy: Option<McpToolPolicySpec>,
    pub mcp_proxy: Option<McpProxySpec>,
    /// The `a2a-proxy://` Target's proxy, whose Direct Line backend the harness serves and
    /// sets as `base_url` before the gateway starts.
    pub a2a_proxy: Option<A2aProxySpec>,
    /// The target is a real upstream serving one path, not a harness mock.
    pub external_target: bool,
    pub transit_points: Vec<TransitPointSpec>,
    /// Credential provider whose delegated credentials the Access Point
    /// obtains with modern consent. Callers then present MCP access tokens.
    pub delegated_credentials: Option<String>,
    /// Store no `access_point.public`, as a legacy surface does.
    pub legacy_access_point: bool,
    /// The stored `access_point.public`; `None` stores what the admin API writes.
    pub access_point_public: Option<bool>,
    /// The Access Point's configured agent card location on the Target's origin.
    pub agent_card_path: Option<String>,
    /// The Target's base path on the harness mock's origin, such as `/base`.
    pub target_base_path: Option<String>,
    /// An API key credential provider a service-level delegated credential
    /// binding sends to the Target in a header.
    pub service_credential: Option<ServiceCredentialSpec>,
}

#[derive(Debug, Clone)]
pub struct ServiceCredentialSpec {
    pub provider_id: String,
    pub header_name: String,
}

#[derive(Debug, Clone)]
pub struct TransitPointSpec {
    pub alias: String,
    pub protocol: String,
    pub target_endpoint: String,
    pub header_metadata_mapping: TransitPointHeaderMetadataMappingSpec,
    pub managed_identity_fields: Option<Vec<String>>,
    /// The Transit Point takes the managed agent's DID from the API key its caller presented.
    pub identity_from_caller_api_key: bool,
    /// The Transit Point requires the transit token its gateway gave the managed
    /// agent; otherwise it is open to any caller unless it has `source_auth`.
    pub require_transit_token: bool,
    /// The Transit Point's own caller authentication.
    pub source_auth: Option<SourceAuthSpec>,
    /// The caller claims its Workload Binding binds from the transit token.
    pub bound_caller_claims: Vec<String>,
}

impl TransitPointSpec {
    pub fn new(
        alias: impl Into<String>,
        protocol: impl Into<String>,
        target_endpoint: impl Into<String>,
    ) -> Self {
        Self {
            alias: alias.into(),
            protocol: protocol.into(),
            target_endpoint: target_endpoint.into(),
            header_metadata_mapping: Default::default(),
            managed_identity_fields: None,
            identity_from_caller_api_key: false,
            require_transit_token: false,
            source_auth: None,
            bound_caller_claims: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransitPointHeaderMetadataMappingSpec {
    pub headers: Vec<TransitPointHeaderMetadataMappingRowSpec>,
    pub strip_mapped_headers: bool,
}

impl Default for TransitPointHeaderMetadataMappingSpec {
    fn default() -> Self {
        Self {
            headers: Vec::new(),
            strip_mapped_headers: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransitPointHeaderMetadataMappingRowSpec {
    pub header: String,
    pub field: String,
}

impl SurfaceSpec {
    pub fn new(
        surface_id: &str,
        route: &str,
        protocol: &str,
        target_endpoint: &str,
    ) -> Self {
        Self {
            surface_id: surface_id.to_string(),
            route: route.to_string(),
            protocol: protocol.to_string(),
            target_endpoint: target_endpoint.to_string(),
            target_auth: None,
            target_auth_provider: None,
            response_auth: None,
            source_auth: None,
            caller_jwt_audience: None,
            inbound_policy_rego: None,
            target_policy_rego: None,
            transit_policy_rego: None,
            managed_identity: false,
            fixed_managed_identity: None,
            inbound_identity_from_api_key: false,
            mcp_tool_policy: None,
            mcp_proxy: None,
            a2a_proxy: None,
            external_target: false,
            transit_points: Vec::new(),
            delegated_credentials: None,
            legacy_access_point: false,
            access_point_public: None,
            agent_card_path: None,
            target_base_path: None,
            service_credential: None,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn surface_spec_captures_route_protocol_and_target() {
        let spec = super::SurfaceSpec::new("orders", "/orders", "mcp", "fabric://gw/orders");

        assert_eq!(spec.surface_id, "orders");
        assert_eq!(spec.route, "/orders");
        assert_eq!(spec.protocol, "mcp");
        assert_eq!(spec.target_endpoint, "fabric://gw/orders");
    }
}
