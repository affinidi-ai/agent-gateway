//! The integration event catalog: every event the gateway delivers to integrations, the
//! group the dashboard lists it under, and the template variables its delivery fills.

use once_cell::sync::Lazy;
use serde::Serialize;

use crate::audit::catalog::AUDIT_EVENTS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VariableSpec {
    pub name: &'static str,
    pub label: &'static str,
    pub description: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IntegrationEvent {
    pub id: String,
    pub name: String,
    pub description: String,
    pub family: &'static str,
    pub family_label: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_label: Option<&'static str>,
    pub variables: Vec<&'static str>,
}

/// Variables every delivery fills, whatever the event. No trigger supplies them.
pub const COMMON_VARIABLES: &[&str] = &[
    "EVENT_TYPE",
    "EVENT_NAME",
    "EVENT_SUMMARY",
    "EVENT_DATA",
    "EVENT_ID",
    "OCCURRED_AT",
    "TIMESTAMP",
    "APPLIANCE_ID",
];

const fn var(
    name: &'static str,
    label: &'static str,
    description: &'static str,
) -> VariableSpec {
    VariableSpec { name, label, description }
}

const VARIABLES: &[VariableSpec] = &[
    var("EVENT_TYPE", "Event Type", "The event's id, such as gateway.created or audit.policy_decision"),
    var("EVENT_NAME", "Event Name", "The event's display name, such as Gateway Created"),
    var("EVENT_SUMMARY", "Event Summary", "A one-line description of what happened, written for people"),
    var(
        "EVENT_DATA",
        "Event Data",
        "The event's data as JSON. Used as an entire JSON string value (\"data\": \"${EVENT_DATA}\") it is embedded as a JSON object.",
    ),
    var(
        "EVENT_ID",
        "Event ID",
        "The id the gateway gave the event when it was created, the same on every delivery of it. Empty for an audit record stored before records had one",
    ),
    var("OCCURRED_AT", "Occurred At", "RFC 3339 time the event happened, the same on every delivery of it"),
    var(
        "TIMESTAMP",
        "Timestamp (deprecated)",
        "Deprecated: the same value as OCCURRED_AT, the RFC 3339 time the event happened. Use OCCURRED_AT. A webhook or stream delivery carries no top-level timestamp key",
    ),
    var(
        "APPLIANCE_ID",
        "Appliance ID",
        "Appliance ID set in System Settings (e.g. this appliance's id in Agent Watch); empty while none is set",
    ),
    var("OLD_STATE", "Old State", "The resource before the change, as JSON. Empty for a create."),
    var("NEW_STATE", "New State", "The resource after the change, as JSON. Empty for a delete."),
    var("GATEWAY_ID", "Gateway ID", "ID of the gateway"),
    var("GATEWAY_NAME", "Gateway Name", "Name of the gateway"),
    var("GATEWAY_DESCRIPTION", "Gateway Description", "Description of the gateway"),
    var("GATEWAY_DID", "Gateway DID", "DID of the gateway"),
    var("GATEWAY_TYPE", "Gateway Type", "Type of the gateway"),
    var("GATEWAY_ROLE", "Gateway Role", "What a remote gateway is used for: Peer or Payment"),
    var("GATEWAY_STATUS", "Gateway Status", "Status of the gateway after the event"),
    var("GATEWAY_OLD_STATUS", "Previous Gateway Status", "Status of the gateway before the change"),
    var("USER_ID", "User ID", "ID of the user"),
    var("USERNAME", "Username", "Username of the user"),
    var("USER_EMAIL", "User Email", "Email of the user, when known"),
    var("USER_ROLE", "User Role", "Role of the user"),
    var("USER_STATUS", "User Status", "Status of the user"),
    var("LOGIN_METHOD", "Login Method", "How the user signed in, or tried to: passkey, saml or oidc"),
    var(
        "FAILURE_REASON",
        "Failure Reason",
        "Why the sign-in failed: invalid_credential, not_approved, unknown_user, saml_rejected, role_not_mapped, ambiguous_attribute, oidc_rejected or claim_not_allowed",
    ),
    var("CP_ID", "Connection Point ID", "ID of the connection point"),
    var("CP_NAME", "Connection Point Name", "Name of the connection point"),
    var("CP_DESCRIPTION", "Connection Point Description", "Description of the connection point"),
    var("CP_DID", "Connection Point DID", "DID of the connection point"),
    var("GATEWAY", "Gateway", "ID of the connection point's gateway"),
    var("MEDIATOR_ID", "Mediator ID", "ID of the connection point's mediator"),
    var("MESSAGE_ID", "Message ID", "ID of the connection-setup message"),
    var("MESSAGE_TYPE", "Message Type", "DIDComm type of the connection-setup message"),
    var("FROM_DID", "Connecting DID", "DID of whoever connected"),
    var("MESSAGE_BODY", "Message Body", "Body of the connection-setup message, as JSON"),
    var("RECEIVED_AT", "Received At", "RFC 3339 time the connection-setup message was received"),
    var("DATE", "Date", "UTC date the connection-setup message was received, YYYY-MM-DD"),
    var("TIME", "Time", "UTC time the connection-setup message was received, HH:MM:SS"),
    var(
        "DATETIME",
        "Date and Time",
        "UTC date and time the connection-setup message was received, YYYY-MM-DD HH:MM:SS",
    ),
    var("CORRELATION_ID", "Correlation ID", "ID correlating the payment's requests"),
    var("SURFACE_ID", "Surface ID", "ID of the Agent Surface that took the payment"),
    var("SURFACE_NAME", "Surface Name", "Name of the Agent Surface that took the payment"),
    var("TX_HASH", "Transaction Hash", "On-chain transaction hash"),
    var("AMOUNT", "Amount", "Amount paid"),
    var("NETWORK", "Network", "Network the payment settled on"),
    var("SETTLEMENT_METHOD", "Settlement Method", "How the payment was settled"),
    var("ERROR_MESSAGE", "Error Message", "Why the payment step failed"),
    var("SEVERITY", "Severity", "info, warning or error"),
    var("TRANSACTIONS_DELETED", "Transactions Deleted", "Number of transactions the cleanup removed"),
    var("RETENTION_DAYS", "Retention Days", "Days transactions are kept before cleanup"),
    var("PAYMENT_METHOD", "Payment Method", "Payment method the caller used"),
    var("RESOURCE_URL", "Resource URL", "URL of the paid resource"),
    var("REFERENCE", "Reference", "Payment reference returned by the verifier"),
    var("VARIANT", "Variant", "Surface variant that served the request; empty for the base surface"),
    var("PAYMENT_GATEWAY_ID", "Payment Gateway ID", "ID of the connected agent-pay gateway"),
    var("PAYMENT_SURFACE_ID", "Payment Surface ID", "ID of the payment surface on the agent-pay gateway"),
    var("RESOURCE", "Resource", "Resource the payment is for; empty when unknown"),
    var("RAIL", "Rail", "Payment rail (x402 or mpp); empty when the rail is not known"),
    var("CURRENCY", "Currency", "Currency of the amount; empty when unknown"),
    var("CASE_ID", "Case ID", "Review case ID of a held payment; empty otherwise"),
    var("REMOTE_STATUS", "Remote Status", "HTTP status the payment gateway returned; empty when it gave none"),
    var("TRACE_ID", "Trace ID", "Request trace ID"),
    var(
        "AUTHORIZATION_ID",
        "Authorization ID",
        "agent-pay's authorization of funds held until the Target delivers; empty otherwise",
    ),
    var(
        "RECEIPT_REFERENCE",
        "Receipt Reference",
        "MPP receipt reference or x402 settlement transaction hash; empty without a receipt",
    ),
    var(
        "QUOTED_AMOUNT",
        "Quoted Amount",
        "The manifest price when the receipt charged a different one; empty otherwise",
    ),
    var("QUOTED_CURRENCY", "Quoted Currency", "Currency of the quoted amount; empty otherwise"),
    var(
        "PRICE_MISMATCH",
        "Price Mismatch",
        "true when the receipt charged another price than the manifest quoted, else false",
    ),
    var(
        "REASON",
        "Reason",
        "Why the payment was refused, failed or released, clipped and without credentials; empty otherwise",
    ),
    var(
        "WORKLOAD_ISSUER_ID",
        "Workload Issuer ID",
        "ID of the workload issuer registration the grant or change concerns; empty when no registration matched",
    ),
    var("WORKLOAD_ISSUER_URL", "Workload Issuer URL", "Issuer URL of the registered agent platform"),
    var("WORKLOAD_PLATFORM", "Platform", "Issuer of the grant: the agent platform that signed it"),
    var("WORKLOAD_AGENT", "Agent", "Subject of the grant: the agent its platform names"),
    var("WORKLOAD_GRANT_ID", "Grant ID", "jti of the grant"),
    var("WORKLOAD_RESOURCE", "Resource", "MCP Access Point resource the token was asked for"),
    var("WORKLOAD_TOKEN_ID", "Token ID", "jti of the access token issued for the grant; empty when none was"),
    var("WORKLOAD_SCOPES", "Scopes", "Space-separated scopes of the issued token; empty when none was issued"),
    var("WORKLOAD_REASON", "Reason", "The OAuth error and description a refused grant got; empty otherwise"),
    var("WORKLOAD_SURFACE_ID", "Surface ID", "ID of the surface whose Access Point recorded the agent"),
    var("WORKLOAD_AGENT_DID", "Agent DID", "DID the Access Point gives the agent"),
    var(
        "WORKLOAD_TRUST_REGISTRIES",
        "Trust Registries",
        "Comma-separated IDs of the trust registries the agent was recorded in",
    ),
    var(
        "WORKLOAD_OUTCOME",
        "Outcome",
        "recorded, partial, failed or skipped: how recording the agent in its trust registries went",
    ),
    var("WORKLOAD_TENANT_ID", "Tenant ID", "Tenant of the workload issuer or surface; empty when appliance-wide"),
    var("WORKLOAD_ACTOR", "Actor", "Who changed the workload issuer: a user or an access token"),
    var(
        "AUDIT_RECORD",
        "Audit Record",
        "The complete audit record as JSON, in the same shape as a VP Audit Log entry, including the signed VP. Used as an entire JSON string value (\"record\": \"${AUDIT_RECORD}\") it is embedded as a JSON object; inside other text it is inserted as JSON text.",
    ),
    var(
        "AUDIT_CATEGORY",
        "Audit Category",
        "Category of the audit record (policy_decision, trust_check, …). EVENT_TYPE carries the same value as audit.<category>.",
    ),
    var(
        "AUDIT_TRACE_ID",
        "Trace ID",
        "Request trace ID that correlates every audit record written for the same request",
    ),
    var(
        "AUDIT_SPAN_ID",
        "Span ID",
        "This gateway's span for the request in W3C Trace Context, the same value as the request id. Empty outside a request",
    ),
    var(
        "AUDIT_PARENT_SPAN_ID",
        "Parent Span ID",
        "The span the request named as its parent in a traceparent of the same trace. Empty when it named none",
    ),
    var(
        "AUDIT_TRACE_SOURCE",
        "Trace Source",
        "Where the request's trace id came from: transit_token, header or minted. Empty outside a traced request",
    ),
    var("AUDIT_SURFACE_ID", "Surface ID", "ID of the Agent Surface the record belongs to"),
    var("AUDIT_SURFACE_NAME", "Surface Name", "Name of the Agent Surface the record belongs to"),
    var(
        "AUDIT_SURFACE_VARIANT",
        "Surface Variant",
        "The variant the request resolved to: the variant's alias, _base_ when the base surface served it, _unknown_ when the URL named a variant the surface doesn't have, or the disabled variant's alias when it was refused as disabled. Empty outside surface requests and when the surface's default variant is misconfigured.",
    ),
    var("AUDIT_PROTOCOL", "Protocol", "Protocol of the surface (a2a, mcp, …)"),
    var("AUDIT_AGENT_DID", "Agent DID", "DID of the agent the record was written for"),
    var(
        "AUDIT_VIA_FABRIC",
        "Via Fabric",
        "true when the request traversed the gateway-to-gateway fabric, otherwise false",
    ),
    var(
        "AUDIT_PRINCIPAL",
        "Principal",
        "The authenticated caller: their email, else display name, else the authenticated subject. Empty without an authenticated caller.",
    ),
    var(
        "AUDIT_PRINCIPAL_EMAIL",
        "Principal Email",
        "Email of the authenticated caller, when their credential carries one",
    ),
    var(
        "AUDIT_PRINCIPAL_NAME",
        "Principal Name",
        "Display name of the authenticated caller, when their credential carries one",
    ),
    var(
        "AUDIT_AUTH_METHOD",
        "Auth Method",
        "How the caller authenticated (jwt_bearer, api_key, did_auth, mtls, session, access_token); empty without an authenticated caller",
    ),
    var(
        "AUDIT_DECISION",
        "Policy Decision",
        "Policy decision (allow or deny) for policy_decision records; empty for other categories",
    ),
    var(
        "AUDIT_DENY_REASON",
        "Deny Reason",
        "Deny reason reported by the policy for denied policy_decision records; empty otherwise",
    ),
    var(
        "AUDIT_POLICY_NAME",
        "Policy Name",
        "Name of the policy that made the decision for policy_decision records; empty otherwise",
    ),
    var(
        "AUDIT_POLICY_VERSION",
        "Policy Version",
        "Version of the enforced policy revision for policy_decision records, when the policy is versioned",
    ),
    var(
        "AUDIT_POLICY_CONTENT_HASH",
        "Policy Content Hash",
        "sha256:<hex> hash of the exact Rego enforced for policy_decision records, when known",
    ),
    var(
        "AUDIT_VP_JWT",
        "Signed VP",
        "Signed Verifiable Presentation (JWT) attached to the record; empty for payment records, which carry only the fingerprint",
    ),
    var("AUDIT_VP_FINGERPRINT", "VP Fingerprint", "sha256:<hex> fingerprint of the signed VP attached to the record"),
];

const GATEWAY_VARIABLES: &[&str] = &[
    "OLD_STATE",
    "NEW_STATE",
    "GATEWAY_ID",
    "GATEWAY_NAME",
    "GATEWAY_DESCRIPTION",
    "GATEWAY_DID",
    "GATEWAY_TYPE",
    "GATEWAY_ROLE",
    "GATEWAY_STATUS",
];
const USER_VARIABLES: &[&str] =
    &["OLD_STATE", "NEW_STATE", "USER_ID", "USERNAME", "USER_EMAIL", "USER_ROLE", "USER_STATUS"];
const CONNECTION_POINT_VARIABLES: &[&str] =
    &["OLD_STATE", "NEW_STATE", "CP_ID", "CP_NAME", "CP_DESCRIPTION", "CP_DID", "GATEWAY_ID", "MEDIATOR_ID"];
const MESSAGE_VARIABLES: &[&str] = &[
    "CP_ID",
    "CP_NAME",
    "CP_DESCRIPTION",
    "GATEWAY",
    "GATEWAY_ID",
    "MEDIATOR_ID",
    "MESSAGE_ID",
    "MESSAGE_TYPE",
    "FROM_DID",
    "MESSAGE_BODY",
    "RECEIVED_AT",
    "DATE",
    "TIME",
    "DATETIME",
];
const PAYMENT_VARIABLES: &[&str] = &[
    "SURFACE_ID",
    "VARIANT",
    "PAYMENT_GATEWAY_ID",
    "PAYMENT_SURFACE_ID",
    "RESOURCE",
    "RAIL",
    "AMOUNT",
    "CURRENCY",
    "CASE_ID",
    "REMOTE_STATUS",
    "TRACE_ID",
    "AUTHORIZATION_ID",
    "RECEIPT_REFERENCE",
    "QUOTED_AMOUNT",
    "QUOTED_CURRENCY",
    "PRICE_MISMATCH",
    "REASON",
    "SEVERITY",
];
const WORKLOAD_VARIABLES: &[&str] = &[
    "WORKLOAD_ISSUER_ID",
    "WORKLOAD_ISSUER_URL",
    "WORKLOAD_PLATFORM",
    "WORKLOAD_AGENT",
    "WORKLOAD_GRANT_ID",
    "WORKLOAD_RESOURCE",
    "WORKLOAD_TOKEN_ID",
    "WORKLOAD_SCOPES",
    "WORKLOAD_REASON",
    "WORKLOAD_SURFACE_ID",
    "WORKLOAD_AGENT_DID",
    "WORKLOAD_TRUST_REGISTRIES",
    "WORKLOAD_OUTCOME",
    "WORKLOAD_TENANT_ID",
    "WORKLOAD_ACTOR",
    "SEVERITY",
];
const AUDIT_VARIABLES: &[&str] = &[
    "AUDIT_RECORD",
    "AUDIT_CATEGORY",
    "AUDIT_TRACE_ID",
    "AUDIT_SPAN_ID",
    "AUDIT_PARENT_SPAN_ID",
    "AUDIT_TRACE_SOURCE",
    "AUDIT_SURFACE_ID",
    "AUDIT_SURFACE_NAME",
    "AUDIT_SURFACE_VARIANT",
    "AUDIT_PROTOCOL",
    "AUDIT_AGENT_DID",
    "AUDIT_VIA_FABRIC",
    "AUDIT_PRINCIPAL",
    "AUDIT_PRINCIPAL_EMAIL",
    "AUDIT_PRINCIPAL_NAME",
    "AUDIT_AUTH_METHOD",
    "AUDIT_DECISION",
    "AUDIT_DENY_REASON",
    "AUDIT_POLICY_NAME",
    "AUDIT_POLICY_VERSION",
    "AUDIT_POLICY_CONTENT_HASH",
    "AUDIT_VP_JWT",
    "AUDIT_VP_FINGERPRINT",
];

struct Family {
    id: &'static str,
    label: &'static str,
}

const GATEWAY: Family = Family {
    id: "gateway",
    label: "Gateway",
};
const USER: Family = Family { id: "user", label: "User" };
const CONNECTION_POINT: Family = Family {
    id: "connection_point",
    label: "Connection Point",
};
const X402: Family = Family {
    id: "x402",
    label: "x402 Payments",
};
const MPP: Family = Family {
    id: "mpp",
    label: "MPP Payments",
};
const PAYMENT: Family = Family {
    id: "payment",
    label: "Delegated Payments",
};
const WORKLOAD: Family = Family {
    id: "workload",
    label: "Workload Authorization Grants",
};
const AUDIT: Family = Family {
    id: "audit",
    label: "Governance Audit",
};

struct EventSpec {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    family: Family,
    variables: &'static [&'static [&'static str]],
}

const fn spec(
    family: Family,
    id: &'static str,
    name: &'static str,
    description: &'static str,
    variables: &'static [&'static [&'static str]],
) -> EventSpec {
    EventSpec {
        id,
        name,
        description,
        family,
        variables,
    }
}

const EVENTS: &[EventSpec] = &[
    spec(GATEWAY, "gateway.created", "Gateway Created", "A gateway was created", &[GATEWAY_VARIABLES]),
    spec(GATEWAY, "gateway.updated", "Gateway Updated", "A gateway's details were changed", &[GATEWAY_VARIABLES]),
    spec(GATEWAY, "gateway.deleted", "Gateway Deleted", "A gateway was deleted", &[GATEWAY_VARIABLES]),
    spec(
        GATEWAY,
        "gateway.status_changed",
        "Gateway Status Changed",
        "A gateway was enabled or disabled",
        &[GATEWAY_VARIABLES, &["GATEWAY_OLD_STATUS"]],
    ),
    spec(GATEWAY, "gateway.accessed", "Gateway Accessed", "A gateway was viewed", &[GATEWAY_VARIABLES]),
    spec(USER, "user.created", "User Registered", "A user completed registration", &[USER_VARIABLES]),
    spec(
        USER,
        "user.approved",
        "User Approved",
        "An administrator approved a pending user, or a deleted user's kept record again",
        &[USER_VARIABLES],
    ),
    spec(USER, "user.updated", "User Updated", "A user's role, status or profile was changed", &[USER_VARIABLES]),
    spec(
        USER,
        "user.deleted",
        "User Deleted",
        "A user was deleted. One who signs in through OpenID Connect or SAML is kept as a disabled record",
        &[USER_VARIABLES],
    ),
    spec(USER, "user.login", "User Login", "A user logged in", &[USER_VARIABLES, &["LOGIN_METHOD"]]),
    spec(
        USER,
        "user.login_failed",
        "User Login Failed",
        "A sign-in reached credential verification and failed, or a SAML response was rejected",
        &[USER_VARIABLES, &["LOGIN_METHOD", "FAILURE_REASON"]],
    ),
    spec(USER, "user.accessed", "User Profile Accessed", "A user's profile was viewed", &[USER_VARIABLES]),
    spec(
        CONNECTION_POINT,
        "connection_point.created",
        "Connection Point Created",
        "A connection point was created",
        &[CONNECTION_POINT_VARIABLES],
    ),
    spec(
        CONNECTION_POINT,
        "connection_point.updated",
        "Connection Point Updated",
        "A connection point's name, description, enabled state or exposed surfaces were changed",
        &[CONNECTION_POINT_VARIABLES],
    ),
    spec(
        CONNECTION_POINT,
        "connection_point.deleted",
        "Connection Point Deleted",
        "A connection point was deleted",
        &[CONNECTION_POINT_VARIABLES],
    ),
    spec(
        CONNECTION_POINT,
        "connection_point.connected",
        "Connection Point Connected",
        "A gateway paired through a connection point's invitation, using its secret",
        &[MESSAGE_VARIABLES],
    ),
    spec(
        X402,
        "x402.verification.failed",
        "x402 Verification Failed",
        "An x402 payment could not be verified",
        &[&["CORRELATION_ID", "SURFACE_ID", "TX_HASH", "ERROR_MESSAGE", "SEVERITY"]],
    ),
    spec(
        X402,
        "x402.settlement.failed",
        "x402 Settlement Failed",
        "An x402 payment could not be settled",
        &[&["CORRELATION_ID", "SURFACE_ID", "TX_HASH", "SETTLEMENT_METHOD", "ERROR_MESSAGE", "SEVERITY"]],
    ),
    spec(
        X402,
        "x402.transaction.completed",
        "x402 Transaction Completed",
        "An x402 payment completed",
        &[&["CORRELATION_ID", "SURFACE_ID", "TX_HASH", "AMOUNT", "NETWORK", "SETTLEMENT_METHOD", "SEVERITY"]],
    ),
    spec(
        X402,
        "x402.cleanup.completed",
        "x402 Cleanup Completed",
        "Old x402 transactions were removed",
        &[&["TRANSACTIONS_DELETED", "RETENTION_DAYS", "SEVERITY"]],
    ),
    spec(
        MPP,
        "mpp.verification.failed",
        "MPP Verification Failed",
        "An MPP payment could not be verified",
        &[&["SURFACE_ID", "SURFACE_NAME", "PAYMENT_METHOD", "RESOURCE_URL", "ERROR_MESSAGE", "SEVERITY"]],
    ),
    spec(
        MPP,
        "mpp.payment.verified",
        "MPP Payment Verified",
        "An MPP payment was verified",
        &[&["SURFACE_ID", "SURFACE_NAME", "PAYMENT_METHOD", "RESOURCE_URL", "REFERENCE", "SEVERITY"]],
    ),
    spec(
        MPP,
        "mpp.challenge.issued",
        "MPP Challenge Issued",
        "A caller was asked to pay with MPP",
        &[&["SURFACE_ID", "SURFACE_NAME", "RESOURCE_URL", "SEVERITY"]],
    ),
    spec(
        PAYMENT,
        "payment.challenge_issued",
        "Payment Challenge Issued",
        "The payment gateway answered with a payment challenge",
        &[PAYMENT_VARIABLES],
    ),
    spec(PAYMENT, "payment.paid", "Payment Paid", "The payment gateway accepted the payment", &[PAYMENT_VARIABLES]),
    spec(
        PAYMENT,
        "payment.held",
        "Payment Held",
        "The payment gateway held the payment for review",
        &[PAYMENT_VARIABLES],
    ),
    spec(
        PAYMENT,
        "payment.rejected",
        "Payment Rejected",
        "The payment gateway rejected the payment",
        &[PAYMENT_VARIABLES],
    ),
    spec(
        PAYMENT,
        "payment.unconfirmed",
        "Payment Unconfirmed",
        "The payment gateway did not confirm whether the payment was taken",
        &[PAYMENT_VARIABLES],
    ),
    spec(
        PAYMENT,
        "payment.unavailable",
        "Payment Unavailable",
        "The payment gateway could not be reached or gave no usable answer",
        &[PAYMENT_VARIABLES],
    ),
    spec(
        PAYMENT,
        "payment.authorized",
        "Payment Authorized",
        "The payment gateway held the funds until the Target delivers",
        &[PAYMENT_VARIABLES],
    ),
    spec(
        PAYMENT,
        "payment.voided",
        "Payment Voided",
        "Held funds were released because the Target did not deliver",
        &[PAYMENT_VARIABLES],
    ),
    spec(
        PAYMENT,
        "payment.capture_failed",
        "Payment Capture Failed",
        "The Target delivered but capturing the held funds failed",
        &[PAYMENT_VARIABLES],
    ),
    spec(
        PAYMENT,
        "payment.reconcile_failed",
        "Payment Reconcile Failed",
        "A held or unconfirmed payment could not be settled before its deadline",
        &[PAYMENT_VARIABLES],
    ),
    spec(
        WORKLOAD,
        "workload.grant_redeemed",
        "Workload Grant Redeemed",
        "The MCP issuer exchanged an agent's Workload Authorization Grant for an access token",
        &[WORKLOAD_VARIABLES],
    ),
    spec(
        WORKLOAD,
        "workload.grant_refused",
        "Workload Grant Refused",
        "The MCP issuer refused a grant whose platform signature verified, for example a replay or a resource the platform may not reach",
        &[WORKLOAD_VARIABLES],
    ),
    spec(
        WORKLOAD,
        "workload.agent_recorded",
        "Workload Agent Recorded",
        "A new WAG agent's DID was written to the trust registries of the Access Point's workload agent recorder",
        &[WORKLOAD_VARIABLES],
    ),
    spec(
        WORKLOAD,
        "workload.issuer_created",
        "Workload Issuer Created",
        "An agent platform was registered as a workload issuer",
        &[WORKLOAD_VARIABLES],
    ),
    spec(
        WORKLOAD,
        "workload.issuer_updated",
        "Workload Issuer Updated",
        "A workload issuer registration was changed",
        &[WORKLOAD_VARIABLES],
    ),
    spec(
        WORKLOAD,
        "workload.issuer_deleted",
        "Workload Issuer Deleted",
        "A workload issuer registration was deleted",
        &[WORKLOAD_VARIABLES],
    ),
];

fn event_variables(groups: &[&[&'static str]]) -> Vec<&'static str> {
    COMMON_VARIABLES
        .iter()
        .chain(
            groups
                .iter()
                .flat_map(|group| group.iter()),
        )
        .copied()
        .collect()
}

static CATALOG: Lazy<Vec<IntegrationEvent>> = Lazy::new(|| {
    let events = EVENTS
        .iter()
        .map(|spec| IntegrationEvent {
            id: spec.id.to_string(),
            name: spec.name.to_string(),
            description: spec.description.to_string(),
            family: spec.family.id,
            family_label: spec.family.label,
            group: None,
            group_label: None,
            variables: event_variables(spec.variables),
        });
    let audit = AUDIT_EVENTS
        .iter()
        .map(|spec| IntegrationEvent {
            id: format!("audit.{}", spec.category),
            name: spec.name.to_string(),
            description: spec.description.to_string(),
            family: AUDIT.id,
            family_label: AUDIT.label,
            group: Some(spec.group.id()),
            group_label: Some(spec.group.label()),
            variables: event_variables(&[AUDIT_VARIABLES]),
        });
    events.chain(audit).collect()
});

/// Every event an integration can subscribe to.
pub fn catalog() -> &'static [IntegrationEvent] {
    &CATALOG
}

pub fn find_event(id: &str) -> Option<&'static IntegrationEvent> {
    catalog()
        .iter()
        .find(|event| event.id == id)
}

/// Every template variable any event fills.
pub fn variables() -> &'static [VariableSpec] {
    VARIABLES
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn ids() -> Vec<&'static str> {
        catalog()
            .iter()
            .map(|event| event.id.as_str())
            .collect()
    }

    #[test]
    fn lists_every_delivered_event_once() {
        let mut expected: Vec<String> = [
            "gateway.created",
            "gateway.updated",
            "gateway.deleted",
            "gateway.status_changed",
            "gateway.accessed",
            "user.created",
            "user.approved",
            "user.updated",
            "user.deleted",
            "user.login",
            "user.login_failed",
            "user.accessed",
            "connection_point.created",
            "connection_point.updated",
            "connection_point.deleted",
            "connection_point.connected",
            "x402.verification.failed",
            "x402.settlement.failed",
            "x402.transaction.completed",
            "x402.cleanup.completed",
            "mpp.verification.failed",
            "mpp.payment.verified",
            "mpp.challenge.issued",
            "payment.challenge_issued",
            "payment.paid",
            "payment.held",
            "payment.rejected",
            "payment.unconfirmed",
            "payment.unavailable",
            "payment.authorized",
            "payment.voided",
            "payment.capture_failed",
            "payment.reconcile_failed",
            "workload.grant_redeemed",
            "workload.grant_refused",
            "workload.agent_recorded",
            "workload.issuer_created",
            "workload.issuer_updated",
            "workload.issuer_deleted",
        ]
        .map(String::from)
        .to_vec();
        expected.extend(
            AUDIT_EVENTS
                .iter()
                .map(|spec| format!("audit.{}", spec.category)),
        );

        let mut listed: Vec<String> = ids()
            .into_iter()
            .map(String::from)
            .collect();
        listed.sort();
        expected.sort();

        assert_eq!(listed, expected);
    }

    #[test]
    fn forwarded_requests_are_offered_to_event_sets_in_the_requests_group() {
        for id in ["audit.request_forwarded", "audit.transit_request_forwarded"] {
            let event = find_event(id).unwrap_or_else(|| panic!("{id} is in the catalogue"));
            assert_eq!((event.family, event.group), (AUDIT.id, Some("requests")), "{id}");
        }
    }

    #[test]
    fn every_event_offers_the_common_variables() {
        assert_eq!(
            COMMON_VARIABLES,
            &[
                "EVENT_TYPE",
                "EVENT_NAME",
                "EVENT_SUMMARY",
                "EVENT_DATA",
                "EVENT_ID",
                "OCCURRED_AT",
                "TIMESTAMP",
                "APPLIANCE_ID"
            ]
        );
        for event in catalog() {
            for name in COMMON_VARIABLES {
                assert!(event.variables.contains(name), "{} lacks {name}", event.id);
            }
        }
    }

    #[test]
    fn every_offered_variable_is_described_once() {
        let names: Vec<&str> = VARIABLES
            .iter()
            .map(|variable| variable.name)
            .collect();
        assert_eq!(
            names.len(),
            names
                .iter()
                .collect::<HashSet<_>>()
                .len()
        );
        for event in catalog() {
            for name in &event.variables {
                let spec = variables()
                    .iter()
                    .find(|variable| variable.name == *name)
                    .unwrap_or_else(|| panic!("{name} of {} is not described", event.id));
                assert!(!spec.label.is_empty() && !spec.description.is_empty(), "{name}");
            }
            assert_eq!(
                event.variables.len(),
                event
                    .variables
                    .iter()
                    .collect::<HashSet<_>>()
                    .len(),
                "{} lists a variable twice",
                event.id
            );
        }
    }

    fn described(name: &str) -> (&'static str, &'static str) {
        variables()
            .iter()
            .find(|variable| variable.name == name)
            .map(|variable| (variable.label, variable.description))
            .unwrap_or_else(|| panic!("{name} is described"))
    }

    #[test]
    fn the_timestamp_variable_is_the_deprecated_alias_of_the_occurrence_time() {
        let (label, description) = described("TIMESTAMP");

        assert!(
            label.contains("deprecated")
                && description.starts_with("Deprecated")
                && description.contains("OCCURRED_AT"),
            "{label}: {description}"
        );
    }

    #[test]
    fn a_connections_date_and_time_say_when_its_message_was_received() {
        for name in ["DATE", "TIME", "DATETIME"] {
            let (_, description) = described(name);

            assert!(description.contains("connection-setup message was received"), "{name}: {description}");
        }
    }

    #[test]
    fn gateway_events_offer_the_gateway_and_only_a_status_change_its_old_status() {
        let created = find_event("gateway.created").expect("gateway.created");
        assert_eq!(created.name, "Gateway Created");
        assert_eq!((created.family, created.family_label), ("gateway", "Gateway"));
        assert!(
            created
                .variables
                .contains(&"GATEWAY_NAME")
        );
        assert!(
            created
                .variables
                .contains(&"NEW_STATE")
        );
        assert!(
            !created
                .variables
                .contains(&"GATEWAY_OLD_STATUS")
        );

        let changed = find_event("gateway.status_changed").expect("gateway.status_changed");
        assert!(
            changed
                .variables
                .contains(&"GATEWAY_OLD_STATUS")
        );
    }

    #[test]
    fn sign_in_events_offer_the_user_and_their_method_and_a_failure_its_reason() {
        let failed = find_event("user.login_failed").expect("user.login_failed");
        assert_eq!(failed.name, "User Login Failed");
        assert_eq!((failed.family, failed.family_label), ("user", "User"));
        let login = find_event("user.login").expect("user.login");
        let user_variables =
            ["OLD_STATE", "NEW_STATE", "USER_ID", "USERNAME", "USER_EMAIL", "USER_ROLE", "USER_STATUS"];
        for name in user_variables
            .iter()
            .chain(&["LOGIN_METHOD"])
        {
            assert!(
                failed
                    .variables
                    .contains(name),
                "user.login_failed lacks {name}"
            );
            assert!(login.variables.contains(name), "user.login lacks {name}");
        }
        assert!(
            failed
                .variables
                .contains(&"FAILURE_REASON")
        );
        assert!(
            !login
                .variables
                .contains(&"FAILURE_REASON")
        );
        for id in ["user.created", "user.approved", "user.updated", "user.deleted", "user.accessed"] {
            let event = find_event(id).unwrap_or_else(|| panic!("{id}"));
            assert!(
                !event
                    .variables
                    .contains(&"LOGIN_METHOD"),
                "{id} offers LOGIN_METHOD"
            );
        }
    }

    #[test]
    fn audit_events_sit_in_the_audit_family_under_their_audit_group() {
        let decision = find_event("audit.policy_decision").expect("audit.policy_decision");
        assert_eq!(decision.name, "Policy Decision");
        assert_eq!((decision.family, decision.family_label), ("audit", "Governance Audit"));
        assert_eq!((decision.group, decision.group_label), (Some("policies"), Some("Policies")));
        assert!(
            decision
                .variables
                .contains(&"AUDIT_RECORD")
        );
        assert!(
            decision
                .variables
                .contains(&"AUDIT_DECISION")
        );
        assert!(
            !decision
                .variables
                .contains(&"GATEWAY_NAME")
        );
    }

    #[test]
    fn non_audit_events_have_no_group() {
        for event in catalog()
            .iter()
            .filter(|event| event.family != "audit")
        {
            assert_eq!((event.group, event.group_label), (None, None), "{}", event.id);
        }
    }

    #[test]
    fn a_connection_offers_its_connection_point_and_setup_message() {
        let received = find_event("connection_point.connected").expect("connected");
        assert_eq!(received.family, "connection_point");
        assert_eq!(received.name, "Connection Point Connected");
        assert_eq!(find_event("connection_point.message_received"), None);
        for name in ["CP_ID", "CP_NAME", "MESSAGE_BODY", "FROM_DID", "GATEWAY_ID"] {
            assert!(
                received
                    .variables
                    .contains(&name),
                "{name}"
            );
        }
    }

    #[test]
    fn connection_point_changes_offer_the_connection_point_but_no_message() {
        for id in ["connection_point.created", "connection_point.updated", "connection_point.deleted"] {
            let event = find_event(id).unwrap_or_else(|| panic!("{id}"));
            assert_eq!((event.family, event.family_label), ("connection_point", "Connection Point"), "{id}");
            for name in
                ["OLD_STATE", "NEW_STATE", "CP_ID", "CP_NAME", "CP_DESCRIPTION", "CP_DID", "GATEWAY_ID", "MEDIATOR_ID"]
            {
                assert!(
                    event
                        .variables
                        .contains(&name),
                    "{id} lacks {name}"
                );
            }
            for name in ["FROM_DID", "MESSAGE_BODY", "MESSAGE_ID"] {
                assert!(
                    !event
                        .variables
                        .contains(&name),
                    "{id} offers {name}"
                );
            }
        }
        assert_eq!(find_event("connection_point.error"), None);
    }

    #[test]
    fn payment_events_offer_only_what_their_trigger_fills() {
        let completed = find_event("x402.transaction.completed").expect("x402 completed");
        assert!(
            completed
                .variables
                .contains(&"AMOUNT")
        );
        assert!(
            !completed
                .variables
                .contains(&"ERROR_MESSAGE")
        );
        let cleanup = find_event("x402.cleanup.completed").expect("x402 cleanup");
        assert!(
            cleanup
                .variables
                .contains(&"TRANSACTIONS_DELETED")
        );
        assert!(
            !cleanup
                .variables
                .contains(&"TX_HASH")
        );
        let verified = find_event("mpp.payment.verified").expect("mpp verified");
        assert!(
            verified
                .variables
                .contains(&"REFERENCE")
        );
    }

    #[test]
    fn an_unknown_event_is_not_found() {
        assert_eq!(find_event("gateway.exploded"), None);
        assert_eq!(find_event("policy_decision"), None);
    }
}
