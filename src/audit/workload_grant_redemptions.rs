//! Records of the MCP issuer redeeming a Workload Authorization Grant: the grant, named by its
//! issuer, subject, `jti`, expiry and fingerprint, and the access token issued for it, attested
//! by a credential this gateway signs. Written only when a sink selects the event, after the
//! token is issued, so a redemption never waits on the record or its signature.

use std::sync::Arc;

use serde_json::json;

use crate::delegation_vault::audit::{
    DelegationAuditAction, WorkloadGrantRedemptionDetails, audit_event, submit, vp_fingerprint, wants,
};
use crate::sts::errors::StsError;
use crate::sts::handlers::StsSigner;

/// The type of the credential that attests a redemption record.
pub const REDEMPTION_CREDENTIAL_TYPE: &str = "WorkloadGrantRedemptionCredential";

/// The audit category of a redemption record.
const CATEGORY: &str = "workload_grant_redeemed";

/// Records the redemption `details` describe for the workload issuer of `tenant_id`, in the
/// background.
pub fn record(
    details: WorkloadGrantRedemptionDetails,
    tenant_id: Option<String>,
    signer: Arc<dyn StsSigner>,
) {
    if !wants(CATEGORY) {
        return;
    }
    tokio::spawn(async move { write(details, tenant_id, signer.as_ref()).await });
}

/// Builds the record, attests it with a credential `signer` signs, and submits it. A credential
/// that cannot be signed leaves the record unattested, logged as a warning.
async fn write(
    details: WorkloadGrantRedemptionDetails,
    tenant_id: Option<String>,
    signer: &dyn StsSigner,
) {
    if !wants(CATEGORY) {
        return;
    }
    let attested = attestation(&details, signer).await;
    let mut event =
        audit_event(DelegationAuditAction::WorkloadGrantRedeemed(Box::new(details)), None, None, None, None);
    event.tenant_id = tenant_id;
    match attested {
        Ok(jwt) => {
            event.vp_fingerprint = Some(vp_fingerprint(&jwt));
            event.vp_jwt = Some(jwt);
        }
        Err(error) => {
            tracing::warn!(%error, "Could not sign the attestation of a workload grant redemption; recording it unattested");
        }
    }
    submit(event);
}

async fn attestation(
    details: &WorkloadGrantRedemptionDetails,
    signer: &dyn StsSigner,
) -> Result<String, StsError> {
    let issuer = signer.issuer().await?;
    let claims = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", REDEMPTION_CREDENTIAL_TYPE],
        "issuer": issuer,
        "validFrom": chrono::Utc::now().to_rfc3339(),
        "credentialSubject": details,
        "jti": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
    });
    signer.sign(&claims).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::producer::capture;
    use crate::delegation_vault::audit::action_category;
    use serde_json::Value;

    struct Signer {
        fails: bool,
    }

    #[async_trait::async_trait]
    impl StsSigner for Signer {
        async fn issuer(&self) -> Result<String, StsError> {
            Ok("did:webvh:example:gw".to_string())
        }
        async fn sign(
            &self,
            claims: &Value,
        ) -> Result<String, StsError> {
            if self.fails {
                return Err(StsError::ServerError("signing failed".to_string()));
            }
            Ok(serde_json::to_string(claims).unwrap())
        }
        async fn sign_id_jag(
            &self,
            claims: &Value,
        ) -> Result<String, StsError> {
            self.sign(claims).await
        }
        async fn public_jwks(&self) -> Result<Value, StsError> {
            Ok(json!({ "keys": [] }))
        }
    }

    fn redemption() -> WorkloadGrantRedemptionDetails {
        WorkloadGrantRedemptionDetails {
            workload_issuer_id: "wi-1".to_string(),
            grant_issuer: "https://identity.platform.example/agents".to_string(),
            grant_subject: "agent-7".to_string(),
            grant_jti: "grant-1".to_string(),
            grant_expires_at: 1_800_000_045,
            grant_fingerprint: "sha256:ab".to_string(),
            resource: "https://gateway.example/mcp/news".to_string(),
            token_subject: "urn:affinidi:mcp:subject:cd".to_string(),
            token_jti: "token-1".to_string(),
            token_expires_at: 1_800_000_300,
            scopes: vec!["tools:read".to_string()],
        }
    }

    #[tokio::test]
    async fn a_redemption_is_recorded_with_its_grant_and_token_and_attested_by_the_gateway() {
        let ((), records) = capture(write(redemption(), Some("tenant-a".to_string()), &Signer { fails: false })).await;

        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(action_category(&record.event), CATEGORY);
        assert!(record.event.is_vp_audit());
        assert_eq!(record.tenant_id.as_deref(), Some("tenant-a"));
        let stored = serde_json::to_value(&record.event).unwrap();
        assert_eq!(stored["workload_grant_redeemed"]["grant_jti"], "grant-1");
        assert_eq!(stored["workload_grant_redeemed"]["grant_subject"], "agent-7");
        assert_eq!(stored["workload_grant_redeemed"]["token_jti"], "token-1");

        let attestation: Value = serde_json::from_str(
            record
                .vp_jwt
                .as_deref()
                .expect("attested"),
        )
        .unwrap();
        assert_eq!(attestation["type"], json!(["VerifiableCredential", REDEMPTION_CREDENTIAL_TYPE]));
        assert_eq!(attestation["issuer"], "did:webvh:example:gw");
        assert_eq!(attestation["credentialSubject"], serde_json::to_value(redemption()).unwrap());
        assert_eq!(
            record
                .vp_fingerprint
                .as_deref(),
            Some(
                vp_fingerprint(
                    record
                        .vp_jwt
                        .as_deref()
                        .unwrap()
                )
                .as_str()
            )
        );
    }

    #[tokio::test]
    async fn a_redemption_whose_attestation_cannot_be_signed_is_still_recorded() {
        let ((), records) = capture(write(redemption(), None, &Signer { fails: true })).await;

        assert_eq!(records.len(), 1);
        assert!(records[0].vp_jwt.is_none());
        assert!(
            records[0]
                .vp_fingerprint
                .is_none()
        );
        assert_eq!(action_category(&records[0].event), "workload_grant_redeemed");
    }
}
