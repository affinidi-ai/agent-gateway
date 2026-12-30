//! Seeds remote gateways into a storage folder before the gateway starts. Nothing here binds a step.

use std::path::Path;

use serde_json::{Value, json};

/// A remote gateway with one disabled Connection Point, so no listener dials a mediator.
#[derive(Debug, Clone)]
pub struct SeededRemoteGateway {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) did_method: String,
    /// The `did_method` the Connection Point record stores, which may disagree with its DID.
    pub(crate) stored_did_method: String,
}

/// Writes each seeded gateway and its Connection Point as plaintext records under `storage`,
/// which the gateway encrypts when it loads them.
pub fn seed_remote_gateways(
    storage: &Path,
    seeded: &[SeededRemoteGateway],
) {
    for gateway in seeded {
        let now = "2026-01-01T00:00:00Z";
        let record = json!({
            "id": gateway.id,
            "name": gateway.name,
            "description": "",
            "did": format!("did:web:{}.example.com", gateway.name),
            "gateway_type": "remote",
            "status": "active",
            "created_at": now,
            "updated_at": now,
        });
        let connection_point_id = format!("{}-cp", gateway.id);
        let connection_point_did = match gateway.did_method.as_str() {
            "peer" => "did:peer:2.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc".to_string(),
            method => format!("did:{method}:{}.example.com", gateway.name),
        };
        let connection_point = json!({
            "id": connection_point_id,
            "gateway_id": gateway.id,
            "mediator_id": "bdd-mediator",
            "connection_point_did": connection_point_did,
            "name": gateway.name,
            "description": "",
            "oob_id": "bdd-oob",
            "oob_url": "https://mediator.example.com/oob",
            "oob_message": {},
            "use_count": 0,
            "expires_at": null,
            "created_at": now,
            "last_used_at": null,
            "cp_type": "oobacceptor",
            "enabled": false,
            "did_method": gateway.stored_did_method,
        });
        for (dir, id, value) in
            [("gateways", &gateway.id, &record), ("connection_points", &connection_point_id, &connection_point)]
        {
            let dir = storage.join(dir);
            std::fs::create_dir_all(&dir).unwrap_or_else(|error| panic!("creating {}: {error}", dir.display()));
            std::fs::write(dir.join(format!("{id}.json")), value.to_string())
                .unwrap_or_else(|error| panic!("seeding {id}: {error}"));
        }
        if gateway.did_method == "web" {
            let key_folder = storage
                .join("connection_points")
                .join(&connection_point_id);
            std::fs::create_dir_all(&key_folder)
                .unwrap_or_else(|error| panic!("creating {}: {error}", key_folder.display()));
            std::fs::write(key_folder.join("did.json"), classical_did_document(&connection_point_did).to_string())
                .unwrap_or_else(|error| panic!("seeding the DID document of {connection_point_id}: {error}"));
        }
    }
}

fn classical_did_document(did: &str) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{
            "id": format!("{did}#key-2"),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
        }],
        "keyAgreement": [format!("{did}#key-2")],
    })
}
