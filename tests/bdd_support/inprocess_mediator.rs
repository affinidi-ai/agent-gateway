//! A mediator that runs inside the test process, from the published mediator crate.

use std::net::TcpListener;
use std::sync::Arc;

use affinidi_did_common::{
    DID, PeerCreateKey, PeerKeyPurpose, PeerService, PeerServiceEndpoint, PeerServiceEndpointLong,
};
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
use affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy;
use affinidi_messaging_mediator::builder::{MediatorBuilder, MediatorHandle, TlsMode};
use affinidi_messaging_mediator::common::config::{SecurityConfig, TrustTaskVerification};
use affinidi_messaging_sdk::protocols::mediator::acls::AccessListModeType;
use affinidi_secrets_resolver::secrets::Secret;
use affinidi_secrets_resolver::{SecretsResolver, ThreadedSecretsResolver};
use anyhow::{Context, Result};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::bdd_support::mediator::Mediator;

#[derive(Debug)]
pub struct InProcessMediator {
    did: String,
    did_document: Value,
    _handle: MediatorHandle,
    token: CancellationToken,
}

impl InProcessMediator {
    pub async fn start() -> Result<Self> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        affinidi_messaging_mediator::install_jwt_crypto_provider();

        let listener = TcpListener::bind("127.0.0.1:0").context("bind the mediator listener")?;
        let addr = listener.local_addr()?;
        let base_uri = format!("http://{addr}/mediator/v1");

        let mut verification = Secret::generate_ed25519(None, None);
        let mut agreement = Secret::generate_x25519(None, None).context("generate the X25519 key")?;
        let keys = [
            PeerCreateKey::from_multibase(PeerKeyPurpose::Verification, verification.get_public_keymultibase()?),
            PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, agreement.get_public_keymultibase()?),
        ];
        let services = [
            PeerService {
                type_: "dm".into(),
                endpoint: PeerServiceEndpoint::Long(affinidi_did_common::one_or_many::OneOrMany::Many(vec![
                    PeerServiceEndpointLong {
                        uri: base_uri.clone(),
                        accept: vec!["didcomm/v2".into()],
                        routing_keys: vec![],
                    },
                    PeerServiceEndpointLong {
                        uri: format!("ws://{addr}/mediator/v1/ws"),
                        accept: vec!["didcomm/v2".into()],
                        routing_keys: vec![],
                    },
                ])),
                id: None,
            },
            PeerService {
                type_: "Authentication".into(),
                endpoint: PeerServiceEndpoint::Uri(format!("{base_uri}/authenticate")),
                id: Some("#auth".into()),
            },
        ];
        let (did, _) = DID::generate_peer(&keys, Some(&services)).context("generate the mediator did:peer")?;
        let did = did.to_string();
        verification.id = format!("{did}#key-1");
        agreement.id = format!("{did}#key-2");

        let (secrets, _task) = ThreadedSecretsResolver::new(None).await;
        secrets
            .insert_vec(&[verification, agreement])
            .await;
        let secrets = Arc::new(secrets);

        let resolver_config = DIDCacheConfigBuilder::default()
            .with_host_policy(HostPolicy::AllowPrivate)
            .build();
        let client = DIDCacheClient::new(resolver_config.clone())
            .await
            .map_err(|error| anyhow::anyhow!("build a DID resolver: {error:?}"))?;
        let document = client
            .resolve(&did)
            .await
            .map_err(|error| anyhow::anyhow!("resolve the mediator DID: {error:?}"))?
            .doc;

        let document = serde_json::to_value(document)?;

        let mut security = SecurityConfig::headless(secrets.clone());
        security.local_direct_delivery_allowed = true;
        security.local_direct_delivery_allow_anon = true;
        security.trust_task_verification = TrustTaskVerification::Enforce;
        let acls = &mut security.global_acl_default;
        acls.set_local(true);
        for result in [
            acls.set_access_list_mode(AccessListModeType::ExplicitDeny, true, true),
            acls.set_send_messages(true, true, true),
            acls.set_receive_messages(true, true, true),
            acls.set_send_forwarded(true, true, true),
            acls.set_receive_forwarded(true, true, true),
            acls.set_create_invites(true, true, true),
            acls.set_anon_receive(true, true, true),
        ] {
            result.map_err(|error| anyhow::anyhow!("set the default ACL: {error:?}"))?;
        }
        acls.set_self_manage_list(true);
        acls.set_self_manage_send_queue_limit(true);
        acls.set_self_manage_receive_queue_limit(true);

        let admin_did = format!("did:key:{}", Secret::generate_ed25519(None, None).get_public_keymultibase()?);
        let token = CancellationToken::new();
        let handle = MediatorBuilder::new(secrets)
            .security(security)
            .mediator_did_doc(document.to_string())
            .mediator_did(&did)
            .admin_did(admin_did)
            .memory_store()
            .listener(listener)
            .api_prefix("/mediator/v1/")
            .did_resolver(resolver_config)
            .tls(TlsMode::Plain)
            .start(token.clone())
            .await
            .map_err(|error| anyhow::anyhow!("start the in-process mediator: {error:?}"))?;

        Ok(Self {
            did,
            did_document: document,
            _handle: handle,
            token,
        })
    }
}

impl Mediator for InProcessMediator {
    fn did(&self) -> &str {
        &self.did
    }

    fn did_document(&self) -> Option<&Value> {
        Some(&self.did_document)
    }

    /// The method of the Connection Point DIDs the gateways paired through this mediator create.
    fn did_method(&self) -> &str {
        "webvh"
    }
}

impl Drop for InProcessMediator {
    fn drop(&mut self) {
        self.token.cancel();
    }
}
