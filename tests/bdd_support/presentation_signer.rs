use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use axum::Router;
use axum::extract::State;
use axum::routing::get;
use chrono::{Duration, Utc};
use didwebvh_rs::DIDWebVHState;
use didwebvh_rs::prelude::{CreateDIDConfig, Parameters, Secret, UpdateDIDConfig, create_did, update_did};
use serde_json::{Value, json};
use ssi::claims::SignatureEnvironment;
use ssi::claims::data_integrity::AnyInputOptions;
use ssi::claims::vc;
use ssi::crypto::ed25519::VerifyingKey;
use ssi::dids::DIDKey;
use ssi::jwk::JWK;
use ssi::prelude::{AnyMethod, AnySuite, CryptographicSuite, ProofOptions, SingleSecretSigner};
use ssi::verification_methods::{LocalSigner, Multikey, ProofPurpose, ReferenceOrOwned};
use ssi_json_ld::IriBuf;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const KEY_ID: &str = "key-2";
const CREDENTIALS_V2: &str = "https://www.w3.org/ns/credentials/v2";

/// The verification methods a signature resolves, the signer, and the proof options.
type ProofSetup = (HashMap<IriBuf, AnyMethod>, LocalSigner<SingleSecretSigner<JWK>>, AnyInputOptions);

/// The times a presentation's proof carries.
#[derive(Debug, Clone, Copy)]
pub enum ProofTimes {
    /// Created now, expiring after the given time.
    ExpiresIn(Duration),
    /// Created the given time from now, with no `expires`.
    CreatedInWithoutExpiry(Duration),
}

/// A party that signs credentials and presentations with one Ed25519 key.
struct SigningKey {
    did: String,
    key: JWK,
}

impl SigningKey {
    fn verification_method(&self) -> String {
        format!("{}#{KEY_ID}", self.did)
    }

    async fn sign_credential(
        &self,
        subject: &str,
    ) -> Value {
        self.sign_credential_with_proof_expiry(subject, None)
            .await
    }

    /// A [`Self::sign_credential`] whose proof expires at `proof_expires`, when given.
    async fn sign_credential_with_proof_expiry(
        &self,
        subject: &str,
        proof_expires: Option<chrono::DateTime<Utc>>,
    ) -> Value {
        self.sign_credential_with_status(subject, proof_expires, None)
            .await
    }

    /// A [`Self::sign_credential_with_proof_expiry`] that, when given, names `status`, the URL of a
    /// JSON-LD context and a `credentialStatus` entry in its terms.
    async fn sign_credential_with_status(
        &self,
        subject: &str,
        proof_expires: Option<chrono::DateTime<Utc>>,
        status: Option<(&str, Value)>,
    ) -> Value {
        let now = Utc::now();
        let mut credential = json!({
            "@context": [CREDENTIALS_V2],
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": ["VerifiableCredential"],
            "issuer": self.did,
            "validFrom": (now - Duration::minutes(1)).to_rfc3339(),
            "validUntil": (now + Duration::days(1)).to_rfc3339(),
            "credentialSubject": { "id": subject },
        });
        if let Some((context, entry)) = status {
            credential["@context"] = json!([CREDENTIALS_V2, context]);
            credential["credentialStatus"] = entry;
        }
        let credential: vc::v2::SpecializedJsonCredential =
            serde_json::from_value(credential).expect("the credential is a v2 credential");
        let (methods, signer, mut options) = self.signing_parts(ProofPurpose::Assertion);
        options.expires = proof_expires.map(|time| {
            time.to_rfc3339()
                .parse()
                .expect("an RFC 3339 time")
        });
        let signed = AnySuite::EdDsaRdfc2022
            .sign_with(SignatureEnvironment::default(), credential, &methods, signer, options, Default::default())
            .await
            .expect("sign the credential");
        serde_json::to_value(&signed).expect("serialize the signed credential")
    }

    /// `document` with an `eddsa-jcs-2022` proof for `purpose`, created now, expiring in five
    /// minutes and naming `domain` as its audience when given, the way a trust agent signs.
    async fn sign_in_jcs(
        &self,
        mut document: Value,
        purpose: &str,
        domain: Option<&str>,
    ) -> Value {
        use affinidi_data_integrity::crypto_suites::CryptoSuite;
        use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
        let jwk = serde_json::to_value(&self.key).expect("serialize the signing key");
        let secret = Secret::from_jwk_value(&self.verification_method(), &jwk).expect("a signing secret");
        let now = std::time::SystemTime::now();
        let mut options = SignOptions::new()
            .with_cryptosuite(CryptoSuite::EddsaJcs2022)
            .with_proof_purpose(purpose)
            .with_created(now)
            .with_expires(now + std::time::Duration::from_secs(300));
        if let Some(domain) = domain {
            options = options.with_domain(domain.to_string());
        }
        let proof = DataIntegrityProof::sign(&document, &secret, options)
            .await
            .expect("sign in eddsa-jcs-2022");
        document["proof"] = serde_json::to_value(&proof).expect("serialize the proof");
        document
    }

    async fn sign_presentation(
        &self,
        credentials: Vec<Value>,
    ) -> Value {
        self.sign_presentation_with(credentials, ProofTimes::ExpiresIn(Duration::minutes(5)))
            .await
    }

    async fn sign_presentation_with(
        &self,
        credentials: Vec<Value>,
        times: ProofTimes,
    ) -> Value {
        self.sign_presentation_for(credentials, times, None)
            .await
    }

    /// A presentation whose proof carries `times` and, when given, names `domain` as its audience.
    async fn sign_presentation_for(
        &self,
        credentials: Vec<Value>,
        times: ProofTimes,
        domain: Option<&str>,
    ) -> Value {
        self.sign_presentation_in(AnySuite::EdDsaRdfc2022, credentials, times, domain)
            .await
    }

    /// A [`Self::sign_presentation_for`] whose proof is in `suite`.
    async fn sign_presentation_in(
        &self,
        suite: AnySuite,
        credentials: Vec<Value>,
        times: ProofTimes,
        domain: Option<&str>,
    ) -> Value {
        self.sign_presentation_carrying(suite, credentials, times, domain, None)
            .await
    }

    /// A [`Self::sign_presentation_in`] that carries `property`, a name and its value, when given.
    async fn sign_presentation_carrying(
        &self,
        suite: AnySuite,
        credentials: Vec<Value>,
        times: ProofTimes,
        domain: Option<&str>,
        property: Option<(&str, Value)>,
    ) -> Value {
        let mut presentation = json!({
            "@context": [CREDENTIALS_V2],
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": ["VerifiablePresentation"],
            "holder": self.did,
            "verifiableCredential": credentials,
        });
        if let Some((name, value)) = property {
            presentation[name] = value;
        }
        let presentation: vc::v2::syntax::JsonPresentation =
            serde_json::from_value(presentation).expect("the presentation is a v2 presentation");
        let (methods, signer, mut options) = self.signing_parts(ProofPurpose::Authentication);
        let rfc3339 = |time: chrono::DateTime<Utc>| {
            time.to_rfc3339()
                .parse()
                .expect("an RFC 3339 time")
        };
        match times {
            ProofTimes::ExpiresIn(lifetime) => options.expires = Some(rfc3339(Utc::now() + lifetime)),
            ProofTimes::CreatedInWithoutExpiry(ahead) => options.created = Some(rfc3339(Utc::now() + ahead)),
        }
        if let Some(domain) = domain {
            options.domains = vec![domain.to_string()];
        }
        let signed = suite
            .sign_with(SignatureEnvironment::default(), presentation, &methods, signer, options, Default::default())
            .await
            .expect("sign the presentation");
        serde_json::to_value(&signed).expect("serialize the signed presentation")
    }

    fn signing_parts(
        &self,
        purpose: ProofPurpose,
    ) -> ProofSetup {
        let multicodec = self
            .key
            .to_public()
            .to_multicodec()
            .expect("an Ed25519 public key");
        let public_key: [u8; 32] = multicodec.as_bytes()[2..]
            .try_into()
            .expect("a 32-byte Ed25519 public key");
        let verifying_key = VerifyingKey::from_bytes(&public_key).expect("an Ed25519 verifying key");
        let method = Multikey::from_public_key(
            DIDKey::generate(&self.key)
                .expect("a did:key for the signing key")
                .into_iri(),
            self.did
                .clone()
                .try_into()
                .expect("the signer DID is a URI"),
            &verifying_key,
        );
        let id: IriBuf = self
            .verification_method()
            .try_into()
            .expect("the verification method is an IRI");
        let methods = HashMap::from([(id.clone(), AnyMethod::Multikey(method))]);
        let mut options = ProofOptions::from_method_and_options(ReferenceOrOwned::Reference(id), Default::default());
        options.proof_purpose = purpose;
        (methods, SingleSecretSigner::new(self.key.clone()).into_local(), options)
    }
}

fn public_key_multibase(key: &JWK) -> String {
    let multicodec = key
        .to_public()
        .to_multicodec()
        .expect("an Ed25519 public key");
    format!("z{}", bs58::encode(multicodec.as_bytes()).into_string())
}

/// A `did:peer` whose key is listed under every verification relationship.
fn peer_signer() -> SigningKey {
    let key = JWK::generate_ed25519().expect("generate an Ed25519 key");
    let public_key = public_key_multibase(&key);
    let keys = (0..2)
        .map(|_| did_peer::DIDPeerCreateKeys {
            purpose: did_peer::DIDPeerKeys::Verification,
            type_: None,
            public_key_multibase: Some(public_key.clone()),
        })
        .collect::<Vec<_>>();
    let did = did_peer::DIDPeer::create_peer_did(&keys, None)
        .expect("create a did:peer")
        .0;
    SigningKey { did, key }
}

fn did_document(
    did: &str,
    public_key: &str,
    relationships: &[&str],
) -> Value {
    let method = format!("{did}#{KEY_ID}");
    let mut document = json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": [{
            "id": method,
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": public_key,
        }],
    });
    for relationship in relationships {
        document[*relationship] = json!([method]);
    }
    document
}

fn update_secret(key: &JWK) -> Secret {
    let jwk = serde_json::to_value(key).expect("serialize the update key");
    let public_key = public_key_multibase(key);
    let id = format!("did:key:{public_key}#{public_key}");
    Secret::from_jwk_value(&id, &jwk).expect("a did:webvh update key")
}

/// A caller with a `did:webvh` whose DID log this process serves over plain HTTP on localhost,
/// so its DID document can change between requests the way a published one does.
pub struct PresentationSigner {
    signer: SigningKey,
    log: Arc<RwLock<Vec<String>>>,
    handle: JoinHandle<()>,
}

impl std::fmt::Debug for PresentationSigner {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.debug_struct("PresentationSigner")
            .field("did", &self.signer.did)
            .finish()
    }
}

impl Drop for PresentationSigner {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Waits until the clock is past the latest version's `versionTime`, which has whole-second
/// precision: a did:webvh version must be dated strictly after the one before it, and not in the
/// future.
async fn wait_past_version_time(jsonl: &str) {
    let latest = jsonl
        .lines()
        .last()
        .and_then(|line| serde_json::from_str::<Value>(line).ok())
        .and_then(|entry| {
            entry["versionTime"]
                .as_str()
                .and_then(|time| chrono::DateTime::parse_from_rfc3339(time).ok())
        })
        .expect("the published DID log has a versionTime");
    while Utc::now().timestamp() <= latest.timestamp() {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

async fn serve_log(State(log): State<Arc<RwLock<Vec<String>>>>) -> String {
    log.read()
        .expect("the DID log lock")
        .join("\n")
}

impl PresentationSigner {
    /// Publishes a DID whose document lists the signing key under `relationships` only.
    pub async fn publish(relationships: &[&str]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the DID host");
        let port = listener
            .local_addr()
            .expect("the DID host address")
            .port();
        let key = JWK::generate_ed25519().expect("generate an Ed25519 key");
        let public_key = public_key_multibase(&key);
        let created = create_did(
            CreateDIDConfig::builder()
                .address(format!("http://localhost:{port}/"))
                .authorization_key(update_secret(&key))
                .did_document(did_document("{DID}", &public_key, relationships))
                .parameters(Parameters {
                    update_keys: Some(Arc::new(vec![didwebvh_rs::Multibase::new(public_key.clone())])),
                    ..Default::default()
                })
                .build()
                .expect("a did:webvh create config"),
        )
        .await
        .expect("create the did:webvh");
        let did = created.did().to_string();
        let log = Arc::new(RwLock::new(vec![
            serde_json::to_string(created.log_entry()).expect("serialize the DID log entry"),
        ]));
        let app = Router::new()
            .route("/.well-known/did.jsonl", get(serve_log))
            .with_state(log.clone());
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve the DID log");
        });
        Self {
            signer: SigningKey { did, key },
            log,
            handle,
        }
    }

    pub fn did(&self) -> &str {
        &self.signer.did
    }

    /// Publishes a new version of the DID document that lists the signing key under `relationships`.
    pub async fn republish(
        &self,
        relationships: &[&str],
    ) {
        let jsonl = self
            .log
            .read()
            .expect("the DID log lock")
            .join("\n");
        wait_past_version_time(&jsonl).await;
        let mut state = DIDWebVHState::default();
        state
            .resolve_log(&self.signer.did, &jsonl, None)
            .await
            .expect("read the published DID log");
        let public_key = public_key_multibase(&self.signer.key);
        let updated = update_did(
            UpdateDIDConfig::builder()
                .state(state)
                .signing_key(update_secret(&self.signer.key))
                .document(did_document(&self.signer.did, &public_key, relationships))
                .build()
                .expect("a did:webvh update config"),
        )
        .await
        .expect("update the did:webvh");
        let entry = serde_json::to_string(updated.log_entry()).expect("serialize the DID log entry");
        self.log
            .write()
            .expect("the DID log lock")
            .push(entry);
    }

    /// A presentation signed by this caller for authentication, of a credential it issued to itself.
    pub async fn present_own_credential(&self) -> Value {
        self.present_own_credential_with(ProofTimes::ExpiresIn(Duration::minutes(5)))
            .await
    }

    /// A [`Self::present_own_credential`] whose proof carries `times`.
    pub async fn present_own_credential_with(
        &self,
        times: ProofTimes,
    ) -> Value {
        let credential = self
            .signer
            .sign_credential(&self.signer.did)
            .await;
        self.signer
            .sign_presentation_with(vec![credential], times)
            .await
    }

    /// A [`Self::present_own_credential`] whose proof names `domain` as its audience.
    pub async fn present_own_credential_addressed_to(
        &self,
        domain: &str,
    ) -> Value {
        let credential = self
            .signer
            .sign_credential(&self.signer.did)
            .await;
        self.signer
            .sign_presentation_for(vec![credential], ProofTimes::ExpiresIn(Duration::minutes(5)), Some(domain))
            .await
    }

    /// A [`Self::present_own_credential_addressed_to`] whose credential's proof expired a minute ago.
    pub async fn present_own_credential_with_expired_proof_addressed_to(
        &self,
        domain: &str,
    ) -> Value {
        let credential = self
            .signer
            .sign_credential_with_proof_expiry(&self.signer.did, Some(Utc::now() - Duration::minutes(1)))
            .await;
        self.signer
            .sign_presentation_for(vec![credential], ProofTimes::ExpiresIn(Duration::minutes(5)), Some(domain))
            .await
    }

    /// A [`Self::present_own_credential_addressed_to`] whose credential has a `StatusList2021Entry`.
    pub async fn present_own_credential_with_status_list_2021_entry_addressed_to(
        &self,
        domain: &str,
    ) -> Value {
        let entry = json!({
            "id": "https://issuer.example/status/1#7",
            "type": "StatusList2021Entry",
            "statusPurpose": "revocation",
            "statusListIndex": "7",
            "statusListCredential": "https://issuer.example/status/1",
        });
        let credential = self
            .signer
            .sign_credential_with_status(
                &self.signer.did,
                None,
                Some(("https://w3id.org/vc/status-list/2021/v1", entry)),
            )
            .await;
        self.signer
            .sign_presentation_for(vec![credential], ProofTimes::ExpiresIn(Duration::minutes(5)), Some(domain))
            .await
    }

    /// A [`Self::present_own_credential_addressed_to`] carrying `count` credentials the caller
    /// issued itself.
    pub async fn present_own_credentials_addressed_to(
        &self,
        count: usize,
        domain: &str,
    ) -> Value {
        let mut credentials = Vec::with_capacity(count);
        for _ in 0..count {
            credentials.push(
                self.signer
                    .sign_credential(&self.signer.did)
                    .await,
            );
        }
        self.signer
            .sign_presentation_for(credentials, ProofTimes::ExpiresIn(Duration::minutes(5)), Some(domain))
            .await
    }

    /// A presentation signed in `eddsa-jcs-2022` and addressed to `domain`, of `count` credentials the
    /// caller issued itself in `eddsa-rdfc-2022`, each with a status entry that lists its type
    /// `values` times.
    pub async fn present_own_rdfc_credentials_in_jcs_addressed_to(
        &self,
        count: usize,
        values: usize,
        domain: &str,
    ) -> Value {
        let status = json!({ "type": vec!["BitstringStatusListEntry"; values] });
        let mut credentials = Vec::with_capacity(count);
        for _ in 0..count {
            credentials.push(
                self.signer
                    .sign_credential_with_status(&self.signer.did, None, Some((CREDENTIALS_V2, status.clone())))
                    .await,
            );
        }
        self.signer
            .sign_in_jcs(
                json!({
                    "@context": [CREDENTIALS_V2],
                    "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                    "type": ["VerifiablePresentation"],
                    "holder": self.signer.did,
                    "verifiableCredential": credentials,
                }),
                "authentication",
                Some(domain),
            )
            .await
    }

    /// A presentation addressed to `domain` of a credential the caller issued itself whose subject
    /// also carries `property`, a name and its value, with the credential and the presentation both
    /// signed in `eddsa-jcs-2022`, as an agent whose keys a trust agent holds signs them.
    pub async fn present_own_credential_in_jcs_whose_subject_carries_addressed_to(
        &self,
        domain: &str,
        property: (&str, Value),
    ) -> Value {
        let now = Utc::now();
        let mut subject = json!({ "id": self.signer.did });
        subject[property.0] = property.1;
        let credential = self
            .signer
            .sign_in_jcs(
                json!({
                    "@context": [CREDENTIALS_V2],
                    "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                    "type": ["VerifiableCredential"],
                    "issuer": self.signer.did,
                    "validFrom": (now - Duration::minutes(1)).to_rfc3339(),
                    "validUntil": (now + Duration::days(1)).to_rfc3339(),
                    "credentialSubject": subject,
                }),
                "assertionMethod",
                None,
            )
            .await;
        self.signer
            .sign_in_jcs(
                json!({
                    "@context": [CREDENTIALS_V2],
                    "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                    "type": ["VerifiablePresentation"],
                    "holder": self.signer.did,
                    "verifiableCredential": [credential],
                }),
                "authentication",
                Some(domain),
            )
            .await
    }

    /// A [`Self::present_own_credential_addressed_to`] that also carries `property`, a name and its
    /// value, under the presentation's signature.
    pub async fn present_own_credential_with_property_addressed_to(
        &self,
        domain: &str,
        property: (&str, Value),
    ) -> Value {
        let credential = self
            .signer
            .sign_credential(&self.signer.did)
            .await;
        self.signer
            .sign_presentation_carrying(
                AnySuite::EdDsaRdfc2022,
                vec![credential],
                ProofTimes::ExpiresIn(Duration::minutes(5)),
                Some(domain),
                Some(property),
            )
            .await
    }

    /// A [`Self::present_own_credential_addressed_to`] whose proof is in `eddsa-2022`, a format
    /// outside the list the gateway keys.
    pub async fn present_own_credential_in_eddsa_2022_addressed_to(
        &self,
        domain: &str,
    ) -> Value {
        let credential = self
            .signer
            .sign_credential(&self.signer.did)
            .await;
        self.signer
            .sign_presentation_in(
                AnySuite::EdDsa2022,
                vec![credential],
                ProofTimes::ExpiresIn(Duration::minutes(5)),
                Some(domain),
            )
            .await
    }

    /// A [`Self::present_own_credential_with`] whose proof also names `receiver` as its audience.
    pub async fn present_own_credential_with_receiver(
        &self,
        times: ProofTimes,
        receiver: &str,
    ) -> Value {
        let credential = self
            .signer
            .sign_credential(&self.signer.did)
            .await;
        self.signer
            .sign_presentation_for(vec![credential], times, Some(receiver))
            .await
    }

    /// A presentation signed by this caller for authentication, of a credential another issuer, whose
    /// key is listed for every purpose, issued to it.
    pub async fn present_credential_from_another_issuer(&self) -> Value {
        let credential = peer_signer()
            .sign_credential(&self.signer.did)
            .await;
        self.signer
            .sign_presentation(vec![credential])
            .await
    }

    /// A [`Self::present_credential_from_another_issuer`] whose proof names `receiver` as its audience.
    pub async fn present_credential_from_another_issuer_addressed_to(
        &self,
        receiver: &str,
    ) -> Value {
        let credential = peer_signer()
            .sign_credential(&self.signer.did)
            .await;
        self.signer
            .sign_presentation_for(vec![credential], ProofTimes::ExpiresIn(Duration::minutes(5)), Some(receiver))
            .await
    }
}

/// `count` blank nodes, `_:b0` onwards, each linked to every other, so none can be told apart by
/// the statements that mention it.
pub fn indistinguishable_blank_nodes(count: usize) -> Value {
    Value::Array(
        (0..count)
            .map(|i| {
                json!({
                    "@id": format!("_:b{i}"),
                    "https://vocab.example/link": (0..count)
                        .filter(|j| *j != i)
                        .map(|j| json!({ "@id": format!("_:b{j}") }))
                        .collect::<Vec<_>>()
                })
            })
            .collect(),
    )
}

/// A statement of its own for each of the blank nodes `_:b0` to `_:b{count-1}`, which tells them
/// apart.
fn blank_node_tags(count: usize) -> Value {
    Value::Array(
        (0..count)
            .map(|i| json!({ "@id": format!("_:b{i}"), "https://vocab.example/tag": i.to_string() }))
            .collect(),
    )
}

/// Adds `count` unsigned blank nodes that cannot be told apart to `presentation`, and a statement for
/// each in its first proof that tells them apart there.
pub fn add_blank_nodes_only_its_proof_tells_apart(
    presentation: &mut Value,
    count: usize,
) {
    presentation["https://vocab.example/nodes"] = indistinguishable_blank_nodes(count);
    let proof = match &mut presentation["proof"] {
        Value::Array(proofs) => &mut proofs[0],
        proof => proof,
    };
    proof["https://vocab.example/tags"] = blank_node_tags(count);
}
