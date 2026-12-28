use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use openssl::pkey::PKey;
use openssl::x509::X509;
use samael::schema::{Assertion, AttributeStatement, Conditions, Response};
use std::collections::HashMap;
use std::fs;
use tracing::{info, warn};

use super::pending_requests::PendingRequests;
use super::relay_state::ReturnTargetStore;
use crate::auth::auth_config::SamlConfig;

/// How long an SP-initiated AuthnRequest, and the return target kept for it,
/// stays outstanding, waiting for a matching response's InResponseTo.
pub(super) const AUTHN_REQUEST_TTL: Duration = Duration::minutes(5);

/// Clock skew tolerance applied to assertion NotBefore/NotOnOrAfter checks.
const CLOCK_SKEW: Duration = Duration::seconds(180);

/// How many `xmlsec1` verifications run at once. A response is posted to `/saml/acs` before any
/// signature is checked, so this bounds the processes an unauthenticated client can start.
const MAX_CONCURRENT_VERIFICATIONS: usize = 4;

/// How long a response waits for a free verification slot before the sign-in is refused as busy.
const VERIFICATION_SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long `xmlsec1` may run before it is killed and the response refused.
const XMLSEC1_TIME_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Every verification slot stayed taken for [`VERIFICATION_SLOT_WAIT`].
#[derive(Debug)]
pub struct SamlVerificationBusy;

impl std::fmt::Display for SamlVerificationBusy {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        f.write_str("too many SAML responses are being verified")
    }
}

impl std::error::Error for SamlVerificationBusy {}

/// The attributes of an assertion: every value of each attribute, in the order the identity provider sent them.
pub type SamlAttributes = HashMap<String, Vec<String>>;

/// The key under which the role values of every attribute statement are kept, apart from the
/// first-statement attributes. It holds a NUL, which no XML attribute name can, so it never
/// collides with an attribute of the assertion.
pub const ROLE_VALUES_KEY: &str = "\u{0}role-values";

/// SAML Service Provider implementation
pub struct SamlService {
    /// SAML configuration
    config: SamlConfig,

    /// SP private key for signing requests (if sign_requests = true)
    sp_key: Option<PKey<openssl::pkey::Private>>,

    /// SP certificate (if sign_requests = true)
    sp_cert: Option<X509>,

    /// Outstanding SP-initiated AuthnRequests, matched once against a response's InResponseTo.
    pending_requests: PendingRequests,

    /// Post-login return targets, keyed by the one-time `RelayState` sent with the request.
    return_targets: ReturnTargetStore,

    /// Slots for concurrent `xmlsec1` verifications.
    verifications: tokio::sync::Semaphore,
}

impl SamlService {
    /// Create a new SAML service
    pub fn new(config: SamlConfig) -> Result<Self> {
        let idp_cert_pem = fs::read_to_string(&config.idp_cert_path)
            .with_context(|| format!("Failed to read IdP certificate from {}", config.idp_cert_path))?;

        let idp_certs = X509::stack_from_pem(idp_cert_pem.as_bytes()).context("Failed to parse IdP certificate(s)")?;
        if idp_certs.is_empty() {
            anyhow::bail!("No IdP certificates found in {}", config.idp_cert_path);
        }
        if idp_certs.len() > 1 {
            warn!(
                path = %config.idp_cert_path,
                certificates = idp_certs.len(),
                "The IdP certificate file holds more than one certificate; SAML sign-in verifies only with the first"
            );
        }

        // Load SP signing credentials if request signing is enabled
        let (sp_key, sp_cert) = if config.sign_requests {
            let key_path = config
                .sp_key_path
                .as_ref()
                .context("sp_key_path required when sign_requests = true")?;
            let cert_path = config
                .sp_cert_path
                .as_ref()
                .context("sp_cert_path required when sign_requests = true")?;

            // Load private key
            let key_pem = fs::read_to_string(key_path)
                .with_context(|| format!("Failed to read SP private key from {}", key_path))?;
            let key = PKey::private_key_from_pem(key_pem.as_bytes()).context("Failed to parse SP private key")?;

            // Load certificate
            let cert_pem = fs::read_to_string(cert_path)
                .with_context(|| format!("Failed to read SP certificate from {}", cert_path))?;
            let cert = X509::from_pem(cert_pem.as_bytes()).context("Failed to parse SP certificate")?;

            info!("Loaded SP signing credentials for SAML request signing");
            (Some(key), Some(cert))
        } else {
            (None, None)
        };

        Ok(Self {
            config,
            sp_key,
            sp_cert,
            pending_requests: PendingRequests::default(),
            return_targets: ReturnTargetStore::default(),
            verifications: tokio::sync::Semaphore::new(MAX_CONCURRENT_VERIFICATIONS),
        })
    }

    /// Generate SP metadata XML
    pub fn generate_metadata(&self) -> Result<String> {
        // Include certificate in metadata if signing is enabled
        let cert_section = if let Some(cert) = &self.sp_cert {
            let cert_der = cert
                .to_der()
                .context("Failed to convert certificate to DER")?;
            let cert_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &cert_der);
            format!(
                r#"
    <KeyDescriptor use="signing">
      <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
        <X509Data>
          <X509Certificate>{}</X509Certificate>
        </X509Data>
      </KeyInfo>
    </KeyDescriptor>"#,
                cert_b64
            )
        } else {
            String::new()
        };

        // Create SP metadata with certificate if available
        let metadata = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" AuthnRequestsSigned="{}" WantAssertionsSigned="true">{}
    <NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat>
    <NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</NameIDFormat>
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{}" index="0" isDefault="true"/>
  </SPSSODescriptor>
</EntityDescriptor>"#,
            self.config.sp_entity_id, self.config.sign_requests, cert_section, self.config.sp_acs_url
        );

        Ok(metadata)
    }

    /// Create an authentication request (for SP-initiated flow). When too many requests are
    /// outstanding the oldest is dropped to record this one. A return target is kept on the
    /// gateway and only its one-time key is sent as `RelayState`; when that store is full the
    /// request goes without one, so the sign-in lands on the dashboard root.
    pub fn create_authn_request(
        &self,
        return_target: Option<&str>,
    ) -> Result<String> {
        use uuid::Uuid;

        // Generate unique request ID and timestamp
        let request_id = format!("_{}", Uuid::new_v4());
        let issue_instant = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        let now = Utc::now();
        self.pending_requests
            .register(request_id.clone(), now);

        // Create AuthnRequest XML
        let authn_request = format!(
            r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" AssertionConsumerServiceURL="{}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
  <saml:Issuer>{}</saml:Issuer>
  <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>
</samlp:AuthnRequest>"#,
            request_id, issue_instant, self.config.idp_sso_url, self.config.sp_acs_url, self.config.sp_entity_id
        );

        // Sign the request if signing is enabled
        let final_request = if self.config.sign_requests {
            self.sign_authn_request(&authn_request)?
        } else {
            authn_request
        };

        // Deflate and base64 encode
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(final_request.as_bytes())
            .context("Failed to deflate AuthnRequest")?;
        let deflated = encoder
            .finish()
            .context("Failed to finish deflating")?;

        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &deflated);
        let encoded_url = urlencoding::encode(&encoded);

        // Create redirect URL
        let mut redirect_url = format!("{}?SAMLRequest={}", self.config.idp_sso_url, encoded_url);
        let relay_state = return_target.and_then(|target| {
            let key = self
                .return_targets
                .insert(target, now);
            if key.is_none() {
                warn!("Too many pending SAML return targets; sending the AuthnRequest without RelayState");
            }
            key
        });
        if let Some(key) = relay_state {
            redirect_url.push_str(&format!("&RelayState={key}"));
        }

        info!("Created SAML AuthnRequest (signed: {})", self.config.sign_requests);
        Ok(redirect_url)
    }

    /// The stored return targets, so tests can plant one the login handler would refuse.
    #[cfg(test)]
    pub(super) fn return_targets(&self) -> &ReturnTargetStore {
        &self.return_targets
    }

    /// The outstanding AuthnRequests, so tests can fill or count them without a full login each.
    #[cfg(test)]
    pub(super) fn pending_requests(&self) -> &PendingRequests {
        &self.pending_requests
    }

    /// Returns the return target stored for a `RelayState` key, once. Unknown, expired and
    /// already used keys return `None`.
    pub fn take_return_target(
        &self,
        relay_state: &str,
    ) -> Option<String> {
        self.return_targets
            .take(relay_state, Utc::now())
    }

    /// Sign an AuthnRequest XML
    fn sign_authn_request(
        &self,
        xml: &str,
    ) -> Result<String> {
        use openssl::hash::MessageDigest;
        use openssl::sign::Signer;

        let key = self
            .sp_key
            .as_ref()
            .context("SP private key not loaded")?;
        let cert = self
            .sp_cert
            .as_ref()
            .context("SP certificate not loaded")?;

        // Calculate SHA-256 digest of the canonicalized XML
        let mut signer = Signer::new(MessageDigest::sha256(), key).context("Failed to create signer")?;
        signer
            .update(xml.as_bytes())
            .context("Failed to update signer")?;
        let signature = signer
            .sign_to_vec()
            .context("Failed to sign")?;

        let signature_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &signature);
        let cert_der = cert
            .to_der()
            .context("Failed to convert certificate to DER")?;
        let cert_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &cert_der);

        // Insert signature into XML after <Issuer> element (correct SAML position)
        let signed_xml = xml.replace(
            "</saml:Issuer>",
            &format!(
                r#"</saml:Issuer>
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue/>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue>{}</ds:SignatureValue>
    <ds:KeyInfo>
      <ds:X509Data>
        <ds:X509Certificate>{}</ds:X509Certificate>
      </ds:X509Data>
    </ds:KeyInfo>
  </ds:Signature>"#,
                signature_b64, cert_b64
            ),
        );

        Ok(signed_xml)
    }

    /// Validate a SAML response and extract assertions
    pub async fn validate_response(
        &self,
        saml_response: &str,
    ) -> Result<Assertion> {
        info!("Validating SAML response");

        let response_xml = decode_saml_response(saml_response)?;

        // Reject a response carrying more than one Assertion element before
        // any of it is trusted: xmlsec1 (below) verifies that *a* signature
        // in the document is cryptographically valid, but the struct
        // deserializer further down simply takes whichever Assertion sits at
        // Response.assertion. A second, unsigned or falsely-signed Assertion
        // planted elsewhere in the tree — the classic XML Signature Wrapping
        // attack — would otherwise let a forged assertion be trusted while
        // the original, genuinely-signed one is what gets verified.
        reject_multiple_assertions(&response_xml)?;
        let signed = check_signature_covers_the_response(&response_xml)?;
        self.check_answers_an_outstanding_request(&response_xml)?;

        // Verify the IdP's XML-DSig signature with the xmlsec1 CLI — which
        // resolves the SAML Assertion `ID` reference that samael 0.0.21
        // cannot — before trusting any content in the response.
        let _slot = tokio::time::timeout(VERIFICATION_SLOT_WAIT, self.verifications.acquire())
            .await
            .map_err(|_| SamlVerificationBusy)?
            .context("SAML verification has stopped")?;
        verify_xml_signature(response_xml.as_bytes(), &self.config.idp_cert_path).await?;

        let response: Response = quick_xml::de::from_str(&response_xml).context("Failed to parse SAML response XML")?;
        check_answered_request_is_signed(&response, signed)?;

        // Validate response
        self.validate_response_structure(&response)?;

        // Extract and validate assertion (assertion is Option<Assertion>)
        let assertion = response
            .assertion
            .context("No assertion found in SAML response")?;

        // Assertion must itself carry a signature.
        self.verify_assertion_signature(&assertion)?;

        // Validate assertion conditions
        self.validate_assertion_conditions(&assertion)?;

        info!("SAML response validated successfully");
        Ok(assertion)
    }

    /// Refuse a response whose `InResponseTo` names no outstanding AuthnRequest before it costs
    /// an `xmlsec1` run. The request stays outstanding: only a verified response consumes it, in
    /// [`check_response_structure`].
    fn check_answers_an_outstanding_request(
        &self,
        response_xml: &str,
    ) -> Result<()> {
        let in_response_to = response_in_response_to(response_xml)?
            .context("SAML response missing InResponseTo (unsolicited responses are not accepted)")?;
        if !self
            .pending_requests
            .is_outstanding(&in_response_to, Utc::now())
        {
            anyhow::bail!("SAML response does not match an outstanding AuthnRequest (possible replay)");
        }
        Ok(())
    }

    /// Validate response structure
    fn validate_response_structure(
        &self,
        response: &Response,
    ) -> Result<()> {
        check_response_structure(response, &self.config.sp_acs_url, &self.pending_requests, Utc::now())
    }

    /// Ensure the assertion carries a signature. Cryptographic verification of
    /// the response's XML-DSig signature is performed in `validate_response`.
    fn verify_assertion_signature(
        &self,
        assertion: &Assertion,
    ) -> Result<()> {
        if assertion.signature.is_none() {
            anyhow::bail!("Assertion is not signed");
        }
        Ok(())
    }

    /// Validate assertion conditions
    fn validate_assertion_conditions(
        &self,
        assertion: &Assertion,
    ) -> Result<()> {
        let conditions = assertion
            .conditions
            .as_ref()
            .context("No conditions in assertion")?;

        check_assertion_conditions(conditions, Utc::now(), &self.config.sp_entity_id)
    }

    /// Extract user attributes from assertion, every value of each attribute in the order sent
    pub fn extract_attributes(
        &self,
        assertion: &Assertion,
    ) -> Result<SamlAttributes> {
        let mut attributes = assertion
            .attribute_statements
            .as_deref()
            .map(|statements| {
                collect_attributes_with_roles_from_all_statements(
                    statements,
                    &self
                        .config
                        .attribute_mapping
                        .role,
                )
            })
            .unwrap_or_default();

        // Also extract NameID if present
        if let Some(subject) = &assertion.subject
            && let Some(name_id) = &subject.name_id
        {
            attributes.insert("NameID".to_string(), vec![name_id.value.clone()]);
        }

        Ok(attributes)
    }

    /// Get configuration
    pub fn config(&self) -> &SamlConfig {
        &self.config
    }
}

/// The attributes the gateway reads: those of the first attribute statement, plus the values of
/// the role attribute from every statement under [`ROLE_VALUES_KEY`], so a role is never missed for
/// the statement it sits in and never leaks into an identity or profile attribute.
fn collect_attributes_with_roles_from_all_statements(
    statements: &[AttributeStatement],
    role_attribute: &str,
) -> SamlAttributes {
    let mut attributes = statements
        .first()
        .map(|first| collect_attributes(std::slice::from_ref(first)))
        .unwrap_or_default();
    if let Some(roles) = collect_attributes(statements).remove(role_attribute) {
        attributes.insert(ROLE_VALUES_KEY.to_string(), roles);
    }
    attributes
}

/// Gather every value of every attribute across all attribute statements, appending the values of
/// an attribute that appears more than once, in document order.
fn collect_attributes(statements: &[AttributeStatement]) -> SamlAttributes {
    let mut attributes = SamlAttributes::new();
    for attribute in statements
        .iter()
        .flat_map(|statement| &statement.attributes)
    {
        let Some(name) = &attribute.name else {
            continue;
        };
        let values = attribute
            .values
            .iter()
            .filter_map(|value| value.value.clone());
        let collected = attributes
            .entry(name.clone())
            .or_default();
        collected.extend(values);
        if collected.is_empty() {
            attributes.remove(name);
        }
    }
    attributes
}

/// Largest base64 `SAMLResponse` the gateway decodes. The endpoint is reached before any
/// signature is checked, so the document is bounded before the first parse; the decoded XML
/// is at most three quarters of this.
pub const MAX_SAML_RESPONSE_BYTES: usize = 256 * 1024;

/// Largest SAML endpoint request body: the response percent-encoded in a form, which
/// can triple its size, and the form's other fields.
pub const MAX_SAML_BODY_BYTES: usize = MAX_SAML_RESPONSE_BYTES * 3 + 16 * 1024;

fn decode_saml_response(saml_response: &str) -> Result<String> {
    use base64::Engine;
    if saml_response.len() > MAX_SAML_RESPONSE_BYTES {
        anyhow::bail!("SAML response is too large");
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(saml_response)
        .context("Failed to decode SAML response")?;
    String::from_utf8(decoded).context("Failed to parse SAML response as UTF-8")
}

/// Reject a SAML response that carries an `EncryptedAssertion` element or
/// does not contain exactly one `Assertion` element anywhere in the document
/// (see the XSW comment at the call site).
fn reject_multiple_assertions(xml: &str) -> Result<()> {
    use quick_xml::Reader;
    use quick_xml::events::Event;

    let mut reader = Reader::from_str(xml);
    let mut count = 0usize;
    let mut encrypted_count = 0usize;
    loop {
        match reader
            .read_event()
            .context("Failed to scan SAML response for Assertion elements")?
        {
            Event::Eof => break,
            Event::Start(e) | Event::Empty(e) => match e.local_name().as_ref() {
                b"Assertion" => count += 1,
                b"EncryptedAssertion" => encrypted_count += 1,
                _ => {}
            },
            _ => {}
        }
    }

    if encrypted_count > 0 {
        anyhow::bail!(
            "encrypted SAML assertions are not supported; configure the identity provider to send unencrypted signed assertions"
        );
    }
    if count != 1 {
        anyhow::bail!(
            "SAML response must contain exactly one Assertion element, found {count} (possible XML Signature Wrapping attack)"
        );
    }
    Ok(())
}

const DSIG_NAMESPACE: &[u8] = b"http://www.w3.org/2000/09/xmldsig#";

/// Most elements a response may hold. Real responses hold a few hundred at most.
const MAX_RESPONSE_ELEMENTS: usize = 10_000;
/// Most attributes, namespace declarations included, on one element of a response.
const MAX_ATTRIBUTES_PER_ELEMENT: usize = 32;
/// Most namespace declarations in scope at any element of a response.
const MAX_NAMESPACES_IN_SCOPE: usize = 32;

/// The transforms a signature may use: enveloped-signature and canonicalization, none of which
/// can leave part of the signed element out.
const ALLOWED_TRANSFORMS: [&str; 7] = [
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
    "http://www.w3.org/2001/10/xml-exc-c14n#",
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments",
    "http://www.w3.org/2006/12/xml-c14n11",
    "http://www.w3.org/2006/12/xml-c14n11#WithComments",
];

/// The `InResponseTo` attribute of the response's root element, read without trusting or
/// deserializing the rest of the document.
fn response_in_response_to(xml: &str) -> Result<Option<String>> {
    use quick_xml::events::Event;

    let mut reader = quick_xml::Reader::from_str(xml);
    loop {
        let root = match reader
            .read_event()
            .context("Failed to scan SAML response for InResponseTo")?
        {
            Event::Start(element) | Event::Empty(element) => element,
            Event::Eof => return Ok(None),
            _ => continue,
        };
        for attribute in root.attributes() {
            let attribute = attribute.context("Failed to read a SAML response attribute")?;
            if attribute.key.as_ref() == b"InResponseTo" {
                let value = attribute
                    .decoded_and_normalized_value(quick_xml::XmlVersion::Implicit1_0, reader.decoder())
                    .context("Failed to read a SAML response attribute")?;
                return Ok(Some(value.into_owned()));
            }
        }
        return Ok(None);
    }
}

/// Refuse a response unless the signature xmlsec1 verifies covers what sign-in reads. xmlsec1
/// verifies only the first `ds:Signature` in the document, against the element its `Reference`
/// names, so that signature must sit directly in the root `Response` or in its `Assertion`, and
/// its one `Reference` must name that element's `ID`, through enveloped-signature and
/// canonicalization transforms only. A `Response` inside the root, an `Assertion` that is not a
/// child of the root, or an `ID` given twice is refused too, so that an element the identity
/// provider signed for another purpose can't be carried in to satisfy xmlsec1. A response with
/// more elements, more attributes on one element, or more namespace declarations in scope than
/// [`MAX_RESPONSE_ELEMENTS`], [`MAX_ATTRIBUTES_PER_ELEMENT`] and [`MAX_NAMESPACES_IN_SCOPE`] is
/// refused as well, before it takes a verification slot.
fn check_signature_covers_the_response(xml: &str) -> Result<SignedElement> {
    use quick_xml::NsReader;
    use quick_xml::events::Event;
    use quick_xml::name::ResolveResult;

    struct Element {
        local_name: Vec<u8>,
        id: Option<String>,
        namespaces: usize,
    }

    let mut reader = NsReader::from_str(xml);
    let mut open: Vec<Element> = Vec::new();
    let mut elements = 0usize;
    let mut namespaces_in_scope = 0usize;
    let mut ids = std::collections::HashSet::new();
    let mut signature: Option<(usize, String)> = None;
    let mut signature_read = false;
    let mut references = 0usize;
    loop {
        let (namespace, event) = reader
            .read_resolved_event()
            .context("Failed to scan SAML response for its signature")?;
        let in_dsig = matches!(namespace, ResolveResult::Bound(ns) if ns.as_ref() == DSIG_NAMESPACE);
        let (element, empty) = match event {
            Event::Start(element) => (element, false),
            Event::Empty(element) => (element, true),
            Event::End(_) => {
                if let Some(closed) = open.pop() {
                    namespaces_in_scope = namespaces_in_scope.saturating_sub(closed.namespaces);
                }
                if matches!(signature, Some((depth, _)) if depth == open.len()) {
                    signature_read = true;
                }
                continue;
            }
            Event::Eof => break,
            _ => continue,
        };

        // xmlsec1's work grows with these counts, faster than with the document's size, and it
        // runs before the signature is known to be good: a response outside them is refused here.
        elements += 1;
        if elements > MAX_RESPONSE_ELEMENTS {
            anyhow::bail!("SAML response has more than {MAX_RESPONSE_ELEMENTS} elements");
        }
        let local_name = element
            .local_name()
            .as_ref()
            .to_vec();
        let (mut id, mut uri, mut algorithm) = (None, None, None);
        let (mut attributes, mut namespaces) = (0usize, 0usize);
        for attribute in element.attributes() {
            attributes += 1;
            if attributes > MAX_ATTRIBUTES_PER_ELEMENT {
                anyhow::bail!("SAML response has an element with more than {MAX_ATTRIBUTES_PER_ELEMENT} attributes");
            }
            let attribute = attribute.context("Failed to read a SAML response attribute")?;
            if attribute
                .key
                .as_namespace_binding()
                .is_some()
            {
                namespaces += 1;
            }
            let key = attribute.key.local_name();
            let value = attribute
                .decoded_and_normalized_value(quick_xml::XmlVersion::Implicit1_0, reader.decoder())
                .context("Failed to read a SAML response attribute")?
                .into_owned();
            match key.as_ref() {
                b"ID" | b"Id" | b"id" => {
                    if !ids.insert(value.clone()) {
                        anyhow::bail!("SAML response gives the same ID to two elements");
                    }
                    if key.as_ref() == b"ID" {
                        id = Some(value);
                    }
                }
                b"URI" => uri = Some(value),
                b"Algorithm" => algorithm = Some(value),
                _ => {}
            }
        }

        namespaces_in_scope += namespaces;
        if namespaces_in_scope > MAX_NAMESPACES_IN_SCOPE {
            anyhow::bail!("SAML response has more than {MAX_NAMESPACES_IN_SCOPE} namespace declarations in scope");
        }

        let depth = open.len();
        match (depth, local_name.as_slice()) {
            (0, b"Response") | (1, b"Assertion") => {}
            (0, _) => anyhow::bail!("SAML response is not a Response element"),
            (_, b"Response") => anyhow::bail!("SAML response carries another Response inside it"),
            (_, b"Assertion") => anyhow::bail!("SAML response carries its Assertion below the top level"),
            _ => {}
        }

        if in_dsig && local_name == b"Signature" && signature.is_none() {
            let parent = open
                .last()
                .context("SAML signature has no parent element")?;
            if !(depth == 1 || (depth == 2 && parent.local_name == b"Assertion")) {
                anyhow::bail!("SAML response's first signature is not on the Response or its Assertion");
            }
            let parent_id = parent
                .id
                .as_deref()
                .context("SAML signed element has no ID")?;
            signature = Some((depth, format!("#{parent_id}")));
        } else if let Some((signature_depth, expected_uri)) = &signature
            && in_dsig
            && !signature_read
            && depth > *signature_depth
        {
            match local_name.as_slice() {
                b"Reference" => {
                    references += 1;
                    if uri.as_deref() != Some(expected_uri.as_str()) {
                        anyhow::bail!("SAML signature does not reference the element it is on");
                    }
                }
                b"Transform"
                    if !algorithm
                        .as_deref()
                        .is_some_and(|algorithm| ALLOWED_TRANSFORMS.contains(&algorithm)) =>
                {
                    anyhow::bail!(
                        "SAML signature uses a transform other than enveloped-signature and canonicalization"
                    );
                }
                _ => {}
            }
        }

        open.push(Element { local_name, id, namespaces });
        if empty {
            open.pop();
            namespaces_in_scope -= namespaces;
            if matches!(signature, Some((depth, _)) if depth == open.len()) {
                signature_read = true;
            }
        }
    }

    let Some((signature_depth, _)) = signature else {
        anyhow::bail!("SAML response is not signed");
    };
    if references != 1 {
        anyhow::bail!("SAML signature must hold exactly one Reference, found {references}");
    }
    Ok(if signature_depth == 1 {
        SignedElement::Response
    } else {
        SignedElement::Assertion
    })
}

/// The element the signature xmlsec1 verifies sits on, found by
/// [`check_signature_covers_the_response`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignedElement {
    /// The root `Response`, and so everything in it.
    Response,
    /// The `Assertion` alone: the `Response` around it, its `InResponseTo` included, is not signed.
    Assertion,
}

/// Refuse a response unless the request it answers, which [`check_response_structure`] then uses
/// up, is covered by the verified signature. A signature on the `Response` covers its
/// `InResponseTo`. A signature on the `Assertion` alone does not, so the assertion's
/// `SubjectConfirmationData` must name that request; without this, a captured assertion could be
/// sent again around a different outstanding request.
fn check_answered_request_is_signed(
    response: &Response,
    signed: SignedElement,
) -> Result<()> {
    let answered = response
        .in_response_to
        .as_deref()
        .context("SAML response missing InResponseTo (unsolicited responses are not accepted)")?;
    let confirmed: Vec<&str> = response
        .assertion
        .iter()
        .filter_map(|assertion| assertion.subject.as_ref())
        .flat_map(|subject| {
            subject
                .subject_confirmations
                .iter()
                .flatten()
        })
        .filter_map(|confirmation| {
            confirmation
                .subject_confirmation_data
                .as_ref()?
                .in_response_to
                .as_deref()
        })
        .collect();
    if confirmed
        .iter()
        .any(|request| *request != answered)
    {
        anyhow::bail!("SAML assertion answers a different AuthnRequest than its response");
    }
    if confirmed.is_empty() && signed == SignedElement::Assertion {
        anyhow::bail!("SAML assertion does not name the AuthnRequest it answers, and its response is not signed");
    }
    Ok(())
}

/// Enforce a `Response`'s Status, Destination and InResponseTo. All three
/// fields are required (fail closed) — a forged response could otherwise
/// bypass any one check simply by omitting it. Matching InResponseTo
/// consumes the pending request, so a captured response cannot be replayed
/// against a second `/saml/acs` POST, and an unsolicited (IdP-initiated)
/// response is rejected outright since this service only drives SP-initiated
/// login.
fn check_response_structure(
    response: &Response,
    sp_acs_url: &str,
    pending_requests: &PendingRequests,
    now: DateTime<Utc>,
) -> Result<()> {
    let status = response
        .status
        .as_ref()
        .context("SAML response missing Status")?;
    let code_value = status
        .status_code
        .value
        .as_ref()
        .context("SAML response missing StatusCode value")?;
    if code_value != "urn:oasis:names:tc:SAML:2.0:status:Success" {
        anyhow::bail!("SAML authentication failed: {}", code_value);
    }

    let destination = response
        .destination
        .as_ref()
        .context("SAML response missing Destination")?;
    if destination != sp_acs_url {
        anyhow::bail!("Invalid destination in SAML response");
    }

    let in_response_to = response
        .in_response_to
        .as_ref()
        .context("SAML response missing InResponseTo (unsolicited responses are not accepted)")?;
    match pending_requests.consume(in_response_to) {
        Some(expiry) if expiry > now => {}
        Some(_) => anyhow::bail!("SAML response's AuthnRequest has expired"),
        None => {
            anyhow::bail!("SAML response does not match an outstanding AuthnRequest (possible replay)")
        }
    }

    Ok(())
}

/// Enforce an assertion's `Conditions`: NotBefore/NotOnOrAfter (within
/// `CLOCK_SKEW`) and audience restriction against `sp_entity_id`. Both
/// NotOnOrAfter and AudienceRestriction are required — a forged or replayed
/// assertion could otherwise bypass either check simply by omitting it.
fn check_assertion_conditions(
    conditions: &Conditions,
    now: DateTime<Utc>,
    sp_entity_id: &str,
) -> Result<()> {
    if let Some(not_before) = conditions.not_before
        && now < not_before - CLOCK_SKEW
    {
        anyhow::bail!("Assertion is not yet valid (NotBefore: {})", not_before);
    }

    let not_on_or_after = conditions
        .not_on_or_after
        .context("Assertion conditions missing NotOnOrAfter")?;
    if not_on_or_after + CLOCK_SKEW < now {
        anyhow::bail!("Assertion has expired (NotOnOrAfter: {})", not_on_or_after);
    }

    let audience_restrictions = conditions
        .audience_restrictions
        .as_ref()
        .context("Assertion conditions missing AudienceRestriction")?;
    let valid_audience = audience_restrictions
        .iter()
        .any(|restriction| {
            restriction
                .audience
                .iter()
                .any(|a| a == sp_entity_id)
        });
    if !valid_audience {
        anyhow::bail!("Invalid audience in assertion");
    }

    Ok(())
}

/// Removes its wrapped path on drop, guaranteeing cleanup of the staged
/// SAML XML even on an early return or panic from `xmlsec1` invocation.
struct TempFileGuard(std::path::PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Verify an XML digital signature with the `xmlsec1` CLI, registering the SAML
/// `ID` attributes so the enveloped Assertion/Response references resolve.
///
/// The key is the first certificate in `idp_cert_path`, loaded directly.
/// `--enabled-key-data raw-x509-cert` is an allow-list that leaves out
/// `key-value` and `x509`, so neither a `KeyValue` nor an `X509Data` the sender
/// puts in `KeyInfo` is read. Adding either back lets xmlsec1 1.2 verify with a
/// key carried in the response itself. References are limited to the document
/// itself. `Ok` means the signature was produced with the configured IdP key.
///
/// xmlsec1 1.3 also needs `--lax-key-search` to use that key, and 1.2.37
/// refuses the option, so it is passed only to 1.3 and later.
///
/// xmlsec1 runs as a child the async runtime waits on, never on a worker thread, and is killed
/// when it runs past [`XMLSEC1_TIME_LIMIT`].
async fn verify_xml_signature(
    xml_bytes: &[u8],
    idp_cert_path: &str,
) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let tmp = std::env::temp_dir().join(format!("tg-saml-verify-{}.xml", uuid::Uuid::new_v4()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .context("Failed to stage SAML response for verification")?;
    let _guard = TempFileGuard(tmp.clone());
    std::io::Write::write_all(&mut f, xml_bytes).context("Failed to stage SAML response for verification")?;
    drop(f);

    let needs_lax_key_search = xmlsec1_needs_lax_key_search().await;
    let mut command = xmlsec1();
    command.arg("--verify");
    if needs_lax_key_search {
        command.arg("--lax-key-search");
    }
    command
        .args([
            "--pubkey-cert-pem",
            idp_cert_path,
            "--enabled-key-data",
            "raw-x509-cert",
            "--enabled-reference-uris",
            "empty,same-doc",
            "--id-attr:ID",
            "urn:oasis:names:tc:SAML:2.0:assertion:Assertion",
            "--id-attr:ID",
            "urn:oasis:names:tc:SAML:2.0:protocol:Response",
        ])
        .arg(&tmp);
    let output = output_within(tokio::process::Command::from(command), XMLSEC1_TIME_LIMIT).await?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("XML signature verification failed: {}", stderr.trim())
    }
}

/// An `xmlsec1` command whose environment holds only `PATH`, so the gateway's own environment,
/// which can carry `AG_MASTER_KEY` and `AG_BACKUP_ENCRYPTION_KEY`, never reaches it.
fn xmlsec1() -> std::process::Command {
    command_with_path_only("xmlsec1")
}

fn command_with_path_only(program: &str) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    command.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    command
}

/// Runs `command` with no input and returns its exit status and stderr, killing it if it is still
/// running after `limit`.
async fn output_within(
    mut command: tokio::process::Command,
    limit: std::time::Duration,
) -> Result<std::process::Output> {
    let child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("Failed to run xmlsec1 (install the xmlsec1 CLI)")?;
    tokio::time::timeout(limit, child.wait_with_output())
        .await
        .map_err(|_| anyhow::anyhow!("xmlsec1 did not finish within {limit:?}"))?
        .context("Failed to run xmlsec1")
}

/// How long the `xmlsec1 --version` read may run before it is killed and counted as failed.
const XMLSEC1_VERSION_TIME_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether the installed `xmlsec1` is 1.3 or later.
async fn xmlsec1_needs_lax_key_search() -> bool {
    static NEEDS: tokio::sync::OnceCell<bool> = tokio::sync::OnceCell::const_new();
    lax_key_search_cached(&NEEDS, || {
        let mut command = tokio::process::Command::from(xmlsec1());
        command.arg("--version");
        version_output_within(command, XMLSEC1_VERSION_TIME_LIMIT)
    })
    .await
}

/// The version text `command` prints, or an error when it fails or is still running after
/// `limit`, when it is killed.
async fn version_output_within(
    mut command: tokio::process::Command,
    limit: std::time::Duration,
) -> std::io::Result<String> {
    command
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(limit, command.output())
        .await
        .map_err(|_| std::io::Error::other(format!("xmlsec1 --version did not finish within {limit:?}")))??;
    version_text(output)
}

/// The version text of an `xmlsec1 --version` run, or an error when it failed.
fn version_text(output: std::process::Output) -> std::io::Result<String> {
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(std::io::Error::other(format!(
            "xmlsec1 --version failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

/// Whether `xmlsec1` needs `--lax-key-search`, from `cache` or, when it holds
/// nothing yet, from `read_version`. One read runs at a time: sign-ins that
/// arrive during it wait for its answer. A version that was read is kept and
/// logged once. A read that fails is logged and not kept, so the next sign-in
/// asks again; until then xmlsec1 is treated as 1.2, which on 1.3 refuses the
/// response rather than accepting it.
async fn lax_key_search_cached<F, Fut>(
    cache: &tokio::sync::OnceCell<bool>,
    read_version: F,
) -> bool
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<String>>,
{
    let needs = cache
        .get_or_try_init(|| async {
            match read_version().await {
                Ok(version) => {
                    let needs = needs_lax_key_search(&version);
                    info!(version = %version.trim(), lax_key_search = needs, "SAML signature verification uses xmlsec1");
                    Ok(needs)
                }
                Err(e) => {
                    warn!(error = %e, "Could not read the xmlsec1 version; this SAML sign-in treats it as 1.2");
                    Err(())
                }
            }
        })
        .await;
    needs.is_ok_and(|needs| *needs)
}

/// Whether `xmlsec1 --version` output, such as `xmlsec1 1.3.13 (openssl)`,
/// names version 1.3 or later.
fn needs_lax_key_search(version_output: &str) -> bool {
    let Some(version) = version_output
        .split_whitespace()
        .nth(1)
    else {
        return false;
    };
    let mut parts = version
        .split('.')
        .map(str::parse::<u32>);
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) >= (1, 3),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use samael::schema::{AudienceRestriction, Status, StatusCode};

    const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
    const ACS_URL: &str = "https://sp.example/saml/acs";

    fn conditions(
        not_before: Option<DateTime<Utc>>,
        not_on_or_after: Option<DateTime<Utc>>,
        audience: Option<Vec<String>>,
    ) -> Conditions {
        Conditions {
            not_before,
            not_on_or_after,
            audience_restrictions: audience.map(|a| vec![AudienceRestriction { audience: a }]),
            one_time_use: None,
            proxy_restriction: None,
        }
    }

    fn attribute(
        name: &str,
        values: &[&str],
    ) -> samael::attribute::Attribute {
        samael::attribute::Attribute {
            friendly_name: None,
            name: Some(name.to_string()),
            name_format: None,
            values: values
                .iter()
                .map(|value| samael::attribute::AttributeValue {
                    attribute_type: None,
                    value: Some(value.to_string()),
                })
                .collect(),
        }
    }

    fn statement(attributes: Vec<samael::attribute::Attribute>) -> AttributeStatement {
        AttributeStatement { attributes }
    }

    #[test]
    fn a_repeated_attribute_keeps_the_values_of_every_occurrence_in_order() {
        let collected = collect_attributes(&[statement(vec![
            attribute("role", &["gw-admins"]),
            attribute("role", &["contractors"]),
        ])]);
        assert_eq!(collected["role"], vec!["gw-admins", "contractors"]);
    }

    #[test]
    fn attributes_of_a_later_statement_are_collected() {
        let collected = collect_attributes(&[
            statement(vec![attribute("email", &["a@example.test"])]),
            statement(vec![attribute("role", &["gw-admins"])]),
        ]);
        assert_eq!(collected["email"], vec!["a@example.test"]);
        assert_eq!(collected["role"], vec!["gw-admins"]);
    }

    #[test]
    fn the_same_attribute_across_statements_is_joined_whatever_the_statement_order() {
        let first = statement(vec![attribute("role", &["gw-admins"])]);
        let second = statement(vec![attribute("role", &["contractors"])]);
        let forward = collect_attributes(&[first.clone(), second.clone()]);
        let reversed = collect_attributes(&[second, first]);
        assert_eq!(forward["role"], vec!["gw-admins", "contractors"]);
        assert_eq!(reversed["role"], vec!["contractors", "gw-admins"]);
    }

    #[test]
    fn only_the_first_statement_gives_the_attributes_but_the_role_comes_from_every_statement() {
        let collected = collect_attributes_with_roles_from_all_statements(
            &[
                statement(vec![attribute("uid", &["first"]), attribute("role", &["gw-all"])]),
                statement(vec![
                    attribute("uid", &["later"]),
                    attribute("name", &["later-name"]),
                    attribute("role", &["gw-admins"]),
                ]),
            ],
            "role",
        );
        assert_eq!(collected["uid"], vec!["first"]);
        assert!(!collected.contains_key("name"));
        assert_eq!(collected[ROLE_VALUES_KEY], vec!["gw-all", "gw-admins"]);
    }

    #[test]
    fn a_role_only_in_a_later_statement_is_collected() {
        let collected = collect_attributes_with_roles_from_all_statements(
            &[statement(vec![attribute("uid", &["first"])]), statement(vec![attribute("role", &["gw-admins"])])],
            "role",
        );
        assert_eq!(collected[ROLE_VALUES_KEY], vec!["gw-admins"]);
        assert_eq!(collected["uid"], vec!["first"]);
    }

    #[test]
    fn a_claim_that_is_both_the_role_and_another_attribute_keeps_its_first_statement_value_for_the_attribute() {
        let collected = collect_attributes_with_roles_from_all_statements(
            &[statement(vec![attribute("claim", &["first"])]), statement(vec![attribute("claim", &["later"])])],
            "claim",
        );
        assert_eq!(collected["claim"], vec!["first"]);
        assert_eq!(collected[ROLE_VALUES_KEY], vec!["first", "later"]);
    }

    #[test]
    fn a_role_claim_absent_from_the_first_statement_does_not_appear_as_an_attribute() {
        let collected = collect_attributes_with_roles_from_all_statements(
            &[statement(vec![attribute("uid", &["first"])]), statement(vec![attribute("claim", &["later"])])],
            "claim",
        );
        assert!(!collected.contains_key("claim"));
        assert_eq!(collected[ROLE_VALUES_KEY], vec!["later"]);
    }

    #[test]
    fn an_attribute_with_no_values_is_left_out() {
        let collected = collect_attributes(&[statement(vec![attribute("role", &[])])]);
        assert!(!collected.contains_key("role"));
    }

    #[test]
    fn accepts_conditions_within_window_and_matching_audience() {
        let now = Utc::now();
        let c = conditions(
            Some(now - Duration::minutes(1)),
            Some(now + Duration::minutes(1)),
            Some(vec!["sp-entity".to_string()]),
        );
        assert!(check_assertion_conditions(&c, now, "sp-entity").is_ok());
    }

    #[test]
    fn rejects_expired_assertion() {
        let now = Utc::now();
        let c = conditions(None, Some(now - Duration::minutes(10)), Some(vec!["sp-entity".to_string()]));
        assert!(check_assertion_conditions(&c, now, "sp-entity").is_err());
    }

    #[test]
    fn rejects_assertion_not_yet_valid() {
        let now = Utc::now();
        let c = conditions(
            Some(now + Duration::minutes(10)),
            Some(now + Duration::minutes(20)),
            Some(vec!["sp-entity".to_string()]),
        );
        assert!(check_assertion_conditions(&c, now, "sp-entity").is_err());
    }

    #[test]
    fn rejects_missing_not_on_or_after() {
        let now = Utc::now();
        let c = conditions(None, None, Some(vec!["sp-entity".to_string()]));
        assert!(check_assertion_conditions(&c, now, "sp-entity").is_err());
    }

    #[test]
    fn rejects_missing_audience_restriction() {
        let now = Utc::now();
        let c = conditions(None, Some(now + Duration::minutes(5)), None);
        assert!(check_assertion_conditions(&c, now, "sp-entity").is_err());
    }

    #[test]
    fn rejects_wrong_audience() {
        let now = Utc::now();
        let c = conditions(None, Some(now + Duration::minutes(5)), Some(vec!["someone-else".to_string()]));
        assert!(check_assertion_conditions(&c, now, "sp-entity").is_err());
    }

    fn response_with(
        status_code: Option<&str>,
        destination: Option<&str>,
        in_response_to: Option<&str>,
    ) -> Response {
        Response {
            id: "resp-1".to_string(),
            in_response_to: in_response_to.map(str::to_string),
            version: "2.0".to_string(),
            issue_instant: Utc::now(),
            destination: destination.map(str::to_string),
            consent: None,
            issuer: None,
            signature: None,
            status: status_code.map(|v| Status {
                status_code: StatusCode { value: Some(v.to_string()) },
                status_message: None,
                status_detail: None,
            }),
            encrypted_assertion: None,
            assertion: None,
        }
    }

    #[test]
    fn accepts_matching_pending_request_and_consumes_it() {
        let now = Utc::now();
        let pending = PendingRequests::default();
        pending.register("req-1".to_string(), now);
        let response = response_with(Some(SUCCESS), Some(ACS_URL), Some("req-1"));

        assert!(check_response_structure(&response, ACS_URL, &pending, now).is_ok());
        // Replaying the same response must fail now that the request is consumed.
        assert!(check_response_structure(&response, ACS_URL, &pending, now).is_err());
    }

    #[test]
    fn rejects_unknown_in_response_to() {
        let pending = PendingRequests::default();
        let response = response_with(Some(SUCCESS), Some(ACS_URL), Some("unknown"));
        assert!(check_response_structure(&response, ACS_URL, &pending, Utc::now()).is_err());
    }

    #[test]
    fn rejects_expired_pending_request() {
        let now = Utc::now();
        let pending = PendingRequests::default();
        pending.register("req-1".to_string(), now - AUTHN_REQUEST_TTL - Duration::seconds(1));
        let response = response_with(Some(SUCCESS), Some(ACS_URL), Some("req-1"));
        assert!(check_response_structure(&response, ACS_URL, &pending, now).is_err());
    }

    #[test]
    fn rejects_missing_in_response_to() {
        let pending = PendingRequests::default();
        let response = response_with(Some(SUCCESS), Some(ACS_URL), None);
        assert!(check_response_structure(&response, ACS_URL, &pending, Utc::now()).is_err());
    }

    #[test]
    fn rejects_missing_status() {
        let now = Utc::now();
        let pending = PendingRequests::default();
        pending.register("req-1".to_string(), now);
        let response = response_with(None, Some(ACS_URL), Some("req-1"));
        assert!(check_response_structure(&response, ACS_URL, &pending, now).is_err());
    }

    #[test]
    fn rejects_failure_status_code() {
        let now = Utc::now();
        let pending = PendingRequests::default();
        pending.register("req-1".to_string(), now);
        let response =
            response_with(Some("urn:oasis:names:tc:SAML:2.0:status:Requester"), Some(ACS_URL), Some("req-1"));
        assert!(check_response_structure(&response, ACS_URL, &pending, now).is_err());
    }

    #[test]
    fn rejects_missing_destination() {
        let now = Utc::now();
        let pending = PendingRequests::default();
        pending.register("req-1".to_string(), now);
        let response = response_with(Some(SUCCESS), None, Some("req-1"));
        assert!(check_response_structure(&response, ACS_URL, &pending, now).is_err());
    }

    #[test]
    fn rejects_wrong_destination() {
        let now = Utc::now();
        let pending = PendingRequests::default();
        pending.register("req-1".to_string(), now);
        let response = response_with(Some(SUCCESS), Some("https://evil.example/acs"), Some("req-1"));
        assert!(check_response_structure(&response, ACS_URL, &pending, now).is_err());
    }

    #[test]
    fn xmlsec1_1_3_and_later_get_lax_key_search() {
        assert!(needs_lax_key_search("xmlsec1 1.3.13 (openssl)"));
        assert!(needs_lax_key_search("xmlsec1 1.3.0 (openssl)\n"));
        assert!(needs_lax_key_search("xmlsec1 2.0.1 (openssl)"));
    }

    #[test]
    fn xmlsec1_1_2_and_unreadable_versions_get_no_lax_key_search() {
        assert!(!needs_lax_key_search("xmlsec1 1.2.37 (openssl)"));
        assert!(!needs_lax_key_search("xmlsec1 1.2.41 (openssl)"));
        assert!(!needs_lax_key_search(""));
        assert!(!needs_lax_key_search("xmlsec1"));
        assert!(!needs_lax_key_search("xmlsec1 unknown"));
    }

    #[tokio::test]
    async fn a_failed_xmlsec1_version_read_is_asked_again_and_a_read_version_is_kept() {
        let cache = tokio::sync::OnceCell::new();

        let failed = lax_key_search_cached(&cache, || async { Err(std::io::Error::other("spawn failed")) }).await;
        assert!(!failed);
        assert_eq!(cache.get(), None);

        let read = lax_key_search_cached(&cache, || async { Ok("xmlsec1 1.3.13 (openssl)\n".to_string()) }).await;
        assert!(read);
        assert_eq!(cache.get(), Some(&true));

        let kept = lax_key_search_cached(&cache, || async { panic!("a kept version is not read again") }).await;
        assert!(kept);
    }

    #[tokio::test]
    async fn sign_ins_that_arrive_together_share_one_xmlsec1_version_read() {
        let cache = tokio::sync::OnceCell::new();
        let read_count = std::sync::atomic::AtomicUsize::new(0);
        let reads = &read_count;
        let read = move || async move {
            reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            Ok("xmlsec1 1.3.13 (openssl)\n".to_string())
        };

        let (first, second) = tokio::join!(lax_key_search_cached(&cache, read), lax_key_search_cached(&cache, read));

        assert!(first && second);
        assert_eq!(read_count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_version_read_still_running_at_its_limit_is_killed_and_failed() {
        let mut command = tokio::process::Command::new("sleep");
        command.arg("30");
        let started = std::time::Instant::now();

        let read = version_output_within(command, std::time::Duration::from_millis(200)).await;

        assert!(read.is_err());
        assert!(
            read.unwrap_err()
                .to_string()
                .contains("did not finish")
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn an_xmlsec1_version_run_that_fails_is_an_error_not_an_empty_version() {
        use std::os::unix::process::ExitStatusExt;
        let run = |code: i32, stdout: &str| std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: b"killed\n".to_vec(),
        };

        assert_eq!(version_text(run(0, "xmlsec1 1.3.13 (openssl)\n")).unwrap(), "xmlsec1 1.3.13 (openssl)\n");
        let failed = version_text(run(1, "")).unwrap_err();
        assert!(
            failed
                .to_string()
                .contains("killed"),
            "{failed}"
        );
    }

    fn signature(
        uri: &str,
        transforms: &[&str],
    ) -> String {
        let transforms: String = transforms
            .iter()
            .map(|algorithm| format!(r#"<ds:Transform Algorithm="{algorithm}"/>"#))
            .collect();
        format!(
            r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI="{uri}"><ds:Transforms>{transforms}</ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature>"#
        )
    }

    fn enveloped(uri: &str) -> String {
        signature(
            uri,
            &["http://www.w3.org/2000/09/xmldsig#enveloped-signature", "http://www.w3.org/2001/10/xml-exc-c14n#"],
        )
    }

    fn response(body: &str) -> String {
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response"><saml:Issuer>idp</saml:Issuer>{body}</samlp:Response>"#
        )
    }

    fn assertion(signature: &str) -> String {
        format!(
            r#"<saml:Assertion ID="_assertion"><saml:Issuer>idp</saml:Issuer>{signature}<saml:Subject/></saml:Assertion>"#
        )
    }

    fn response_answering(
        in_response_to: &str,
        body: &str,
    ) -> String {
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" InResponseTo="{in_response_to}"><saml:Issuer>idp</saml:Issuer>{body}</samlp:Response>"#
        )
    }

    fn signed_response_answering(in_response_to: &str) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .encode(response_answering(in_response_to, &assertion(&enveloped("#_assertion"))))
    }

    fn service(dir: &std::path::Path) -> SamlService {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        let cert_path = dir.join("idp.crt");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        SamlService::new(SamlConfig {
            idp_entity_id: "test-idp".to_string(),
            idp_sso_url: "https://idp.example.test/sso".to_string(),
            idp_slo_url: None,
            sp_entity_id: "test-sp".to_string(),
            sp_acs_url: ACS_URL.to_string(),
            idp_cert_path: cert_path
                .to_string_lossy()
                .to_string(),
            attribute_mapping: crate::auth::auth_config::SamlAttributeMapping::default(),
            role_mapping: HashMap::new(),
            default_role: None,
            require_encrypted_assertions: false,
            sign_requests: false,
            sp_key_path: None,
            sp_cert_path: None,
            graph_api: None,
            login_throttle: Default::default(),
        })
        .unwrap()
    }

    #[test]
    fn the_in_response_to_of_the_root_response_is_read() {
        let xml = format!(r#"<?xml version="1.0"?>{}"#, response_answering("_req-1", ""));

        assert_eq!(
            response_in_response_to(&xml)
                .unwrap()
                .as_deref(),
            Some("_req-1")
        );
    }

    #[test]
    fn an_in_response_to_below_the_root_is_not_read_as_the_responses() {
        let xml = response(
            r#"<saml:Assertion ID="_assertion"><saml:Subject><saml:SubjectConfirmation><saml:SubjectConfirmationData InResponseTo="_inner"/></saml:SubjectConfirmation></saml:Subject></saml:Assertion>"#,
        );

        assert_eq!(response_in_response_to(&xml).unwrap(), None);
    }

    #[tokio::test]
    async fn a_response_to_no_outstanding_request_is_refused_before_it_is_verified() {
        let dir = tempfile::tempdir().unwrap();
        let service = service(dir.path());

        let error = service
            .validate_response(&signed_response_answering("_unknown"))
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("does not match an outstanding AuthnRequest"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_response_that_fails_verification_leaves_its_request_outstanding() {
        let dir = tempfile::tempdir().unwrap();
        let service = service(dir.path());
        service
            .pending_requests
            .register("_req".to_string(), Utc::now());

        let error = service
            .validate_response(&signed_response_answering("_req"))
            .await
            .unwrap_err();

        assert!(
            !error
                .to_string()
                .contains("outstanding AuthnRequest"),
            "{error}"
        );
        assert!(
            service
                .pending_requests
                .is_outstanding("_req", Utc::now())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_response_is_refused_as_busy_while_every_verification_slot_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        let service = service(dir.path());
        service
            .pending_requests
            .register("_req".to_string(), Utc::now());
        let _taken = service
            .verifications
            .acquire_many(MAX_CONCURRENT_VERIFICATIONS as u32)
            .await
            .unwrap();

        let error = service
            .validate_response(&signed_response_answering("_req"))
            .await
            .unwrap_err();

        assert!(error.is::<SamlVerificationBusy>(), "{error}");
        assert!(
            service
                .pending_requests
                .is_outstanding("_req", Utc::now())
        );
    }

    #[test]
    fn xmlsec1_gets_only_path_from_the_gateway_environment() {
        let output = command_with_path_only("env")
            .output()
            .unwrap();

        let names: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| {
                line.split_once('=')
                    .map(|(name, _)| name.to_string())
            })
            .collect();
        assert_eq!(names, vec!["PATH".to_string()]);
    }

    #[tokio::test]
    async fn a_command_running_past_its_limit_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let finished = dir.path().join("finished");
        let mut command = tokio::process::Command::new("sh");
        command
            .arg("-c")
            .arg(format!("sleep 1; touch '{}'", finished.display()));
        let started = std::time::Instant::now();

        let error = output_within(command, std::time::Duration::from_millis(100))
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("did not finish"),
            "{error}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert!(!finished.exists());
    }

    #[test]
    fn a_signature_on_the_assertion_naming_it_covers_the_response() {
        let xml = response(&assertion(&enveloped("#_assertion")));
        assert_eq!(check_signature_covers_the_response(&xml).unwrap(), SignedElement::Assertion);
    }

    #[test]
    fn a_signature_on_the_response_naming_it_covers_the_response() {
        let xml = response(&format!("{}{}", enveloped("#_response"), assertion(&enveloped("#_assertion"))));
        assert_eq!(check_signature_covers_the_response(&xml).unwrap(), SignedElement::Response);
    }

    /// A signed assertion carrying `values` attribute values, each declaring its own namespaces
    /// as some identity providers do.
    fn assertion_with_values(values: usize) -> String {
        let value = r#"<saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">group</saml:AttributeValue>"#;
        format!(
            r#"<saml:Assertion ID="_assertion"><saml:Issuer>idp</saml:Issuer>{}<saml:Subject/><saml:AttributeStatement><saml:Attribute Name="groups">{}</saml:Attribute></saml:AttributeStatement></saml:Assertion>"#,
            enveloped("#_assertion"),
            value.repeat(values)
        )
    }

    #[test]
    fn a_response_with_many_attribute_values_is_within_the_limits() {
        // Namespaces declared on each value are in scope there only, so they do not add up.
        let xml = response(&assertion_with_values(2_000));
        assert_eq!(check_signature_covers_the_response(&xml).unwrap(), SignedElement::Assertion);
    }

    #[test]
    fn a_response_with_too_many_elements_is_refused() {
        let xml = response(&assertion_with_values(MAX_RESPONSE_ELEMENTS));
        let error = check_signature_covers_the_response(&xml).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("more than 10000 elements"),
            "{error}"
        );
    }

    #[test]
    fn an_element_with_too_many_attributes_is_refused() {
        let attributes: String = (0..=MAX_ATTRIBUTES_PER_ELEMENT)
            .map(|i| format!(r#" a{i}="v""#))
            .collect();
        let xml =
            response(&format!("<x:Pad xmlns:x=\"urn:pad\"{attributes}/>{}", assertion(&enveloped("#_assertion"))));
        let error = check_signature_covers_the_response(&xml).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("more than 32 attributes"),
            "{error}"
        );

        let within: String = (1..MAX_ATTRIBUTES_PER_ELEMENT)
            .map(|i| format!(r#" a{i}="v""#))
            .collect();
        let xml = response(&format!("<x:Pad xmlns:x=\"urn:pad\"{within}/>{}", assertion(&enveloped("#_assertion"))));
        assert_eq!(check_signature_covers_the_response(&xml).unwrap(), SignedElement::Assertion);
    }

    #[test]
    fn too_many_namespace_declarations_in_scope_are_refused() {
        // Declared on nested elements, so all of them are in scope at the innermost one.
        let open: String = (0..MAX_NAMESPACES_IN_SCOPE)
            .map(|i| format!(r#"<x:Pad xmlns:p{i}="urn:p:{i}">"#))
            .collect();
        let close = "</x:Pad>".repeat(MAX_NAMESPACES_IN_SCOPE);
        let xml = response(&format!(
            "<samlp:Extensions xmlns:x=\"urn:pad\">{open}{close}</samlp:Extensions>{}",
            assertion(&enveloped("#_assertion"))
        ));
        let error = check_signature_covers_the_response(&xml).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("more than 32 namespace declarations in scope"),
            "{error}"
        );

        // The same declarations on sibling elements are each in scope on their own element only.
        let siblings: String = (0..MAX_NAMESPACES_IN_SCOPE * 4)
            .map(|i| format!(r#"<x:Pad xmlns:p{i}="urn:p:{i}"/>"#))
            .collect();
        let xml = response(&format!(
            "<samlp:Extensions xmlns:x=\"urn:pad\">{siblings}</samlp:Extensions>{}",
            assertion(&enveloped("#_assertion"))
        ));
        assert_eq!(check_signature_covers_the_response(&xml).unwrap(), SignedElement::Assertion);
    }

    /// A response answering `answered` whose assertion's `SubjectConfirmationData` names
    /// `confirmed`, or that has none.
    fn response_confirming(
        answered: &str,
        confirmed: Option<&str>,
    ) -> Response {
        let confirmation = confirmed.map_or(String::new(), |request| {
            format!(
                r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{request}"/></saml:SubjectConfirmation>"#
            )
        });
        quick_xml::de::from_str(&format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" Version="2.0" IssueInstant="2026-12-12T00:00:00Z" InResponseTo="{answered}"><saml:Issuer>idp</saml:Issuer><saml:Assertion ID="_assertion" Version="2.0" IssueInstant="2026-12-12T00:00:00Z"><saml:Issuer>idp</saml:Issuer><saml:Subject><saml:NameID>alice</saml:NameID>{confirmation}</saml:Subject></saml:Assertion></samlp:Response>"#
        ))
        .unwrap()
    }

    #[test]
    fn an_assertion_signed_alone_that_names_the_request_its_response_answers_is_accepted() {
        let response = response_confirming("_request", Some("_request"));

        check_answered_request_is_signed(&response, SignedElement::Assertion).unwrap();
    }

    #[test]
    fn an_assertion_signed_alone_must_name_the_request_its_response_answers() {
        let response = response_confirming("_request", None);

        let error = check_answered_request_is_signed(&response, SignedElement::Assertion).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("does not name the AuthnRequest"),
            "{error}"
        );
    }

    #[test]
    fn an_assertion_naming_another_request_than_its_response_is_refused_however_it_is_signed() {
        for signed in [SignedElement::Assertion, SignedElement::Response] {
            let response = response_confirming("_second_request", Some("_first_request"));

            let error = check_answered_request_is_signed(&response, signed).unwrap_err();

            assert!(
                error
                    .to_string()
                    .contains("different AuthnRequest"),
                "{signed:?}: {error}"
            );
        }
    }

    #[test]
    fn a_signed_response_covers_its_request_without_one_named_in_its_assertion() {
        let response = response_confirming("_request", None);

        check_answered_request_is_signed(&response, SignedElement::Response).unwrap();
    }

    #[test]
    fn a_signed_response_carried_inside_the_response_is_refused() {
        let inner = r#"<samlp:Response ID="_idp_error">SIG<samlp:Status/></samlp:Response>"#
            .replace("SIG", &enveloped("#_idp_error"));
        let xml =
            response(&format!("<samlp:Extensions>{inner}</samlp:Extensions>{}", assertion(&enveloped("#_assertion"))));
        let error = check_signature_covers_the_response(&xml).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("another Response"),
            "{error}"
        );
    }

    #[test]
    fn a_first_signature_outside_the_response_and_its_assertion_is_refused() {
        let signed = format!(r#"<x:Signed xmlns:x="urn:other" ID="_other">{}</x:Signed>"#, enveloped("#_other"));
        let decoy = r#"<x:Signature xmlns:x="urn:other"/>"#;
        let xml = response(&format!("<samlp:Extensions>{signed}</samlp:Extensions>{}", assertion(decoy)));
        let error = check_signature_covers_the_response(&xml).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("first signature is not on the Response"),
            "{error}"
        );
    }

    #[test]
    fn a_signature_naming_another_element_is_refused() {
        let xml = response(&assertion(&enveloped("#_response")));
        let error = check_signature_covers_the_response(&xml).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not reference the element it is on"),
            "{error}"
        );
    }

    #[test]
    fn a_signature_with_two_references_is_refused() {
        let two = enveloped("#_assertion")
            .replace("</ds:SignedInfo>", r##"<ds:Reference URI="#_assertion"/></ds:SignedInfo>"##);
        let xml = response(&assertion(&two));
        let error = check_signature_covers_the_response(&xml).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("exactly one Reference, found 2"),
            "{error}"
        );
    }

    #[test]
    fn a_signature_with_an_xpath_transform_is_refused() {
        let xml = response(&assertion(&signature("#_assertion", &["http://www.w3.org/TR/1999/REC-xpath-19991116"])));
        let error = check_signature_covers_the_response(&xml).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("transform"),
            "{error}"
        );
    }

    #[test]
    fn an_id_given_twice_is_refused() {
        let xml = response(&format!(
            r#"<samlp:Extensions><x:Copy xmlns:x="urn:other" ID="_assertion"/></samlp:Extensions>{}"#,
            assertion(&enveloped("#_assertion"))
        ));
        let error = check_signature_covers_the_response(&xml).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("same ID"),
            "{error}"
        );
    }

    #[test]
    fn an_assertion_below_the_top_level_is_refused() {
        let xml = response(&format!("<samlp:Extensions>{}</samlp:Extensions>", assertion(&enveloped("#_assertion"))));
        let error = check_signature_covers_the_response(&xml).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("below the top level"),
            "{error}"
        );
    }

    #[test]
    fn a_response_without_a_signature_is_refused() {
        let xml = response(&assertion(""));
        let error = check_signature_covers_the_response(&xml).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not signed"),
            "{error}"
        );
    }

    #[test]
    fn a_comment_inside_a_name_id_or_attribute_value_does_not_cut_its_text_short() {
        let name_id: samael::schema::NameID = quick_xml::de::from_str(
            r#"<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">victim@example.test<!---->.evil.test</saml:NameID>"#,
        )
        .unwrap();
        let value: samael::attribute::AttributeValue = quick_xml::de::from_str(
            r#"<saml:AttributeValue xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">victim@example.test<!---->.evil.test</saml:AttributeValue>"#,
        )
        .unwrap();

        assert_eq!(name_id.value, "victim@example.test.evil.test");
        assert_eq!(value.value.as_deref(), Some("victim@example.test.evil.test"));
    }

    #[test]
    fn accepts_response_with_exactly_one_assertion() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
            <saml:Assertion ID="a1"></saml:Assertion>
        </samlp:Response>"#;
        assert!(reject_multiple_assertions(xml).is_ok());
    }

    #[test]
    fn rejects_response_with_no_assertion() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"></samlp:Response>"#;
        let error = reject_multiple_assertions(xml)
            .unwrap_err()
            .to_string();
        assert!(error.contains("found 0"), "{error}");
    }

    fn assert_refuses_encrypted_assertion(xml: &str) {
        let error = reject_multiple_assertions(xml)
            .unwrap_err()
            .to_string();
        assert!(error.contains("encrypted SAML assertions are not supported"), "{error}");
    }

    #[test]
    fn rejects_response_with_only_an_encrypted_assertion() {
        assert_refuses_encrypted_assertion(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
            <saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></saml:EncryptedAssertion>
        </samlp:Response>"#,
        );
    }

    #[test]
    fn rejects_response_with_an_encrypted_assertion_next_to_a_plain_one() {
        assert_refuses_encrypted_assertion(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
            <saml:Assertion ID="a1"></saml:Assertion>
            <saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></saml:EncryptedAssertion>
        </samlp:Response>"#,
        );
    }

    #[test]
    fn rejects_response_with_two_encrypted_assertions() {
        assert_refuses_encrypted_assertion(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
            <saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></saml:EncryptedAssertion>
            <saml:EncryptedAssertion/>
        </samlp:Response>"#,
        );
    }

    #[test]
    fn rejects_response_with_a_second_wrapped_assertion() {
        // Simulates an XML Signature Wrapping attempt: a genuine signed
        // Assertion alongside a second, forged one planted elsewhere in the
        // tree (e.g. inside an Extensions wrapper).
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
            <saml:Assertion ID="forged"></saml:Assertion>
            <samlp:Extensions>
                <saml:Assertion ID="genuine"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"></ds:Signature></saml:Assertion>
            </samlp:Extensions>
        </samlp:Response>"#;
        assert!(reject_multiple_assertions(xml).is_err());
    }

    #[test]
    fn rejects_response_with_self_closing_second_assertion() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
            <saml:Assertion ID="a1"></saml:Assertion>
            <saml:Assertion ID="a2"/>
        </samlp:Response>"#;
        assert!(reject_multiple_assertions(xml).is_err());
    }
    #[test]
    fn an_oversize_saml_response_is_refused_before_it_is_decoded() {
        let error = decode_saml_response(&"A".repeat(MAX_SAML_RESPONSE_BYTES + 1)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("too large"),
            "{error}"
        );
    }

    #[test]
    fn a_saml_response_at_the_limit_is_decoded_and_one_byte_over_is_refused() {
        use base64::Engine;
        let at_limit = base64::engine::general_purpose::STANDARD.encode(vec![b'a'; MAX_SAML_RESPONSE_BYTES / 4 * 3]);
        assert_eq!(at_limit.len(), MAX_SAML_RESPONSE_BYTES);
        assert_eq!(
            decode_saml_response(&at_limit)
                .unwrap()
                .len(),
            MAX_SAML_RESPONSE_BYTES / 4 * 3
        );
        let over = format!("{at_limit}A");
        assert!(decode_saml_response(&over).is_err());
    }

    #[test]
    fn an_ordinary_saml_response_is_decoded() {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode("<Response/>");
        assert_eq!(decode_saml_response(&encoded).unwrap(), "<Response/>");
    }
}
