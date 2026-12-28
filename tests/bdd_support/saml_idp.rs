//! A SAML identity provider stand-in: starts a sign-in at the gateway and answers it with a signed
//! assertion, signed by the identity provider key the scenario fixture wrote unless a [`Signer`]
//! says otherwise.

use std::io::Read;
use std::path::Path;
use std::process::Command;

use base64::Engine;
use reqwest::header::LOCATION;

const NAME_ID_CLAIM: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier";
const NAME_CLAIM: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";
const EMAIL_CLAIM: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress";
const ROLE_CLAIM: &str = "http://schemas.microsoft.com/ws/2008/06/identity/claims/role";

/// The gateway's answer to an assertion.
pub struct AcsAnswer {
    pub status: u16,
    pub set_cookies: Vec<String>,
    pub body: String,
}

/// Starts a SAML sign-in at the gateway on `port` and returns the AuthnRequest's ID.
async fn start_sign_in(
    client: &reqwest::Client,
    port: u16,
) -> String {
    let response = client
        .get(format!("http://127.0.0.1:{port}/api/saml/login"))
        .send()
        .await
        .expect("start the SAML sign-in");
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_else(|| panic!("the sign-in redirects to the identity provider; it answered {}", response.status()))
        .to_string();
    let request = location
        .split("SAMLRequest=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .expect("a SAMLRequest in the redirect");
    let decoded = urlencoding::decode(request).expect("a URL-encoded SAMLRequest");
    let deflated = base64::engine::general_purpose::STANDARD
        .decode(decoded.as_bytes())
        .expect("a base64 SAMLRequest");
    let mut xml = String::new();
    flate2::read::DeflateDecoder::new(deflated.as_slice())
        .read_to_string(&mut xml)
        .expect("a deflated AuthnRequest");
    let after_id = xml
        .split(" ID=\"")
        .nth(1)
        .expect("an ID in the AuthnRequest");
    after_id
        .split('"')
        .next()
        .expect("a closing quote")
        .to_string()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn attribute(
    name: &str,
    values: &[String],
) -> String {
    let values: String = values
        .iter()
        .map(|value| format!("<saml:AttributeValue>{}</saml:AttributeValue>", escape(value)))
        .collect();
    format!("<saml:Attribute Name=\"{name}\">{values}</saml:Attribute>")
}

#[derive(Clone, Copy)]
pub enum AssertionLayout {
    SameStatement,
    SecondStatement,
    RepeatedAttribute,
    RepeatedUserId,
    UserIdInSecondStatement,
    RepeatedUsername,
    RepeatedEmail,
    UserIdOnlyInSecondStatement,
}

/// The key that signs an assertion and what its `KeyInfo` carries.
#[derive(Clone, Copy)]
pub enum Signer {
    /// The identity provider's key, with its certificate in `KeyInfo`.
    IdentityProvider,
    /// The identity provider's key, with no `KeyInfo`.
    IdentityProviderWithoutKeyInfo,
    /// The sender's own RSA key, carried in `KeyInfo` as a `KeyValue`, with the identity
    /// provider's certificate copied into a comment.
    EmbeddedKey,
    /// The sender's own key, with its own certificate for the identity provider's host name in
    /// `KeyInfo`.
    EmbeddedCertificate,
    /// Nobody: the assertion's signature is left unsigned, and an error response with no
    /// assertion, signed by the identity provider's key, is placed in the response's
    /// `Extensions` ahead of it.
    WrappedErrorResponse,
}

/// The `SignatureMethod` and `KeyInfo` of the signature template for `signer`.
fn signature_parts(
    base_dir: &Path,
    signer: Signer,
) -> (&'static str, String) {
    match signer {
        Signer::IdentityProvider | Signer::EmbeddedCertificate => {
            ("ecdsa-sha256", "<ds:KeyInfo><ds:X509Data/></ds:KeyInfo>".to_string())
        }
        Signer::IdentityProviderWithoutKeyInfo | Signer::WrappedErrorResponse => ("ecdsa-sha256", String::new()),
        Signer::EmbeddedKey => {
            let pem =
                std::fs::read_to_string(base_dir.join("idp.crt")).expect("read the identity provider certificate");
            let certificate: String = pem
                .lines()
                .filter(|line| !line.starts_with("-----"))
                .collect();
            (
                "rsa-sha256",
                format!(
                    "<ds:KeyInfo><ds:KeyValue/></ds:KeyInfo><!--<ds:X509Certificate>{certificate}</ds:X509Certificate>-->"
                ),
            )
        }
    }
}

/// An enveloped signature template over the element whose `ID` is `reference`.
fn signature_template(
    reference: &str,
    signature_method: &str,
    key_info: &str,
) -> String {
    format!(
        r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#{signature_method}"/><ds:Reference URI="#{reference}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue>{key_info}</ds:Signature>"##
    )
}

/// An error response with no assertion, signed by the identity provider's key, without its XML
/// declaration.
fn signed_error_response(base_dir: &Path) -> String {
    let issued = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let signature = signature_template("_idp_error", "ecdsa-sha256", "<ds:KeyInfo><ds:X509Data/></ds:KeyInfo>");
    let unsigned = format!(
        r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_idp_error" Version="2.0" IssueInstant="{issued}"><saml:Issuer>https://idp.example.test</saml:Issuer>{signature}<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/></samlp:Status></samlp:Response>"##
    );
    let signed = sign(base_dir, &unsigned, Signer::IdentityProvider);
    let start = signed
        .find("<samlp:Response")
        .expect("the signed error response");
    signed[start..].to_string()
}

fn template(
    port: u16,
    in_response_to: &str,
    subject: &str,
    roles: &[String],
    layout: AssertionLayout,
    (signature_method, key_info): (&str, String),
) -> String {
    let now = chrono::Utc::now();
    let issued = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let expires = (now + chrono::Duration::minutes(5)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let not_before = (now - chrono::Duration::minutes(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut attributes = vec![
        attribute(NAME_ID_CLAIM, &[subject.to_string()]),
        attribute(NAME_CLAIM, &[subject.to_string()]),
        attribute(EMAIL_CLAIM, &[format!("{subject}@example.test")]),
    ];
    let mut second_statement = String::new();
    let other = [format!("{subject}-other")];
    match layout {
        AssertionLayout::RepeatedUserId => attributes.push(attribute(NAME_ID_CLAIM, &other)),
        AssertionLayout::UserIdInSecondStatement => {
            second_statement =
                format!("<saml:AttributeStatement>{}</saml:AttributeStatement>", attribute(NAME_ID_CLAIM, &other));
        }
        AssertionLayout::RepeatedUsername => attributes.push(attribute(NAME_CLAIM, &other)),
        AssertionLayout::RepeatedEmail => attributes.push(attribute(EMAIL_CLAIM, &other)),
        AssertionLayout::UserIdOnlyInSecondStatement => {
            attributes.remove(0);
            second_statement =
                format!("<saml:AttributeStatement>{}</saml:AttributeStatement>", attribute(NAME_ID_CLAIM, &other));
        }
        _ => {}
    }
    if !roles.is_empty() {
        match layout {
            AssertionLayout::SameStatement => attributes.push(attribute(ROLE_CLAIM, roles)),
            AssertionLayout::SecondStatement => {
                second_statement =
                    format!("<saml:AttributeStatement>{}</saml:AttributeStatement>", attribute(ROLE_CLAIM, roles));
            }
            AssertionLayout::RepeatedUserId
            | AssertionLayout::UserIdInSecondStatement
            | AssertionLayout::RepeatedUsername
            | AssertionLayout::RepeatedEmail
            | AssertionLayout::UserIdOnlyInSecondStatement => attributes.push(attribute(ROLE_CLAIM, roles)),
            AssertionLayout::RepeatedAttribute => {
                attributes.extend(
                    roles
                        .iter()
                        .map(|role| attribute(ROLE_CLAIM, std::slice::from_ref(role))),
                );
            }
        }
    }
    let attributes: String = attributes.concat();
    let signature = signature_template("_assertion", signature_method, &key_info);
    format!(
        r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response" Version="2.0" IssueInstant="{issued}" Destination="http://localhost:{port}/api/saml/acs" InResponseTo="{in_response_to}"><saml:Issuer>https://idp.example.test</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_assertion" Version="2.0" IssueInstant="{issued}"><saml:Issuer>https://idp.example.test</saml:Issuer>{signature}<saml:Subject><saml:NameID>{subject}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="{in_response_to}" NotOnOrAfter="{expires}" Recipient="http://localhost:{port}/api/saml/acs"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{expires}"><saml:AudienceRestriction><saml:Audience>http://localhost:{port}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement>{attributes}</saml:AttributeStatement>{second_statement}</saml:Assertion></samlp:Response>"##,
        subject = escape(subject),
    )
}

/// The key arguments xmlsec1 signs with for `signer`. xmlsec1 1.3 writes a `KeyValue` only when
/// told to.
fn signing_key(
    base_dir: &Path,
    signer: Signer,
) -> Vec<String> {
    let idp_key = base_dir.join("idp.key");
    match signer {
        Signer::IdentityProvider | Signer::WrappedErrorResponse => vec![
            "--privkey-pem".to_string(),
            format!(
                "{},{}",
                idp_key.display(),
                base_dir
                    .join("idp.crt")
                    .display()
            ),
        ],
        Signer::IdentityProviderWithoutKeyInfo => vec!["--privkey-pem".to_string(), idp_key.display().to_string()],
        Signer::EmbeddedKey => {
            let key = openssl::rsa::Rsa::generate(2048).expect("an RSA key of the sender's own");
            let path = base_dir.join("embedded.key");
            std::fs::write(
                &path,
                key.private_key_to_pem()
                    .expect("the sender's key as PEM"),
            )
            .expect("write the sender's key");
            vec![
                "--privkey-pem".to_string(),
                path.display().to_string(),
                "--enabled-key-data".to_string(),
                "key-value,rsa".to_string(),
            ]
        }
        Signer::EmbeddedCertificate => {
            let key = rcgen::KeyPair::generate().expect("a key of the sender's own");
            let cert = rcgen::CertificateParams::new(vec!["idp.example.test".to_string()])
                .expect("certificate parameters for the identity provider's host name")
                .self_signed(&key)
                .expect("a certificate of the sender's own");
            let key_path = base_dir.join("embedded-cert.key");
            let cert_path = base_dir.join("embedded-cert.crt");
            std::fs::write(&key_path, key.serialize_pem()).expect("write the sender's key");
            std::fs::write(&cert_path, cert.pem()).expect("write the sender's certificate");
            vec!["--privkey-pem".to_string(), format!("{},{}", key_path.display(), cert_path.display())]
        }
    }
}

/// `--lax-key-search` on xmlsec1 1.3 and later, which need it to sign with the given key;
/// 1.2 refuses the option.
fn lax_key_search() -> Option<&'static str> {
    let output = Command::new("xmlsec1")
        .arg("--version")
        .output()
        .expect("run xmlsec1 --version");
    assert!(output.status.success(), "xmlsec1 --version failed: {}", String::from_utf8_lossy(&output.stderr));
    let version = String::from_utf8_lossy(&output.stdout);
    let mut parts = version
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .split('.')
        .map(str::parse::<u32>);
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) if (major, minor) >= (1, 3) => Some("--lax-key-search"),
        (Some(Ok(_)), Some(Ok(_))) => None,
        _ => panic!("unreadable xmlsec1 version: {version}"),
    }
}

fn sign(
    base_dir: &Path,
    unsigned: &str,
    signer: Signer,
) -> String {
    let unsigned_path = base_dir.join("idp-unsigned.xml");
    let signed_path = base_dir.join("idp-signed.xml");
    std::fs::write(&unsigned_path, unsigned).expect("write the unsigned response");
    let output = Command::new("xmlsec1")
        .arg("--sign")
        .args(lax_key_search())
        .args(signing_key(base_dir, signer))
        .args([
            "--id-attr:ID",
            "urn:oasis:names:tc:SAML:2.0:assertion:Assertion",
            "--id-attr:ID",
            "urn:oasis:names:tc:SAML:2.0:protocol:Response",
            "--output",
        ])
        .arg(&signed_path)
        .arg(&unsigned_path)
        .output()
        .expect("run xmlsec1 to sign the assertion");
    assert!(output.status.success(), "xmlsec1 could not sign: {}", String::from_utf8_lossy(&output.stderr));
    std::fs::read_to_string(&signed_path).expect("read the signed response")
}

/// Completes a SAML sign-in of `subject` whose assertion carries `roles` as its role claim, none
/// when empty, signed as `signer` says, and returns the gateway's answer to the assertion.
pub async fn sign_in(
    base_dir: &Path,
    port: u16,
    subject: &str,
    roles: &[String],
    layout: AssertionLayout,
    signer: Signer,
) -> AcsAnswer {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("an HTTP client");
    let request_id = start_sign_in(&client, port).await;
    let unsigned = template(port, &request_id, subject, roles, layout, signature_parts(base_dir, signer));
    let signed = match signer {
        Signer::WrappedErrorResponse => unsigned.replacen(
            "</saml:Issuer>",
            &format!("</saml:Issuer><samlp:Extensions>{}</samlp:Extensions>", signed_error_response(base_dir)),
            1,
        ),
        _ => sign(base_dir, &unsigned, signer),
    };
    post_response(&client, port, &signed).await
}

/// Completes a SAML sign-in of `subject`, then starts a second sign-in and sends the first one's
/// signed response again with its `InResponseTo` changed to the second sign-in's request, as
/// someone holding a captured response would, and returns the gateway's answer to that post.
pub async fn resend_around_another_sign_in(
    base_dir: &Path,
    port: u16,
    subject: &str,
) -> AcsAnswer {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("an HTTP client");
    let first_request = start_sign_in(&client, port).await;
    let unsigned = template(
        port,
        &first_request,
        subject,
        &[],
        AssertionLayout::SameStatement,
        signature_parts(base_dir, Signer::IdentityProvider),
    );
    let signed = sign(base_dir, &unsigned, Signer::IdentityProvider);
    let first = post_response(&client, port, &signed).await;
    assert_eq!(first.status, 200, "the first sign-in completes: {}", first.body);
    let second_request = start_sign_in(&client, port).await;
    let resent = signed.replacen(
        &format!(r#"InResponseTo="{first_request}""#),
        &format!(r#"InResponseTo="{second_request}""#),
        1,
    );
    assert_ne!(resent, signed, "the response's own InResponseTo is rewritten");
    post_response(&client, port, &resent).await
}

/// Posts `signed` to the gateway's ACS on `port` as the browser does.
async fn post_response(
    client: &reqwest::Client,
    port: u16,
    signed: &str,
) -> AcsAnswer {
    let form =
        format!("SAMLResponse={}", urlencoding::encode(&base64::engine::general_purpose::STANDARD.encode(signed)));
    let response = client
        .post(format!("http://127.0.0.1:{port}/api/saml/acs"))
        .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .expect("POST the signed SAML response");
    AcsAnswer {
        status: response.status().as_u16(),
        set_cookies: response
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(str::to_string)
            .collect(),
        body: response
            .text()
            .await
            .unwrap_or_default(),
    }
}
