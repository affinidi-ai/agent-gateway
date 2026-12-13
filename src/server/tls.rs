use anyhow::{Context, Result};
use rustls::ServerConfig;
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls_pemfile::{certs, private_key};
use rustls_pki_types::CertificateDer;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use crate::config::types::DirectClientAuthMode;

/// Optional client-certificate (mTLS) configuration for the inbound
/// listener. When `Some`, the TLS handshake will request a client
/// certificate; when [`DirectClientAuthMode::Required`], handshakes
/// without a presented cert fail at the TLS layer.
///
/// Per-channel `MtlsAuthConfig` still decides whether a given channel
/// requires the cert and how to bind it to an identity.
#[derive(Clone)]
pub struct DirectClientAuth {
    pub mode: DirectClientAuthMode,
    /// Trusted CA roots used to validate client cert chains.
    pub ca_certs: Vec<CertificateDer<'static>>,
}

const CLASSICAL_KX_GROUPS: [&dyn SupportedKxGroup; 3] =
    [aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1, aws_lc_rs::kx_group::SECP384R1];

fn provider_with_kx_groups(post_quantum: [&'static dyn SupportedKxGroup; 2]) -> CryptoProvider {
    CryptoProvider {
        kx_groups: post_quantum
            .into_iter()
            .chain(CLASSICAL_KX_GROUPS)
            .collect(),
        ..aws_lc_rs::default_provider()
    }
}

/// The rustls crypto provider for TLS the gateway terminates: aws-lc-rs
/// with ML-KEM-1024, X25519MLKEM768, then classical groups.
pub fn server_crypto_provider() -> CryptoProvider {
    provider_with_kx_groups([aws_lc_rs::kx_group::MLKEM1024, aws_lc_rs::kx_group::X25519MLKEM768])
}

/// The rustls crypto provider for TLS the gateway originates: aws-lc-rs
/// with X25519MLKEM768, ML-KEM-1024, then classical groups.
///
/// rustls sends a key share only for the first group, so the widely deployed
/// hybrid goes first to avoid a HelloRetryRequest; a server that prefers
/// ML-KEM-1024 still selects it from the supported groups.
pub fn client_crypto_provider() -> CryptoProvider {
    provider_with_kx_groups([aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::MLKEM1024])
}

/// Installs [`client_crypto_provider`] as the process-wide default, used by
/// clients built without an explicit provider (reqwest among them).
pub fn install_crypto_provider() -> Result<(), Arc<CryptoProvider>> {
    client_crypto_provider().install_default()
}

/// Load TLS certificates and private key from PEM files
pub fn load_tls_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ServerConfig>> {
    load_server_config(cert_path, key_path, None)
}

/// Load server config (public for axum_proxy).
///
/// When `client_auth` is `Some` and the mode is not `Disabled`, the
/// resulting `ServerConfig` will request (Optional) or require (Required)
/// a client certificate during the TLS handshake, validated against the
/// supplied CA roots via `WebPkiClientVerifier`.
pub fn load_server_config(
    cert_path: &Path,
    key_path: &Path,
    client_auth: Option<DirectClientAuth>,
) -> Result<Arc<ServerConfig>> {
    // Load certificate chain
    let cert_file =
        File::open(cert_path).with_context(|| format!("Failed to open certificate file: {:?}", cert_path))?;
    let mut cert_reader = BufReader::new(cert_file);
    let cert_chain: Vec<_> = certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .context("Failed to parse certificate chain")?;

    if cert_chain.is_empty() {
        anyhow::bail!("No certificates found in {:?}", cert_path);
    }

    // Load private key
    let key_file = File::open(key_path).with_context(|| format!("Failed to open private key file: {:?}", key_path))?;
    let mut key_reader = BufReader::new(key_file);
    let key = private_key(&mut key_reader)
        .context("Failed to parse private key")?
        .ok_or_else(|| anyhow::anyhow!("No private key found in {:?}", key_path))?;

    let provider = Arc::new(server_crypto_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .context("Failed to select TLS protocol versions")?;
    let config = match client_auth {
        None
        | Some(DirectClientAuth {
            mode: DirectClientAuthMode::Disabled,
            ..
        }) => builder
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
            .context("Failed to build TLS configuration")?,
        Some(DirectClientAuth { mode, ca_certs }) => {
            if ca_certs.is_empty() {
                anyhow::bail!(
                    "client_auth.direct = {:?} requires at least one CA certificate (kind=Ca) in the certificate store",
                    mode
                );
            }
            let mut roots = rustls::RootCertStore::empty();
            for der in &ca_certs {
                roots
                    .add(der.clone())
                    .context("Failed to add client CA certificate to root store")?;
            }
            let verifier_builder =
                rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            let verifier = match mode {
                DirectClientAuthMode::Optional => verifier_builder
                    .allow_unauthenticated()
                    .build()
                    .context("Failed to build optional client cert verifier")?,
                DirectClientAuthMode::Required => verifier_builder
                    .build()
                    .context("Failed to build required client cert verifier")?,
                DirectClientAuthMode::Disabled => unreachable!(),
            };
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(cert_chain, key)
                .context("Failed to build TLS configuration with client auth")?
        }
    };

    Ok(Arc::new(config))
}

/// Create a TLS client configuration for upstream connections
#[allow(dead_code)]
pub fn create_client_tls_config(verify: bool) -> Result<Arc<rustls::ClientConfig>> {
    let mut root_store = rustls::RootCertStore::empty();

    if verify {
        // Load system root certificates
        let certs = rustls_native_certs::load_native_certs();
        for cert in certs.certs {
            root_store.add(cert).ok();
        }
    } else {
        // Disable certificate verification (not recommended for production)
        tracing::warn!("TLS certificate verification is disabled for upstream connections");
    }

    let config = rustls::ClientConfig::builder_with_provider(Arc::new(client_crypto_provider()))
        .with_safe_default_protocol_versions()
        .context("Failed to select TLS protocol versions")?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
    use rustls::{HandshakeKind, NamedGroup};

    fn provider_with(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
        Arc::new(CryptoProvider {
            kx_groups: groups.to_vec(),
            ..aws_lc_rs::default_provider()
        })
    }

    /// Completes one handshake in memory and returns the group both sides agreed on
    /// and whether the server needed a HelloRetryRequest.
    async fn negotiated_group(
        client_provider: Arc<CryptoProvider>,
        server_provider: Arc<CryptoProvider>,
    ) -> (NamedGroup, HandshakeKind) {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let server = ServerConfig::builder_with_provider(server_provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], PrivatePkcs8KeyDer::from(key.serialize_der()).into())
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(certificate.der().clone())
            .unwrap();
        let client = rustls::ClientConfig::builder_with_provider(client_provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let (client_stream, server_stream) = tokio::join!(
            connector.connect(ServerName::try_from("localhost").unwrap(), client_io),
            acceptor.accept(server_io)
        );
        let client_stream = client_stream.unwrap();
        let client_connection = client_stream.get_ref().1;
        let client_group = client_connection
            .negotiated_key_exchange_group()
            .unwrap()
            .name();
        let server_group = server_stream
            .unwrap()
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name();
        assert_eq!(client_group, server_group);
        (
            client_group,
            client_connection
                .handshake_kind()
                .unwrap(),
        )
    }

    fn group_names(provider: &CryptoProvider) -> Vec<NamedGroup> {
        provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect()
    }

    #[test]
    fn server_provider_offers_mlkem1024_first_then_hybrid_then_classical() {
        assert_eq!(
            group_names(&server_crypto_provider()),
            vec![
                NamedGroup::MLKEM1024,
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
    }

    #[test]
    fn client_provider_offers_hybrid_first_then_mlkem1024_then_classical() {
        assert_eq!(
            group_names(&client_crypto_provider()),
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::MLKEM1024,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
    }

    #[tokio::test]
    async fn client_negotiates_mlkem1024_with_a_server_offering_only_it() {
        let server = provider_with(&[aws_lc_rs::kx_group::MLKEM1024]);
        let (group, _) = negotiated_group(Arc::new(client_crypto_provider()), server).await;
        assert_eq!(group, NamedGroup::MLKEM1024);
    }

    #[tokio::test]
    async fn client_negotiates_the_hybrid_with_a_hybrid_server_without_a_hello_retry() {
        let server = provider_with(&[aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519]);
        let (group, kind) = negotiated_group(Arc::new(client_crypto_provider()), server).await;
        assert_eq!(group, NamedGroup::X25519MLKEM768);
        assert_eq!(kind, HandshakeKind::Full);
    }

    #[tokio::test]
    async fn client_falls_back_to_a_classical_group_with_a_classical_server() {
        let server = provider_with(&[aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1]);
        let (group, _) = negotiated_group(Arc::new(client_crypto_provider()), server).await;
        assert_eq!(group, NamedGroup::X25519);
    }

    #[tokio::test]
    async fn server_negotiates_mlkem1024_with_a_client_offering_it_first() {
        let client = provider_with(&[
            aws_lc_rs::kx_group::MLKEM1024,
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
        ]);
        let (group, kind) = negotiated_group(client, Arc::new(server_crypto_provider())).await;
        assert_eq!(group, NamedGroup::MLKEM1024);
        assert_eq!(kind, HandshakeKind::Full);
    }

    #[tokio::test]
    async fn server_negotiates_mlkem1024_with_a_client_offering_only_it() {
        let client = provider_with(&[aws_lc_rs::kx_group::MLKEM1024]);
        let (group, _) = negotiated_group(client, Arc::new(server_crypto_provider())).await;
        assert_eq!(group, NamedGroup::MLKEM1024);
    }

    #[tokio::test]
    async fn gateway_client_and_server_negotiate_the_hybrid_without_a_hello_retry() {
        let (group, kind) =
            negotiated_group(Arc::new(client_crypto_provider()), Arc::new(server_crypto_provider())).await;
        assert_eq!(group, NamedGroup::X25519MLKEM768);
        assert_eq!(kind, HandshakeKind::Full);
    }

    #[tokio::test]
    async fn server_accepts_a_classical_client() {
        let client = provider_with(&[aws_lc_rs::kx_group::SECP384R1]);
        let (group, _) = negotiated_group(client, Arc::new(server_crypto_provider())).await;
        assert_eq!(group, NamedGroup::secp384r1);
    }
}
