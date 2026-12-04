use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, ring as ring_provider, verify_tls12_signature,
    verify_tls13_signature,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, ServerConfig,
    SignatureScheme,
};
use tokio_rustls::TlsAcceptor;

/// Validated client TLS configuration shared across connections.
#[derive(Debug, Clone)]
pub struct ClientTlsConfig {
    pub config: Arc<ClientConfig>,
    pub server_name: ServerName<'static>,
}

/// Validates server TLS flags without performing filesystem I/O.
pub fn validate_server_tls_args(
    tls_cert: Option<&Path>,
    tls_key: Option<&Path>,
    tls_self_signed: bool,
) -> io::Result<()> {
    match (tls_cert, tls_key, tls_self_signed) {
        (Some(_), None, _) | (None, Some(_), _) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tls-cert and --tls-key must be specified together",
        )),
        (Some(_), Some(_), true) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tls-self-signed cannot be combined with --tls-cert or --tls-key",
        )),
        _ => Ok(()),
    }
}

/// Builds a pure-Rust (`rustls` + `ring`) TLS acceptor when server TLS is enabled.
pub fn build_server_tls_acceptor(
    listen: SocketAddr,
    tls_cert: Option<&Path>,
    tls_key: Option<&Path>,
    tls_self_signed: bool,
) -> io::Result<Option<TlsAcceptor>> {
    validate_server_tls_args(tls_cert, tls_key, tls_self_signed)?;

    let (certs, key) = match (tls_cert, tls_key, tls_self_signed) {
        (Some(cert_path), Some(key_path), false) => load_cert_and_key(cert_path, key_path)?,
        (None, None, true) => generate_self_signed_cert_and_key(listen)?,
        (None, None, false) => return Ok(None),
        _ => unreachable!("validated above"),
    };

    let config = ServerConfig::builder_with_provider(ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| io::Error::other(format!("failed to configure TLS versions: {err}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid TLS certificate or private key: {err}"),
            )
        })?;

    Ok(Some(TlsAcceptor::from(Arc::new(config))))
}

/// Validates client TLS flags before opening any network sockets.
pub fn validate_client_tls_args(
    tls: bool,
    tls_insecure: bool,
    tls_ca: Option<&Path>,
    tls_server_name: Option<&str>,
) -> io::Result<()> {
    if !tls && (tls_insecure || tls_ca.is_some() || tls_server_name.is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tls-insecure, --tls-ca, and --tls-server-name require --tls",
        ));
    }
    if tls_insecure && tls_ca.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tls-insecure and --tls-ca are mutually exclusive",
        ));
    }
    if let Some(name) = tls_server_name {
        parse_server_name(name)?;
    }
    Ok(())
}

/// Builds a pure-Rust (`rustls` + `ring`) client TLS configuration when `--tls` is enabled.
pub fn build_client_tls_config(
    connect: SocketAddr,
    tls: bool,
    tls_insecure: bool,
    tls_ca: Option<&Path>,
    tls_server_name: Option<&str>,
) -> io::Result<Option<ClientTlsConfig>> {
    validate_client_tls_args(tls, tls_insecure, tls_ca, tls_server_name)?;
    if !tls {
        return Ok(None);
    }

    let provider = ring_crypto_provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| io::Error::other(format!("failed to configure TLS versions: {err}")))?;

    let config = if tls_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyServerCert::new(&provider)))
            .with_no_client_auth()
    } else if let Some(ca_path) = tls_ca {
        let roots = load_ca_store(ca_path)?;
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        let roots = load_default_roots();
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    let server_name = match tls_server_name {
        Some(name) => parse_server_name(name)?,
        None => ServerName::from(connect.ip()),
    };

    Ok(Some(ClientTlsConfig {
        config: Arc::new(config),
        server_name,
    }))
}

// Pure-Rust `ring` is explicitly selected to avoid C TLS dependencies (`aws-lc-rs`).
#[allow(deprecated)]
fn ring_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(ring_provider::default_provider())
}

fn parse_server_name(name: &str) -> io::Result<ServerName<'static>> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TLS server name must not be empty",
        ));
    }
    ServerName::try_from(trimmed.to_owned()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS server name: {name}"),
        )
    })
}

fn generate_self_signed_cert_and_key(
    listen: SocketAddr,
) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let mut subject_alt_names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    let listen_ip = listen.ip().to_string();
    if !subject_alt_names.contains(&listen_ip) {
        subject_alt_names.push(listen_ip);
    }

    let certified = rcgen::generate_simple_self_signed(subject_alt_names).map_err(|err| {
        io::Error::other(format!(
            "failed to generate self-signed TLS certificate: {err}"
        ))
    })?;
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    Ok((vec![cert_der], key_der))
}

fn load_cert_and_key(
    cert_path: &Path,
    key_path: &Path,
) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs = load_pem_certs(cert_path, "TLS certificate")?;
    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "failed to load TLS private key from {}: {err}",
                key_path.display()
            ),
        )
    })?;
    Ok((certs, key))
}

fn load_pem_certs(path: &Path, label: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    let iter = CertificateDer::pem_file_iter(path).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("failed to read {label} from {}: {err}", path.display()),
        )
    })?;
    let mut certs = Vec::new();
    for item in iter {
        let cert = item.map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid PEM {label} in {}: {err}", path.display()),
            )
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("no certificates found in {}", path.display()),
        ));
    }
    Ok(certs)
}

fn load_ca_store(ca_path: &Path) -> io::Result<RootCertStore> {
    let certs = load_pem_certs(ca_path, "TLS CA certificate")?;
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid CA certificate in {}: {err}", ca_path.display()),
            )
        })?;
    }
    Ok(roots)
}

fn load_default_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// Skips certificate chain and hostname checks when `--tls-insecure` is requested,
/// while still checking handshake signatures against the peer's presented key.
#[derive(Debug)]
struct NoVerifyServerCert {
    supported: WebPkiSupportedAlgorithms,
}

impl NoVerifyServerCert {
    fn new(provider: &CryptoProvider) -> Self {
        Self {
            supported: provider.signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for NoVerifyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}
