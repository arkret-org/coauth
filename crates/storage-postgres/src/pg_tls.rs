//! PostgreSQL TLS configuration, Rustls connector, and credential redaction.
//!
//! `tokio-postgres` does not parse `verify-ca`, `verify-full`, `allow`,
//! `sslrootcert`, `sslcert`, or `sslkey`, and
//! `diesel_async::AsyncPgConnection::establish` hardcodes `NoTls`. This module
//! merges PostgreSQL URI parameters with explicit `DatabaseConfig` TLS settings,
//! constructs the matching `rustls` verifier/identity config, and establishes
//! TLS-capable `tokio-postgres` and `AsyncPgConnection` connections.

use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::{fmt, io};

use camino::{Utf8Path, Utf8PathBuf};
use diesel::ConnectionResult;
use diesel_async::AsyncPgConnection;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::config::SslMode as TokioSslMode;
use tokio_postgres::tls::{
    ChannelBinding, MakeTlsConnect, NoTls, NoTlsStream, TlsConnect, TlsStream,
};
use tokio_postgres::{Client, Config, Connection, Socket};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream as RustlsClientStream;

/// Effective libpq SSL mode resolved for a PostgreSQL connection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PgSslMode {
    /// Never attempt TLS.
    Disable,
    /// Try plaintext first, fall back to TLS when required by the server.
    Allow,
    /// Try TLS first, fall back to plaintext when the server declines TLS.
    #[default]
    Prefer,
    /// Require TLS without CA/hostname verification unless a CA is configured.
    Require,
    /// Require TLS and verify the server certificate against trusted CA roots.
    VerifyCa,
    /// Require TLS, verify CA roots, and verify the server hostname/IP SAN.
    VerifyFull,
}

impl PgSslMode {
    /// Parse a libpq `sslmode` parameter value.
    pub fn parse(value: &str) -> anyhow::Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "disable" => Ok(Self::Disable),
            "allow" => Ok(Self::Allow),
            "prefer" => Ok(Self::Prefer),
            "require" => Ok(Self::Require),
            "verify-ca" => Ok(Self::VerifyCa),
            "verify-full" => Ok(Self::VerifyFull),
            other => anyhow::bail!("unsupported PostgreSQL sslmode: {other:?}"),
        }
    }
}

/// Explicit TLS overrides supplied by configuration (e.g. `DatabaseConfig`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PgTlsOverrides {
    /// Optional explicit SSL mode.
    pub ssl_mode: Option<PgSslMode>,
    /// Inline PEM root CA certificates.
    pub ca_pem: Option<String>,
    /// File path to PEM root CA certificates.
    pub ca_file: Option<Utf8PathBuf>,
    /// Inline PEM client certificate chain.
    pub client_cert_pem: Option<String>,
    /// File path to PEM client certificate chain.
    pub client_cert_file: Option<Utf8PathBuf>,
    /// Inline PEM client private key.
    pub client_key_pem: Option<String>,
    /// File path to PEM client private key.
    pub client_key_file: Option<Utf8PathBuf>,
}

#[derive(Clone, Debug, Default)]
struct ResolvedTlsParams {
    ssl_mode: PgSslMode,
    ca_pem: Option<String>,
    ca_file: Option<Utf8PathBuf>,
    client_cert_pem: Option<String>,
    client_cert_file: Option<Utf8PathBuf>,
    client_key_pem: Option<String>,
    client_key_file: Option<Utf8PathBuf>,
}

/// Parsed PostgreSQL connection target paired with its effective TLS connector.
#[derive(Clone)]
pub struct PgTarget {
    pg_config: Config,
    fallback_tls_config: Option<Config>,
    tls: PgMakeTlsConnect,
    ssl_mode: PgSslMode,
}

impl fmt::Debug for PgTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgTarget")
            .field("ssl_mode", &self.ssl_mode)
            .finish_non_exhaustive()
    }
}

impl PgTarget {
    /// Parse a PostgreSQL URI or libpq key=value string using URI TLS settings.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        Self::parse_with_overrides(raw, &PgTlsOverrides::default())
    }

    /// Parse a PostgreSQL URI or libpq key=value string and merge explicit
    /// `DatabaseConfig`-level TLS overrides without allowing silent downgrade.
    pub fn parse_with_overrides(raw: &str, overrides: &PgTlsOverrides) -> anyhow::Result<Self> {
        let (sanitized_pg, params) = extract_and_merge_tls_params(raw, overrides)?;
        let pg_config = Config::from_str(&sanitized_pg).map_err(|error| {
            anyhow::anyhow!(
                "invalid PostgreSQL connection string ({}): {error}",
                redact_database_url(raw)
            )
        })?;
        let fallback_tls_config = if params.ssl_mode == PgSslMode::Allow {
            let mut cfg = pg_config.clone();
            cfg.ssl_mode(TokioSslMode::Require);
            Some(cfg)
        } else {
            None
        };
        let tls = PgMakeTlsConnect::from_params(&params)?;
        Ok(Self {
            pg_config,
            fallback_tls_config,
            tls,
            ssl_mode: params.ssl_mode,
        })
    }

    /// Effective SSL mode resolved for this target.
    pub fn ssl_mode(&self) -> PgSslMode {
        self.ssl_mode
    }

    /// Establish a raw `tokio-postgres` client and background connection.
    pub async fn connect_raw(
        &self,
    ) -> Result<(Client, Connection<Socket, PgTlsStream<Socket>>), tokio_postgres::Error> {
        match self.pg_config.connect(self.tls.clone()).await {
            Ok(connected) => Ok(connected),
            Err(first_err) if self.fallback_tls_config.is_some() => {
                let tls_cfg = self.fallback_tls_config.as_ref().expect("checked is_some");
                tls_cfg
                    .connect(self.tls.clone())
                    .await
                    .map_err(|_| first_err)
            }
            Err(error) => Err(error),
        }
    }

    /// Establish a `diesel-async` connection over the configured TLS transport.
    pub async fn establish_diesel(&self) -> ConnectionResult<AsyncPgConnection> {
        let (client, connection) = self.connect_raw().await.map_err(|error| {
            diesel::ConnectionError::BadConnection(format!("PostgreSQL connection failed: {error}"))
        })?;
        AsyncPgConnection::try_from_client_and_connection(client, connection).await
    }
}

/// Redact credentials from a PostgreSQL URI or connection string for safe logging.
pub fn redact_database_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
        if let Ok(mut parsed) = url::Url::parse(trimmed) {
            if parsed.password().is_some() {
                let _ = parsed.set_password(Some("REDACTED"));
            }
            let pairs: Vec<(String, String)> = parsed
                .query_pairs()
                .map(|(k, v)| {
                    if k.eq_ignore_ascii_case("password") {
                        (k.into_owned(), "REDACTED".to_owned())
                    } else {
                        (k.into_owned(), v.into_owned())
                    }
                })
                .collect();
            if !pairs.is_empty() {
                parsed.query_pairs_mut().clear().extend_pairs(pairs);
            }
            return parsed.to_string();
        }
        return "<redacted-postgres-uri>".to_owned();
    }
    "<redacted-postgres-conninfo>".to_owned()
}

fn extract_and_merge_tls_params(
    raw: &str,
    overrides: &PgTlsOverrides,
) -> anyhow::Result<(String, ResolvedTlsParams)> {
    let trimmed = raw.trim();
    let mut uri_ssl_mode: Option<PgSslMode> = None;
    let mut uri_ca_file: Option<Utf8PathBuf> = None;
    let mut uri_cert_file: Option<Utf8PathBuf> = None;
    let mut uri_key_file: Option<Utf8PathBuf> = None;

    let is_uri = trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://");
    let mut parsed_uri = if is_uri {
        Some(
            url::Url::parse(trimmed)
                .map_err(|error| anyhow::anyhow!("invalid PostgreSQL URI: {error}"))?,
        )
    } else {
        None
    };

    let mut kept_pairs: Vec<(String, String)> = Vec::new();
    if let Some(parsed) = parsed_uri.as_ref() {
        for (key, value) in parsed.query_pairs() {
            match key.as_ref() {
                "sslmode" => uri_ssl_mode = Some(PgSslMode::parse(&value)?),
                "sslrootcert" if !value.trim().is_empty() => {
                    uri_ca_file = Some(Utf8PathBuf::from(value.as_ref()));
                }
                "sslcert" if !value.trim().is_empty() => {
                    uri_cert_file = Some(Utf8PathBuf::from(value.as_ref()));
                }
                "sslkey" if !value.trim().is_empty() => {
                    uri_key_file = Some(Utf8PathBuf::from(value.as_ref()));
                }
                "sslrootcert" | "sslcert" | "sslkey" => {}
                _ => kept_pairs.push((key.into_owned(), value.into_owned())),
            }
        }
    } else {
        for (key, value) in parse_libpq_kv(trimmed)? {
            match key.as_str() {
                "sslmode" => uri_ssl_mode = Some(PgSslMode::parse(&value)?),
                "sslrootcert" if !value.trim().is_empty() => {
                    uri_ca_file = Some(Utf8PathBuf::from(value));
                }
                "sslcert" if !value.trim().is_empty() => {
                    uri_cert_file = Some(Utf8PathBuf::from(value));
                }
                "sslkey" if !value.trim().is_empty() => {
                    uri_key_file = Some(Utf8PathBuf::from(value));
                }
                "sslrootcert" | "sslcert" | "sslkey" => {}
                _ => kept_pairs.push((key, value)),
            }
        }
    }

    let ssl_mode = match (uri_ssl_mode, overrides.ssl_mode) {
        (Some(uri_mode), Some(cfg_mode)) if uri_mode != cfg_mode => {
            anyhow::bail!(
                "conflicting PostgreSQL TLS modes between URI ({uri_mode:?}) and configuration ({cfg_mode:?})"
            );
        }
        (Some(mode), _) | (None, Some(mode)) => mode,
        (None, None) => PgSslMode::Prefer,
    };

    anyhow::ensure!(
        !(overrides.ca_pem.is_some() && (overrides.ca_file.is_some() || uri_ca_file.is_some())),
        "database ssl_ca cannot be combined with ssl_ca_file or sslrootcert"
    );
    if let (Some(uri_ca), Some(cfg_ca)) = (&uri_ca_file, &overrides.ca_file)
        && uri_ca != cfg_ca
    {
        anyhow::bail!("conflicting PostgreSQL CA paths between URI sslrootcert and ssl_ca_file");
    }

    anyhow::ensure!(
        !(overrides.client_cert_pem.is_some()
            && (overrides.client_cert_file.is_some() || uri_cert_file.is_some())),
        "database ssl_certificate cannot be combined with ssl_certificate_file or sslcert"
    );
    if let (Some(uri_cert), Some(cfg_cert)) = (&uri_cert_file, &overrides.client_cert_file)
        && uri_cert != cfg_cert
    {
        anyhow::bail!(
            "conflicting PostgreSQL client certificate paths between URI sslcert and ssl_certificate_file"
        );
    }

    anyhow::ensure!(
        !(overrides.client_key_pem.is_some()
            && (overrides.client_key_file.is_some() || uri_key_file.is_some())),
        "database ssl_key cannot be combined with ssl_key_file or sslkey"
    );
    if let (Some(uri_key), Some(cfg_key)) = (&uri_key_file, &overrides.client_key_file)
        && uri_key != cfg_key
    {
        anyhow::bail!(
            "conflicting PostgreSQL client key paths between URI sslkey and ssl_key_file"
        );
    }

    let resolved = ResolvedTlsParams {
        ssl_mode,
        ca_pem: overrides.ca_pem.clone(),
        ca_file: overrides.ca_file.clone().or(uri_ca_file),
        client_cert_pem: overrides.client_cert_pem.clone(),
        client_cert_file: overrides.client_cert_file.clone().or(uri_cert_file),
        client_key_pem: overrides.client_key_pem.clone(),
        client_key_file: overrides.client_key_file.clone().or(uri_key_file),
    };

    let mapped_mode = match ssl_mode {
        PgSslMode::Disable | PgSslMode::Allow => "disable",
        PgSslMode::Prefer => "prefer",
        PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull => "require",
    };
    kept_pairs.push(("sslmode".to_owned(), mapped_mode.to_owned()));

    let sanitized = if let Some(parsed) = parsed_uri.as_mut() {
        parsed.query_pairs_mut().clear().extend_pairs(kept_pairs);
        parsed.to_string()
    } else {
        kept_pairs
            .into_iter()
            .map(|(k, v)| format!("{k}='{}'", escape_libpq_value(&v)))
            .collect::<Vec<_>>()
            .join(" ")
    };

    Ok((sanitized, resolved))
}

fn escape_libpq_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == '\\' || ch == '\'' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn parse_libpq_kv(input: &str) -> anyhow::Result<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' || c.is_whitespace() {
                break;
            }
            key.push(c);
            chars.next();
        }
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        anyhow::ensure!(
            chars.next() == Some('='),
            "invalid PostgreSQL connection option near {key:?}"
        );
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        let mut value = String::new();
        if chars.peek() == Some(&'\'') {
            chars.next();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    let escaped = chars.next().ok_or_else(|| {
                        anyhow::anyhow!("unterminated escape in connection string")
                    })?;
                    value.push(escaped);
                } else if c == '\'' {
                    closed = true;
                    break;
                } else {
                    value.push(c);
                }
            }
            anyhow::ensure!(closed, "unterminated quote in PostgreSQL connection string");
        } else {
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                value.push(c);
                chars.next();
            }
        }
        pairs.push((key, value));
    }
    Ok(pairs)
}

#[derive(Clone, Default)]
enum PgMakeTlsConnect {
    #[default]
    Disabled,
    Rustls(Arc<ClientConfig>),
}

impl PgMakeTlsConnect {
    fn from_params(params: &ResolvedTlsParams) -> anyhow::Result<Self> {
        if params.ssl_mode == PgSslMode::Disable {
            return Ok(Self::Disabled);
        }
        let has_cert = params.client_cert_pem.is_some() || params.client_cert_file.is_some();
        let has_key = params.client_key_pem.is_some() || params.client_key_file.is_some();
        anyhow::ensure!(
            has_cert == has_key,
            "PostgreSQL client certificate and key must both be set or both omitted"
        );

        let provider = CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));

        let has_explicit_ca = params.ca_pem.is_some()
            || params
                .ca_file
                .as_deref()
                .is_some_and(|p| p.as_str() != "system");
        let verify_ca = matches!(params.ssl_mode, PgSslMode::VerifyCa | PgSslMode::VerifyFull)
            || has_explicit_ca;
        let verify_hostname = params.ssl_mode == PgSslMode::VerifyFull;

        let verifier: Arc<dyn ServerCertVerifier> = if !verify_ca {
            Arc::new(NoVerifyServerCertVerifier(Arc::clone(&provider)))
        } else if has_explicit_ca {
            let roots =
                load_explicit_root_store(params.ca_pem.as_deref(), params.ca_file.as_deref())?;
            let inner =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                    .build()
                    .map_err(|error| {
                        anyhow::anyhow!("failed to build PostgreSQL TLS verifier: {error}")
                    })?;
            if verify_hostname {
                inner
            } else {
                Arc::new(VerifyCaOnlyVerifier(inner))
            }
        } else {
            let inner: Arc<dyn ServerCertVerifier> = Arc::new(
                rustls_platform_verifier::Verifier::new(Arc::clone(&provider)).map_err(
                    |error| anyhow::anyhow!("failed to initialize platform TLS verifier: {error}"),
                )?,
            );
            if verify_hostname {
                inner
            } else {
                Arc::new(VerifyCaOnlyVerifier(inner))
            }
        };

        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| anyhow::anyhow!("failed to configure TLS protocol versions: {error}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier);

        let config = if has_cert {
            let certs = load_client_certificates(
                params.client_cert_pem.as_deref(),
                params.client_cert_file.as_deref(),
            )?;
            let key = load_client_private_key(
                params.client_key_pem.as_deref(),
                params.client_key_file.as_deref(),
            )?;
            builder.with_client_auth_cert(certs, key).map_err(|error| {
                anyhow::anyhow!("invalid PostgreSQL client certificate/key: {error}")
            })?
        } else {
            builder.with_no_client_auth()
        };

        Ok(Self::Rustls(Arc::new(config)))
    }
}

fn load_explicit_root_store(
    ca_pem: Option<&str>,
    ca_file: Option<&Utf8Path>,
) -> anyhow::Result<RootCertStore> {
    let pem_bytes = match (ca_pem, ca_file) {
        (Some(inline), None) => inline.as_bytes().to_vec(),
        (None, Some(path)) => std::fs::read(path.as_std_path()).map_err(|error| {
            anyhow::anyhow!("failed to read PostgreSQL CA file {path}: {error}")
        })?,
        _ => anyhow::bail!("expected either inline ssl_ca or ssl_ca_file"),
    };
    let certs = parse_pem_certificates(&pem_bytes, "CA")?;
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    anyhow::ensure!(added > 0, "PostgreSQL CA contained no valid certificates");
    Ok(roots)
}

fn load_client_certificates(
    cert_pem: Option<&str>,
    cert_file: Option<&Utf8Path>,
) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let pem_bytes = match (cert_pem, cert_file) {
        (Some(inline), None) => inline.as_bytes().to_vec(),
        (None, Some(path)) => std::fs::read(path.as_std_path()).map_err(|error| {
            anyhow::anyhow!("failed to read PostgreSQL client cert {path}: {error}")
        })?,
        _ => anyhow::bail!("expected either inline ssl_certificate or ssl_certificate_file"),
    };
    parse_pem_certificates(&pem_bytes, "client")
}

fn load_client_private_key(
    key_pem: Option<&str>,
    key_file: Option<&Utf8Path>,
) -> anyhow::Result<PrivateKeyDer<'static>> {
    let pem_bytes = match (key_pem, key_file) {
        (Some(inline), None) => inline.as_bytes().to_vec(),
        (None, Some(path)) => std::fs::read(path.as_std_path()).map_err(|error| {
            anyhow::anyhow!("failed to read PostgreSQL client key {path}: {error}")
        })?,
        _ => anyhow::bail!("expected either inline ssl_key or ssl_key_file"),
    };
    PrivateKeyDer::from_pem_slice(&pem_bytes)
        .map_err(|error| anyhow::anyhow!("invalid PEM PostgreSQL client private key: {error}"))
}

fn parse_pem_certificates(
    pem_bytes: &[u8],
    label: &str,
) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert =
            item.map_err(|error| anyhow::anyhow!("invalid PEM {label} certificate: {error}"))?;
        certs.push(cert);
    }
    anyhow::ensure!(
        !certs.is_empty(),
        "PostgreSQL {label} PEM contained no certificates"
    );
    Ok(certs)
}

#[derive(Debug)]
struct VerifyCaOnlyVerifier(Arc<dyn ServerCertVerifier>);

impl ServerCertVerifier for VerifyCaOnlyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        match self
            .0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Ok(verified) => Ok(verified),
            Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            Err(err) => Err(err),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct NoVerifyServerCertVerifier(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerifyServerCertVerifier {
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
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

enum PgTlsConnect {
    Disabled,
    Rustls {
        hostname: String,
        connector: TlsConnector,
    },
}

enum PgTlsFuture<S> {
    Disabled,
    Connect(Box<tokio_rustls::Connect<S>>),
    InvalidHostname(Option<io::Error>),
}

impl<S> Future for PgTlsFuture<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    type Output = io::Result<PgTlsStream<S>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut *self {
            Self::Disabled => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TLS disabled by configuration",
            ))),
            Self::Connect(inner) => Pin::new(inner.as_mut())
                .poll(cx)
                .map_ok(|stream| PgTlsStream::Rustls(Box::new(stream))),
            Self::InvalidHostname(error) => Poll::Ready(Err(error
                .take()
                .expect("PgTlsFuture polled after completion"))),
        }
    }
}

impl<S> TlsConnect<S> for PgTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type Error = io::Error;
    type Future = PgTlsFuture<S>;

    fn connect(self, stream: S) -> Self::Future {
        match self {
            Self::Disabled => PgTlsFuture::Disabled,
            Self::Rustls {
                hostname,
                connector,
            } => match ServerName::try_from(hostname) {
                Ok(server_name) => {
                    PgTlsFuture::Connect(Box::new(connector.connect(server_name, stream)))
                }
                Err(error) => PgTlsFuture::InvalidHostname(Some(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    error,
                ))),
            },
        }
    }
}

impl<S> MakeTlsConnect<S> for PgMakeTlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type TlsConnect = PgTlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, hostname: &str) -> Result<Self::TlsConnect, Self::Error> {
        match self {
            Self::Disabled => {
                let mut no_tls = NoTls;
                let _ = <NoTls as MakeTlsConnect<S>>::make_tls_connect(&mut no_tls, hostname);
                Ok(PgTlsConnect::Disabled)
            }
            Self::Rustls(config) => Ok(PgTlsConnect::Rustls {
                hostname: hostname.to_owned(),
                connector: TlsConnector::from(Arc::clone(config)),
            }),
        }
    }
}

/// PostgreSQL socket stream wrapper carrying either plaintext or Rustls state.
pub enum PgTlsStream<S> {
    /// Unencrypted stream when TLS is disabled or not negotiated.
    Plain(NoTlsStream),
    /// Rustls-encrypted PostgreSQL stream.
    Rustls(Box<RustlsClientStream<S>>),
}

impl<S> AsyncRead for PgTlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_read(cx, buf),
            Self::Rustls(inner) => Pin::new(&mut **inner).poll_read(cx, buf),
        }
    }
}

impl<S> AsyncWrite for PgTlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_write(cx, buf),
            Self::Rustls(inner) => Pin::new(&mut **inner).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_flush(cx),
            Self::Rustls(inner) => Pin::new(&mut **inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_shutdown(cx),
            Self::Rustls(inner) => Pin::new(&mut **inner).poll_shutdown(cx),
        }
    }
}

impl<S> TlsStream for PgTlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn channel_binding(&self) -> ChannelBinding {
        match self {
            Self::Plain(inner) => inner.channel_binding(),
            Self::Rustls(inner) => {
                let (_, session) = inner.get_ref();
                let Some(certs) = session.peer_certificates() else {
                    return ChannelBinding::none();
                };
                let Some(end_entity) = certs.first() else {
                    return ChannelBinding::none();
                };
                match certificate_signature_digest(end_entity.as_ref()) {
                    Some(ChannelBindingHash::Sha256) => ChannelBinding::tls_server_end_point(
                        Sha256::digest(end_entity.as_ref()).to_vec(),
                    ),
                    Some(ChannelBindingHash::Sha384) => ChannelBinding::tls_server_end_point(
                        Sha384::digest(end_entity.as_ref()).to_vec(),
                    ),
                    Some(ChannelBindingHash::Sha512) => ChannelBinding::tls_server_end_point(
                        Sha512::digest(end_entity.as_ref()).to_vec(),
                    ),
                    None => ChannelBinding::none(),
                }
            }
        }
    }
}

enum ChannelBindingHash {
    Sha256,
    Sha384,
    Sha512,
}

fn certificate_signature_digest(der: &[u8]) -> Option<ChannelBindingHash> {
    let (_, cert_seq) = read_der_tlv(der, 0x30)?;
    let (after_tbs, _) = read_der_tlv(cert_seq, 0x30)?;
    let (_, sig_alg_seq) = read_der_tlv(after_tbs, 0x30)?;
    let (_, oid_bytes) = read_der_tlv(sig_alg_seq, 0x06)?;
    match oid_bytes {
        [0x2b, 0x0e, 0x03, 0x02, 0x1a]
        | [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05 | 0x0b]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] => Some(ChannelBindingHash::Sha256),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03] => Some(ChannelBindingHash::Sha384),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]
        | [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]
        | [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04] => Some(ChannelBindingHash::Sha512),
        _ => None,
    }
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag != expected_tag {
        return None;
    }
    let (&len_byte, rest) = rest.split_first()?;
    let (len, body) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), rest)
    } else {
        let num_bytes = usize::from(len_byte & 0x7f);
        if num_bytes == 0 || num_bytes > std::mem::size_of::<usize>() || rest.len() < num_bytes {
            return None;
        }
        let (len_bytes, tail) = rest.split_at(num_bytes);
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        (len, tail)
    };
    if body.len() < len {
        return None;
    }
    let (content, rem) = body.split_at(len);
    Some((rem, content))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_database_config_overrides_with_uri() {
        let overrides = PgTlsOverrides {
            ssl_mode: Some(PgSslMode::VerifyFull),
            ca_file: Some(Utf8PathBuf::from("/etc/ssl/pg-ca.pem")),
            ..Default::default()
        };
        let (sanitized, resolved) = extract_and_merge_tls_params(
            "postgres://coauth:secret@db.internal:5432/coauth?application_name=coauth",
            &overrides,
        )
        .unwrap();
        assert_eq!(resolved.ssl_mode, PgSslMode::VerifyFull);
        assert_eq!(
            resolved.ca_file.as_deref(),
            Some(Utf8Path::new("/etc/ssl/pg-ca.pem"))
        );
        assert!(sanitized.contains("sslmode=require"));
        assert!(Config::from_str(&sanitized).is_ok());
    }

    #[test]
    fn rejects_conflicting_ssl_modes_without_silent_downgrade() {
        let overrides = PgTlsOverrides {
            ssl_mode: Some(PgSslMode::VerifyFull),
            ..Default::default()
        };
        let err = extract_and_merge_tls_params(
            "postgres://coauth:secret@db.internal:5432/coauth?sslmode=disable",
            &overrides,
        )
        .unwrap_err();
        assert!(err.to_string().contains("conflicting PostgreSQL TLS modes"));
    }

    #[test]
    fn redact_database_url_hides_credentials() {
        let redacted = redact_database_url(
            "postgres://coauth:supersecret@db.internal:5432/coauth?sslmode=verify-full",
        );
        assert!(!redacted.contains("supersecret"));
        assert!(redacted.contains("REDACTED"));
    }
}
