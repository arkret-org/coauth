//! Verify the public TLS terminator enforces PQ-hybrid TLS 1.3
//! (`X25519MLKEM768`) and rejects classical-only fallback when required by the
//! deployment profile.

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use coauth_config::ArkretConfig;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use rustls_platform_verifier::BuilderVerifierExt as _;

const IO_TIMEOUT: Duration = Duration::from_secs(3);

fn client_with_platform_verifier(hybrid: bool, tls12: bool) -> Result<Arc<ClientConfig>> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = if hybrid {
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768]
    } else {
        vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
        ]
    };
    let versions = if tls12 {
        &[&rustls::version::TLS12][..]
    } else {
        &[&rustls::version::TLS13][..]
    };
    Ok(Arc::new(
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)?
            .with_platform_verifier()?
            .with_no_client_auth(),
    ))
}

fn handshake(
    address: SocketAddr,
    host: &str,
    config: Arc<ClientConfig>,
) -> Result<ClientConnection, std::io::Error> {
    let mut socket = TcpStream::connect_timeout(&address, IO_TIMEOUT)?;
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    let name = ServerName::try_from(host.to_owned()).map_err(std::io::Error::other)?;
    let mut connection = ClientConnection::new(config, name).map_err(std::io::Error::other)?;
    while connection.is_handshaking() {
        connection.complete_io(&mut socket)?;
    }
    Ok(connection)
}

fn require_rejection(result: Result<ClientConnection, std::io::Error>) -> Result<()> {
    match result {
        Ok(_) => bail!("public TLS endpoint accepts classical-only TLS"),
        Err(error) => {
            // A timeout, certificate failure or reset does not prove that the
            // server enforces its policy. Require a TLS policy rejection.
            let policy_rejection = matches!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::AlertReceived(
                    rustls::AlertDescription::HandshakeFailure
                        | rustls::AlertDescription::InsufficientSecurity
                        | rustls::AlertDescription::ProtocolVersion
                ))
            );
            ensure!(
                policy_rejection,
                "TLS rejection probe was inconclusive: {error}"
            );
            Ok(())
        }
    }
}

fn verify_address_with_configs(
    address: SocketAddr,
    host: &str,
    hybrid_config: Arc<ClientConfig>,
    classical_tls13_config: Arc<ClientConfig>,
    classical_tls12_config: Arc<ClientConfig>,
) -> Result<()> {
    let connection =
        handshake(address, host, hybrid_config).context("public PQ-hybrid TLS handshake failed")?;
    ensure!(
        connection.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        "TLS 1.3 required"
    );
    ensure!(
        connection
            .negotiated_key_exchange_group()
            .is_some_and(|group| group.name() == rustls::NamedGroup::X25519MLKEM768),
        "X25519MLKEM768 required"
    );
    require_rejection(handshake(address, host, classical_tls13_config))?;
    require_rejection(handshake(address, host, classical_tls12_config))?;
    Ok(())
}

fn verify_public_endpoint(base: &url::Url) -> Result<()> {
    ensure!(base.scheme() == "https", "public TLS probe requires HTTPS");
    let host = base.host_str().context("public URL has no host")?;
    let port = base
        .port_or_known_default()
        .context("public URL has no port")?;
    let addresses: Vec<_> = (host, port).to_socket_addrs()?.collect();
    ensure!(
        !addresses.is_empty(),
        "public TLS endpoint resolved no addresses"
    );
    let hybrid_config = client_with_platform_verifier(true, false)?;
    let classical_tls13_config = client_with_platform_verifier(false, false)?;
    let classical_tls12_config = client_with_platform_verifier(false, true)?;
    for address in addresses {
        verify_address_with_configs(
            address,
            host,
            hybrid_config.clone(),
            classical_tls13_config.clone(),
            classical_tls12_config.clone(),
        )?;
    }
    Ok(())
}

/// Actively probe the deployment's public TLS terminator when the deployment
/// profile requires PQ-hybrid TLS (`high_security_organization` or
/// `sovereign_deployment`), `development_mode` is off, and no deployment probe
/// outcome (`ARKRET_PQ_TLS_DEPLOYMENT_PROBE`) was already injected.
pub async fn verify_deployment(
    arkret_config: ArkretConfig,
    public_base_url: url::Url,
    development_mode: bool,
) {
    if !arkret_config.deployment_profile.requires_pq_hybrid_tls()
        || development_mode
        || arkret_config.pq_hybrid_tls_probe_configured()
    {
        return;
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    for attempt in 1..=12 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let target = public_base_url.clone();
        let result = tokio::time::timeout(
            remaining.min(Duration::from_secs(15)),
            tokio::task::spawn_blocking(move || verify_public_endpoint(&target)),
        )
        .await;
        match result {
            Ok(Ok(Ok(()))) => {
                arkret_config.set_pq_hybrid_tls_probe_verified();
                tracing::info!(
                    group = coauth_config::PQ_HYBRID_TLS_REQUIRED_GROUP,
                    "public TLS deployment probe verified; classical TLS 1.3 and TLS 1.2 rejected"
                );
                return;
            }
            result => {
                tracing::warn!(
                    attempt,
                    error = ?result,
                    "public TLS deployment probe failed; readiness remains fail-closed"
                );
            }
        }
        if attempt < 12 {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            tokio::time::sleep(remaining.min(Duration::from_secs(3))).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_rejection_only_accepts_tls_alerts() {
        let alert = std::io::Error::other(rustls::Error::AlertReceived(
            rustls::AlertDescription::HandshakeFailure,
        ));
        assert!(require_rejection(Err(alert)).is_ok());

        let timeout = std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out");
        assert!(require_rejection(Err(timeout)).is_err());
    }

    #[test]
    fn pq_probe_clients_construct_with_platform_verifier() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        assert!(client_with_platform_verifier(true, false).is_ok());
        assert!(client_with_platform_verifier(false, false).is_ok());
        assert!(client_with_platform_verifier(false, true).is_ok());
    }
}
