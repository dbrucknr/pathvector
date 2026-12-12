//! Management API security: where the gRPC server listens, whether it uses
//! mutual TLS, and which clients may change state.
//!
//! [`ManagementListener::load`] checks `[daemon.management]` and reads the
//! certificate files once, at startup. Changing either takes a restart.
//!
//! | Part | Module |
//! |---|---|
//! | Rules (no I/O): RPC classification, identities, authorization | `access` |
//! | Server adapter: certificate names and the request gate | `gate` |
//! | Server adapter: counting requests refused for their size | `too_large` |
//! | Server adapter: a panicking handler is a required task lost | `catch_panic` |
//! | Startup adapter: configuration and PEM files | here |

pub(crate) mod access;
mod catch_panic;
mod gate;
pub(crate) mod lifecycle;
mod too_large;

#[cfg(test)]
mod tests;

use std::{
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, pem::PemObject as _},
};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};

use crate::config::{ManagementConfig, ManagementTlsConfig};
use access::{AccessPolicy, PolicyError};
pub(crate) use catch_panic::{CatchPanic, HandlerPanics};
pub(crate) use gate::AccessGate;
pub(crate) use lifecycle::Lifecycle;
pub(crate) use too_large::CountTooLarge;

/// A client that connects and then says nothing must not hold a handshake open.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Mutual TLS, loaded and checked. Holds the private key, and has no `Debug`
/// that could print it.
pub(crate) struct MutualTls {
    pub(crate) server: ServerTlsConfig,
    pub(crate) policy: Arc<AccessPolicy>,
}

/// How the management server listens.
pub(crate) struct ManagementListener {
    pub(crate) address: SocketAddr,
    pub(crate) reflection: bool,
    /// `None` is plaintext with no authentication.
    pub(crate) tls: Option<MutualTls>,
    /// Closed by the shutdown sequence: from then on a change is refused.
    pub(crate) lifecycle: Lifecycle,
}

/// Why `[daemon.management]` cannot be used. The daemon does not start.
#[derive(Debug)]
pub(crate) enum ManagementError {
    /// A non-loopback address with neither `tls` nor `allow_insecure`.
    Exposed(SocketAddr),
    /// `allow_insecure` together with `tls`.
    InsecureWithTls,
    Policy(PolicyError),
    Read(PathBuf, std::io::Error),
    /// A CA file that holds no usable certificate, or one that does not parse.
    ClientCa(PathBuf, String),
    /// The server certificate and key cannot be used together.
    Tls(String),
}

impl fmt::Display for ManagementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exposed(address) => write!(
                f,
                "the management API would listen on {address}, which is not a loopback address. \
                 Configure mutual TLS in [daemon.management.tls], or set \
                 `allow_insecure = true` to serve it in plaintext without authentication"
            ),
            Self::InsecureWithTls => f.write_str(
                "`allow_insecure` has no meaning with [daemon.management.tls]; remove one",
            ),
            Self::Policy(e) => write!(f, "{e}"),
            Self::Read(path, e) => write!(f, "cannot read {}: {e}", path.display()),
            Self::ClientCa(path, why) => {
                write!(f, "client_ca {}: {why}", path.display())
            }
            Self::Tls(why) => write!(f, "cannot use the server certificate and key: {why}"),
        }
    }
}

impl std::error::Error for ManagementError {}

impl ManagementListener {
    /// Checks the configuration and reads the certificate files. Relative
    /// paths are taken from `base`, the directory of the configuration file.
    pub(crate) fn load(
        config: &ManagementConfig,
        port: u16,
        base: &Path,
    ) -> Result<Self, ManagementError> {
        let address = SocketAddr::new(config.address, port);
        let tls = match &config.tls {
            Some(_) if config.allow_insecure => return Err(ManagementError::InsecureWithTls),
            Some(tls) => Some(load_tls(tls, base)?),
            None if config.address.is_loopback() || config.allow_insecure => None,
            None => return Err(ManagementError::Exposed(address)),
        };
        Ok(Self {
            address,
            reflection: config.reflection,
            tls,
            lifecycle: Lifecycle::default(),
        })
    }

    /// Whether anyone on another host can change state without authenticating.
    pub(crate) fn is_exposed_without_authentication(&self) -> bool {
        self.tls.is_none() && !self.address.ip().is_loopback()
    }
}

fn load_tls(config: &ManagementTlsConfig, base: &Path) -> Result<MutualTls, ManagementError> {
    let policy = AccessPolicy::new(
        config.read_clients.iter().cloned(),
        config.write_clients.iter().cloned(),
    )
    .map_err(ManagementError::Policy)?;

    let read = |path: &Path| {
        let path = base.join(path);
        std::fs::read(&path).map_err(|e| ManagementError::Read(path, e))
    };
    let certificate = read(&config.certificate)?;
    let private_key = read(&config.private_key)?;
    let client_ca = read(&config.client_ca)?;
    check_ca_bundle(&client_ca)
        .map_err(|why| ManagementError::ClientCa(base.join(&config.client_ca), why))?;

    // Test builds link a second rustls crypto provider, and with two, rustls
    // refuses to pick one. An error means a provider is already installed.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let server = ServerTlsConfig::new()
        .identity(Identity::from_pem(certificate, private_key))
        .client_ca_root(Certificate::from_pem(client_ca))
        .timeout(HANDSHAKE_TIMEOUT);
    // Builds the TLS acceptor now, so a bad certificate or a key that does not
    // match it stops startup rather than the server task.
    Server::builder()
        .tls_config(server.clone())
        .map_err(|e| ManagementError::Tls(error_chain(&e)))?;

    Ok(MutualTls {
        server,
        policy: Arc::new(policy),
    })
}

/// Every certificate in the bundle must be usable. The TLS library would
/// silently skip a broken one, which during a CA rotation would lock out the
/// clients it signed.
fn check_ca_bundle(pem: &[u8]) -> Result<(), String> {
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(pem) {
        let certificate = certificate.map_err(|e| e.to_string())?;
        roots.add(certificate).map_err(|e| e.to_string())?;
    }
    if roots.is_empty() {
        return Err("no certificate found".to_owned());
    }
    Ok(())
}

/// `tonic`'s transport error says only "transport error"; the reason is in its
/// sources.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}
