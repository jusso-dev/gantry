//! Verified TLS to servers that are not spoken to over HTTP.

use std::sync::Arc;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

use gantry_services::net_guard::extra_authorities;

use crate::error::{CoreError, CoreResult};

/// A connector that accepts only certificates from the authorities in `ca_pem`. If there are none,
/// from those that everything else in Gantry trusts.
pub(crate) fn tls_connector(ca_pem: Option<&str>) -> CoreResult<TlsConnector> {
    let mut roots = RootCertStore::empty();
    match ca_pem.map(str::trim).filter(|pem| !pem.is_empty()) {
        Some(pem) => {
            for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                certificate
                    .map_err(|e| e.to_string())
                    .and_then(|c| roots.add(c).map_err(|e| e.to_string()))
                    .map_err(|e| {
                        CoreError::InvalidInput(format!("a CA certificate cannot be used: {e}"))
                    })?;
            }
            if roots.is_empty() {
                return Err(CoreError::InvalidInput(
                    "the CA certificates contain no certificate in PEM format".to_string(),
                ));
            }
        }
        None => {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let extra = CertificateDer::pem_slice_iter(extra_authorities().unwrap_or_default());
            roots.add_parsable_certificates(extra.flatten());
        }
    }
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::Internal(format!("TLS cannot be set up: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}
