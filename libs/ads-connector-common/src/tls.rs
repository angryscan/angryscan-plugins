//! Unified `rustls` + `ring` TLS client builder for connector plugins.

use std::sync::Arc;
use std::time::Duration;

use ads_plugin_sdk::SdkError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

/// TLS configuration shared across HTTP, SQL, and `NoSQL` connector plugins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsConfig {
    /// Optional custom root CA certificate(s) in PEM format.
    pub ca_cert_pem: Option<String>,
    /// Explicit opt-in to disable TLS certificate verification (default: `false`).
    pub tls_insecure_skip_verify: bool,
}

/// Explicit, opt-in certificate verifier used ONLY when `tls_insecure_skip_verify = true`.
#[derive(Debug)]
struct NoCertificateVerification {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a [`rustls::ClientConfig`] strictly backed by the `ring` crypto provider.
pub fn build_rustls_client_config(cfg: &TlsConfig) -> Result<Arc<ClientConfig>, SdkError> {
    // Workspace policy mandates the pure-Rust `ring` crypto provider (`aws-lc-rs` is banned in `deny.toml`).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| SdkError::io(format!("failed to configure TLS protocol versions: {err}")))?;

    if cfg.tls_insecure_skip_verify {
        let config = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification { provider }))
            .with_no_client_auth();
        return Ok(Arc::new(config));
    }

    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        // Ignore individual malformed/unsupported OS certificates.
        let _ = roots.add(cert);
    }

    if let Some(ca_pem) = cfg.ca_cert_pem.as_deref() {
        let mut parsed_count = 0usize;
        for cert_res in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            let cert = cert_res.map_err(|err| {
                SdkError::invalid_argument(format!("invalid custom CA PEM certificate: {err}"))
            })?;
            roots.add(cert).map_err(|err| {
                SdkError::invalid_argument(format!("failed to add custom CA certificate: {err}"))
            })?;
            parsed_count += 1;
        }
        if parsed_count == 0 {
            return Err(SdkError::invalid_argument(
                "custom CA PEM contained no valid X.509 certificates",
            ));
        }
    }

    let config = builder.with_root_certificates(roots).with_no_client_auth();
    Ok(Arc::new(config))
}

/// Builds a [`reqwest::Client`] using [`build_rustls_client_config`].
pub fn build_reqwest_client(
    timeout: Duration,
    tls_cfg: &TlsConfig,
    follow_redirects: bool,
) -> Result<reqwest::Client, SdkError> {
    let tls_config = build_rustls_client_config(tls_cfg)?;
    let redirect_policy = if follow_redirects {
        reqwest::redirect::Policy::default()
    } else {
        reqwest::redirect::Policy::none()
    };

    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(redirect_policy)
        .tls_backend_preconfigured(Arc::unwrap_or_clone(tls_config))
        .build()
        .map_err(|err| SdkError::io(format!("failed to build HTTP client: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBQTCB9KADAgECAhRG8MnugLf10tITpkbbNjkw719vTjAFBgMrZXAwJzElMCMG
A1UEAwwcYWRzLWNvbm5lY3Rvci1jb21tb24tdGVzdC1jYTAeFw0yNjEyMjIwNTQ2
NTdaFw0zNjEyMTkwNTQ2NTdaMCcxJTAjBgNVBAMMHGFkcy1jb25uZWN0b3ItY29t
bW9uLXRlc3QtY2EwKjAFBgMrZXADIQDaIjCqI0csdU01wB6GrdRuqfoMkvNJm3b5
+DyLUo1jP6MyMDAwHQYDVR0OBBYEFJfrhYD8SqjUmOW6kTYcDdWQhDwaMA8GA1Ud
EwEB/wQFMAMBAf8wBQYDK2VwA0EAdaipraTHacb/UKHFDmOAgM+g7R9FdPaW2D9q
uISJKtl+l3GPp60t+nKPuuMvlfyqKdhYDE5mMgW8OzgZZsFWAg==
-----END CERTIFICATE-----
";

    #[test]
    fn default_config_disables_insecure_skip_verify() {
        let cfg = TlsConfig::default();
        assert!(!cfg.tls_insecure_skip_verify);
        assert!(cfg.ca_cert_pem.is_none());
    }

    #[test]
    fn rejects_invalid_ca_pem() {
        for bad_pem in [
            "not-a-valid-pem-certificate",
            "",
            "   \n\t  ",
            &format!(
                "{TEST_CA_PEM}\n-----BEGIN CERTIFICATE-----\ncorrupt\n-----END CERTIFICATE-----"
            ),
        ] {
            let cfg = TlsConfig {
                ca_cert_pem: Some(bad_pem.to_owned()),
                tls_insecure_skip_verify: false,
            };
            assert!(
                build_rustls_client_config(&cfg).is_err(),
                "expected PEM rejection for input: {bad_pem:?}"
            );
        }
    }

    #[test]
    fn parses_valid_custom_self_signed_ca_pem() {
        let cfg = TlsConfig {
            ca_cert_pem: Some(String::from(TEST_CA_PEM)),
            tls_insecure_skip_verify: false,
        };
        let _client_cfg = build_rustls_client_config(&cfg).expect("valid custom CA PEM");
    }

    #[test]
    fn builds_reqwest_client_with_default_and_insecure_opt_in() {
        let strict = build_reqwest_client(Duration::from_secs(5), &TlsConfig::default(), false);
        assert!(strict.is_ok());

        let insecure_cfg = TlsConfig {
            ca_cert_pem: None,
            tls_insecure_skip_verify: true,
        };
        let insecure = build_reqwest_client(Duration::from_secs(5), &insecure_cfg, true);
        assert!(insecure.is_ok());
    }
}
