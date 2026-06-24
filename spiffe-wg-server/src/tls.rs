use std::sync::Arc;
use anyhow::{Context, Result};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use x509_parser::prelude::*;

pub fn extract_spiffe_id(cert_bytes: &[u8]) -> Result<String> {
    let (_, x509) = X509Certificate::from_der(cert_bytes)
        .map_err(|e| anyhow::anyhow!("Failed to parse certificate DER: {:?}", e))?;

    for ext in x509.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::URI(uri) = name {
                    if uri.starts_with("spiffe://") {
                        return Ok(uri.to_string());
                    }
                }
            }
        }
    }
    anyhow::bail!("No SPIFFE ID SAN URI found in certificate")
}

pub fn create_mtls_server_config(
    ca_cert_pem: &str,
    server_cert_pem: &str,
    server_key_pem: &str,
) -> Result<ServerConfig> {
    // Install default crypto provider for rustls
    let _ = rustls::crypto::ring::default_provider().install_default();

    // 1. Setup root store for trusting client certs (our own CA)
    let mut root_store = RootCertStore::empty();
    let mut reader = std::io::Cursor::new(ca_cert_pem);
    for cert in rustls_pemfile::certs(&mut reader) {
        let cert = cert.context("Failed to read CA cert from PEM")?;
        root_store.add(cert).context("Failed to add client CA cert to root store")?;
    }

    // 2. Configure Client Verifier — allow anonymous connections so the
    //    bootstrap endpoint can be called before the agent has an SVID cert.
    //    When a client cert IS presented (sync path) it is still verified
    //    against our CA.  The sync handler enforces identity at the app layer.
    let client_verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
        .allow_unauthenticated()
        .build()
        .context("Failed to build client cert verifier")?;

    // 3. Load server certificates and private key
    let mut cert_reader = std::io::Cursor::new(server_cert_pem);
    let mut certs = Vec::new();
    for cert in rustls_pemfile::certs(&mut cert_reader) {
        certs.push(cert.context("Failed to read server cert from PEM")?);
    }

    let mut key_reader = std::io::Cursor::new(server_key_pem);
    let private_key = rustls_pemfile::private_key(&mut key_reader)
        .context("Failed to read server private key from PEM")?
        .context("No private key found in server key PEM")?;

    // 4. Build ServerConfig
    let server_config = ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs, private_key)
        .context("Failed to construct mTLS server config")?;

    Ok(server_config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::Ca;

    #[test]
    fn test_extract_spiffe_id() {
        let temp_dir = std::env::temp_dir();
        let cert_path = temp_dir.join("tls_test_ca.crt");
        let key_path = temp_dir.join("tls_test_ca.key");

        let _ = std::fs::remove_file(&cert_path);
        let _ = std::fs::remove_file(&key_path);

        let ca = Ca::load_or_generate(&cert_path, &key_path, "Test Org").unwrap();
        
        let spiffe_id = "spiffe://spiffe-wg.local/node/agent-1";
        let (cert_pem, _) = ca.sign_svid(spiffe_id, 1).unwrap();

        // Convert cert PEM to DER for parsing
        let mut reader = std::io::Cursor::new(cert_pem);
        let cert_der = rustls_pemfile::certs(&mut reader).next().unwrap().unwrap();

        let extracted = extract_spiffe_id(&cert_der).unwrap();
        assert_eq!(extracted, spiffe_id);

        let _ = std::fs::remove_file(cert_path);
        let _ = std::fs::remove_file(key_path);
    }
}
