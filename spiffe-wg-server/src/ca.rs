use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use anyhow::{Context, Result};
use tracing::info;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType
};

pub struct Ca {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub org_name: String,
}

impl Ca {
    pub fn load_or_generate<P: AsRef<Path>>(
        cert_path: P,
        key_path: P,
        org_name: &str,
    ) -> Result<Self> {
        let cert_path = cert_path.as_ref();
        let key_path = key_path.as_ref();

        if cert_path.exists() && key_path.exists() {
            let ca_cert_pem = std::fs::read_to_string(cert_path)
                .context("Failed to read CA certificate file")?;
            let ca_key_pem = std::fs::read_to_string(key_path)
                .context("Failed to read CA private key file")?;
            return Ok(Self {
                ca_cert_pem,
                ca_key_pem,
                org_name: org_name.to_string(),
            });
        }

        // Generate new self-signed CA
        info!("CA certificates not found, generating new root CA");
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, "SPIFFE-WG Local CA");
        params.distinguished_name.push(DnType::OrganizationName, org_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];

        let key_pair = KeyPair::generate().context("Failed to generate CA keypair")?;
        let ca_cert = params
            .self_signed(&key_pair)
            .context("Failed to generate self-signed CA cert")?;

        let ca_cert_pem = ca_cert.pem();
        let ca_key_pem = key_pair.serialize_pem();

        // Write to disk
        if let Some(parent) = cert_path.parent() {
            std::fs::create_dir_all(parent).context("Failed to create CA cert parent directory")?;
        }
        if let Some(parent) = key_path.parent() {
            std::fs::create_dir_all(parent).context("Failed to create CA key parent directory")?;
        }

        std::fs::write(cert_path, &ca_cert_pem).context("Failed to write CA cert to disk")?;
        std::fs::write(key_path, &ca_key_pem).context("Failed to write CA key to disk")?;

        Ok(Self {
            ca_cert_pem,
            ca_key_pem,
            org_name: org_name.to_string(),
        })
    }

    pub fn sign_svid(
        &self,
        spiffe_id: &str,
        ttl_hours: u32,
    ) -> Result<(String, String)> {
        self.sign_svid_inner(spiffe_id, ttl_hours, &[])
    }

    /// Sign a server TLS certificate that includes both the SPIFFE URI SAN
    /// and additional DNS/IP SANs for hostname verification.
    pub fn sign_server_cert(
        &self,
        spiffe_id: &str,
        ttl_hours: u32,
        extra_sans: &[&str],
    ) -> Result<(String, String)> {
        self.sign_svid_inner(spiffe_id, ttl_hours, extra_sans)
    }

    fn sign_svid_inner(
        &self,
        spiffe_id: &str,
        ttl_hours: u32,
        extra_sans: &[&str],
    ) -> Result<(String, String)> {
        // Load CA key
        let ca_key_pair = KeyPair::from_pem(&self.ca_key_pem)
            .context("Failed to parse CA key PEM")?;

        // Reconstruct CA certificate struct from stored key to act as issuer.
        // Must match the original DN exactly so the `issuer` field of signed
        // certs matches the `subject` of the stored CA cert during chain verification.
        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name.push(DnType::CommonName, "SPIFFE-WG Local CA");
        ca_params.distinguished_name.push(DnType::OrganizationName, &self.org_name);
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let ca_cert = ca_params
            .self_signed(&ca_key_pair)
            .context("Failed to reconstruct CA cert struct")?;

        // Build SANs: SPIFFE URI + any extras (DNS names or IP addresses)
        let mut sans: Vec<SanType> = vec![
            SanType::URI(
                spiffe_id
                    .parse()
                    .context("Failed to parse SPIFFE ID as URI for SAN")?
            )
        ];
        for extra in extra_sans {
            if let Ok(ip) = IpAddr::from_str(extra) {
                sans.push(SanType::IpAddress(ip));
            } else {
                sans.push(SanType::DnsName((*extra).try_into()
                    .map_err(|_| anyhow::anyhow!("Invalid DNS SAN: {}", extra))?));
            }
        }

        // Prepare cert params
        let mut cert_params = CertificateParams::default();
        cert_params.distinguished_name.push(DnType::CommonName, spiffe_id);
        cert_params.subject_alt_names = sans;
        cert_params.is_ca = IsCa::NoCa;
        cert_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        cert_params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];

        // Custom SVID duration
        let now = time::OffsetDateTime::now_utc();
        cert_params.not_before = now;
        cert_params.not_after = now + time::Duration::hours(ttl_hours as i64);

        // Generate keypair and sign
        let key_pair = KeyPair::generate()
            .context("Failed to generate keypair")?;
        let cert = cert_params
            .signed_by(&key_pair, &ca_cert, &ca_key_pair)
            .context("Failed to sign certificate with CA")?;

        Ok((cert.pem(), key_pair.serialize_pem()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ca_generation_and_signing() {
        let temp_dir = std::env::temp_dir();
        let cert_path = temp_dir.join("test_ca.crt");
        let key_path = temp_dir.join("test_ca.key");

        // Clean up any old files
        let _ = std::fs::remove_file(&cert_path);
        let _ = std::fs::remove_file(&key_path);

        let ca = Ca::load_or_generate(&cert_path, &key_path, "Test Org").unwrap();
        assert!(cert_path.exists());
        assert!(key_path.exists());
        assert!(!ca.ca_cert_pem.is_empty());
        assert!(!ca.ca_key_pem.is_empty());

        // Test signing SVID
        let spiffe_id = "spiffe://spiffe-wg.local/node/client-node";
        let (cert_pem, key_pem) = ca.sign_svid(spiffe_id, 24).unwrap();
        assert!(!cert_pem.is_empty());
        assert!(!key_pem.is_empty());

        // Cleanup
        let _ = std::fs::remove_file(cert_path);
        let _ = std::fs::remove_file(key_path);
    }
}
