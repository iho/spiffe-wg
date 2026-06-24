use std::path::Path;
use anyhow::{Context, Result};
use spiffe_wg_common::api::{BootstrapRequest, BootstrapResponse, RenewResponse, SyncRequest, SyncResponse};

pub struct AgentClient;

impl AgentClient {
    pub async fn bootstrap(
        endpoint: &str,
        token: &str,
        ca_cert_path: &Path,
        data_dir: &Path,
    ) -> Result<()> {
        // Load custom control plane CA certificate to verify server TLS
        let ca_pem = std::fs::read_to_string(ca_cert_path)
            .context("Failed to read bootstrap CA cert file")?;
        let ca_cert = reqwest::Certificate::from_pem(ca_pem.as_bytes())
            .context("Failed to parse bootstrap CA cert")?;

        let client = reqwest::Client::builder()
            .add_root_certificate(ca_cert)
            .tls_built_in_root_certs(false)   // trust only our control-plane CA
            .build()
            .context("Failed to build HTTP bootstrap client")?;

        let url = format!("{}/api/v1/bootstrap", endpoint);
        println!("Connecting to bootstrap endpoint: {}", url);

        let req_body = BootstrapRequest {
            token: token.to_string(),
        };

        let response = client
            .post(&url)
            .json(&req_body)
            .send()
            .await
            .context("HTTP request to bootstrap endpoint failed")?;

        if !response.status().is_success() {
            let status = response.status();
            let err_text = response.text().await.unwrap_or_default();
            anyhow::bail!(
                "Bootstrap failed. Server returned status {}: {}",
                status,
                err_text
            );
        }

        let resp_body: BootstrapResponse = response
            .json()
            .await
            .context("Failed to parse bootstrap response JSON")?;

        // Write received SVID credentials to agent data directory
        std::fs::create_dir_all(data_dir).context("Failed to create agent data directory")?;
        
        let cert_path = data_dir.join("agent.crt");
        let key_path = data_dir.join("agent.key");
        let local_ca_path = data_dir.join("control-plane-ca.crt");

        std::fs::write(&cert_path, &resp_body.certificate_pem)
            .context("Failed to write agent cert to disk")?;
        std::fs::write(&key_path, &resp_body.private_key_pem)
            .context("Failed to write agent key to disk")?;
        std::fs::write(&local_ca_path, &resp_body.ca_certificate_pem)
            .context("Failed to write CA cert copy to disk")?;

        println!("SVID credentials written to: {:?}", data_dir);
        Ok(())
    }

    pub async fn sync(
        endpoint: &str,
        data_dir: &Path,
        req: SyncRequest,
    ) -> Result<SyncResponse> {
        let cert_path = data_dir.join("agent.crt");
        let key_path = data_dir.join("agent.key");
        let ca_cert_path = data_dir.join("control-plane-ca.crt");

        // Load SVID client cert and key for mutual TLS
        let cert_pem = std::fs::read_to_string(&cert_path)
            .context("Failed to read agent.crt")?;
        let key_pem = std::fs::read_to_string(&key_path)
            .context("Failed to read agent.key")?;
        let ca_pem = std::fs::read_to_string(&ca_cert_path)
            .context("Failed to read control-plane-ca.crt")?;

        let ca_cert = reqwest::Certificate::from_pem(ca_pem.as_bytes())
            .context("Failed to parse CA cert")?;

        // Combine cert + key to form mTLS identity
        let identity_pem = format!("{}\n{}", cert_pem, key_pem);
        let identity = reqwest::Identity::from_pem(identity_pem.as_bytes())
            .context("Failed to construct mTLS identity from cert and key")?;

        let client = reqwest::Client::builder()
            .add_root_certificate(ca_cert)
            .tls_built_in_root_certs(false)   // trust only our control-plane CA
            .identity(identity)
            .build()
            .context("Failed to build HTTP mTLS client")?;

        let url = format!("{}/api/v1/sync", endpoint);
        let response = client
            .post(&url)
            .json(&req)
            .send()
            .await
            .context("HTTP request to sync endpoint failed")?;

        if !response.status().is_success() {
            let status = response.status();
            let err_text = response.text().await.unwrap_or_default();
            anyhow::bail!(
                "Sync failed. Server returned status {}: {}",
                status,
                err_text
            );
        }

        let resp_body: SyncResponse = response
            .json()
            .await
            .context("Failed to parse sync response JSON")?;

        Ok(resp_body)
    }

    pub async fn renew(endpoint: &str, data_dir: &Path) -> Result<()> {
        let cert_path = data_dir.join("agent.crt");
        let key_path = data_dir.join("agent.key");
        let ca_cert_path = data_dir.join("control-plane-ca.crt");

        let cert_pem = std::fs::read_to_string(&cert_path)
            .context("Failed to read agent.crt for renewal")?;
        let key_pem = std::fs::read_to_string(&key_path)
            .context("Failed to read agent.key for renewal")?;
        let ca_pem = std::fs::read_to_string(&ca_cert_path)
            .context("Failed to read control-plane-ca.crt for renewal")?;

        let ca_cert = reqwest::Certificate::from_pem(ca_pem.as_bytes())
            .context("Failed to parse CA cert")?;
        let identity_pem = format!("{}\n{}", cert_pem, key_pem);
        let identity = reqwest::Identity::from_pem(identity_pem.as_bytes())
            .context("Failed to construct mTLS identity for renewal")?;

        let client = reqwest::Client::builder()
            .add_root_certificate(ca_cert)
            .tls_built_in_root_certs(false)
            .identity(identity)
            .build()
            .context("Failed to build HTTP client for renewal")?;

        let url = format!("{}/api/v1/renew", endpoint);
        let response = client
            .post(&url)
            .send()
            .await
            .context("HTTP request to renew endpoint failed")?;

        if !response.status().is_success() {
            let status = response.status();
            let err_text = response.text().await.unwrap_or_default();
            anyhow::bail!("Renew failed. Server returned status {}: {}", status, err_text);
        }

        let resp_body: RenewResponse = response
            .json()
            .await
            .context("Failed to parse renew response JSON")?;

        // Write atomically: stage to temp files then rename to avoid
        // partial reads by the concurrent sync loop.
        let tmp_cert = cert_path.with_extension("crt.tmp");
        let tmp_key = key_path.with_extension("key.tmp");
        std::fs::write(&tmp_cert, &resp_body.certificate_pem)
            .context("Failed to write renewed cert to temp file")?;
        std::fs::write(&tmp_key, &resp_body.private_key_pem)
            .context("Failed to write renewed key to temp file")?;
        std::fs::rename(&tmp_cert, &cert_path)
            .context("Failed to replace agent.crt with renewed cert")?;
        std::fs::rename(&tmp_key, &key_path)
            .context("Failed to replace agent.key with renewed key")?;

        Ok(())
    }
}
