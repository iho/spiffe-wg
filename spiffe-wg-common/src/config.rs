use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};
use anyhow::{Context, Result};
use crate::api::PortRange;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub trust_domain: String,
    pub db_path: PathBuf,
    pub listen_address: String,
    pub ca: CaConfig,
    /// Policies listed here are seeded into the database on `server init`.
    /// At runtime the server always reads policies from the DB, not this field.
    #[serde(default)]
    pub policies: Vec<PolicyConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaConfig {
    pub organization: String,
    pub svid_ttl_hours: u32,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub name: String,
    pub source: String,
    pub destination: String,
    /// Each entry is a port (`443`) or a range (`"8000-8080"`).
    pub allowed_ports: Option<Vec<PortRange>>,
}

impl ServerConfig {
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read server config file at {:?}", path.as_ref()))?;
        let config: ServerConfig = serde_yaml::from_str(&content)
            .with_context(|| "Failed to parse server config YAML")?;
        Ok(config)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub node_identity: String,
    pub control_plane: ControlPlaneConfig,
    pub wireguard: AgentWireGuardConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlPlaneConfig {
    pub endpoint: String,
    pub ca_cert: PathBuf,
    pub data_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentWireGuardConfig {
    pub interface_name: String,
    pub listen_port: u16,
    pub overlay_ip: String,
    pub advertised_endpoint: Option<String>,
}

impl AgentConfig {
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read agent config file at {:?}", path.as_ref()))?;
        let config: AgentConfig = serde_yaml::from_str(&content)
            .with_context(|| "Failed to parse agent config YAML")?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::write;

    #[test]
    fn test_parse_server_config() {
        let yaml = r#"
trust_domain: "spiffe-wg.local"
db_path: "/var/lib/spiffe-wg/control-plane.db"
listen_address: "0.0.0.0:8443"
ca:
  organization: "SPIFFE-WG Local CA"
  svid_ttl_hours: 24
  cert_path: "/var/lib/spiffe-wg/ca.crt"
  key_path: "/var/lib/spiffe-wg/ca.key"
policies:
  - name: "llm-to-registry"
    source: "spiffe://spiffe-wg.local/node/home-llm"
    destination: "spiffe://spiffe-wg.local/node/vps-registry"
    allowed_ports: [443, 5000]
"#;
        let tmp_path = std::env::temp_dir().join("spiffe-wg-test-server.yaml");
        write(&tmp_path, yaml).unwrap();
        let config = ServerConfig::load_from_file(&tmp_path).unwrap();
        assert_eq!(config.trust_domain, "spiffe-wg.local");
        assert_eq!(config.listen_address, "0.0.0.0:8443");
        assert_eq!(config.ca.organization, "SPIFFE-WG Local CA");
        assert_eq!(config.ca.svid_ttl_hours, 24);
        assert_eq!(config.policies.len(), 1);
        assert_eq!(config.policies[0].name, "llm-to-registry");
        assert_eq!(config.policies[0].allowed_ports.as_ref().unwrap(),
                   &vec![PortRange::single(443), PortRange::single(5000)]);
        let _ = std::fs::remove_file(tmp_path);
    }

    #[test]
    fn test_parse_agent_config() {
        let yaml = r#"
node_identity: "spiffe://spiffe-wg.local/node/vps-registry"
control_plane:
  endpoint: "https://control-plane.spiffe-wg.local:8443"
  ca_cert: "/etc/spiffe-wg/control-plane-ca.crt"
  data_dir: "/var/lib/spiffe-wg"
wireguard:
  interface_name: "spiffewg0"
  listen_port: 51820
  overlay_ip: "10.8.0.1/24"
  advertised_endpoint: "vps-registry.example.com:51820"
"#;
        let tmp_path = std::env::temp_dir().join("spiffe-wg-test-agent.yaml");
        write(&tmp_path, yaml).unwrap();
        let config = AgentConfig::load_from_file(&tmp_path).unwrap();
        assert_eq!(config.node_identity, "spiffe://spiffe-wg.local/node/vps-registry");
        assert_eq!(config.control_plane.endpoint, "https://control-plane.spiffe-wg.local:8443");
        assert_eq!(config.wireguard.interface_name, "spiffewg0");
        assert_eq!(config.wireguard.listen_port, 51820);
        assert_eq!(config.wireguard.overlay_ip, "10.8.0.1/24");
        assert_eq!(config.wireguard.advertised_endpoint.as_deref(), Some("vps-registry.example.com:51820"));
        let _ = std::fs::remove_file(tmp_path);
    }
}

