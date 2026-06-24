use serde::{Deserialize, Serialize};

/// A single port or a contiguous range of ports.
///
/// Deserializes from an integer (`443`), a string (`"443"` or `"8000-8080"`),
/// or a struct (`{"start":8000,"end":8080}`), making it usable in both YAML
/// config files and JSON API responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn single(port: u16) -> Self { Self { start: port, end: port } }

    /// Parse `"443"` → single port, `"8000-8080"` → range.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if let Some((a, b)) = s.split_once('-') {
            let start: u16 = a.trim().parse().ok()?;
            let end: u16 = b.trim().parse().ok()?;
            if start <= end { Some(Self { start, end }) } else { None }
        } else {
            s.parse().ok().map(Self::single)
        }
    }

    /// iptables `--dport` value: `"443"` for a single port, `"8000:8080"` for a range.
    pub fn to_iptables_dport(&self) -> String {
        if self.start == self.end {
            self.start.to_string()
        } else {
            format!("{}:{}", self.start, self.end)
        }
    }
}

impl std::fmt::Display for PortRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Int(u16),
            Str(String),
            Struct { start: u16, end: u16 },
        }

        match Raw::deserialize(deserializer)? {
            Raw::Int(n) => Ok(PortRange::single(n)),
            Raw::Str(s) => PortRange::parse(&s)
                .ok_or_else(|| D::Error::custom(format!("invalid port range: '{}'", s))),
            Raw::Struct { start, end } => {
                if start <= end {
                    Ok(PortRange { start, end })
                } else {
                    Err(D::Error::custom("port range: start must be <= end"))
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapRequest {
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapResponse {
    pub certificate_pem: String,
    pub private_key_pem: String,
    pub ca_certificate_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncRequest {
    pub wireguard_pubkey: String,
    pub overlay_ip: String,
    pub advertised_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncResponse {
    pub peers: Vec<PeerResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenewResponse {
    pub certificate_pem: String,
    pub private_key_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerResponse {
    pub spiffe_id: String,
    pub wireguard_pubkey: String,
    pub overlay_ip: String,
    pub advertised_endpoint: Option<String>,
    /// Ports (or ranges) the peer is allowed to reach on this node. None = unrestricted.
    /// Enforced via iptables on the receiving agent.
    pub allowed_ports: Option<Vec<PortRange>>,
}
