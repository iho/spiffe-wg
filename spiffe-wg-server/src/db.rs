use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::{Arc, Mutex};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use spiffe_wg_common::config::PolicyConfig;

#[derive(Debug, Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

impl Db {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let conn = Connection::open(path).context("Failed to open SQLite database")?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("Failed to open in-memory SQLite database")?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn run_migrations(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "CREATE TABLE IF NOT EXISTS nodes (
                spiffe_id TEXT PRIMARY KEY,
                wireguard_pubkey TEXT NOT NULL,
                overlay_ip TEXT NOT NULL,
                advertised_endpoint TEXT,
                last_check_in TEXT NOT NULL
            );",
            [],
        ).context("Failed to create nodes table")?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS tokens (
                token TEXT PRIMARY KEY,
                spiffe_id TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            );",
            [],
        ).context("Failed to create tokens table")?;

        Ok(())
    }

    pub fn create_token(&self, spiffe_id: &str, ttl_secs: i64) -> Result<String> {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let token_bytes: [u8; 32] = rng.gen();
        let token_str = format!("swgt_{}", hex::encode(token_bytes));

        let expires_at = Utc::now() + chrono::Duration::seconds(ttl_secs);
        let expires_at_str = expires_at.to_rfc3339();

        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO tokens (token, spiffe_id, expires_at, used) VALUES (?1, ?2, ?3, 0)",
            params![token_str, spiffe_id, expires_at_str],
        ).context("Failed to insert bootstrap token")?;

        Ok(token_str)
    }

    pub fn consume_token(&self, token_str: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        
        let token_data: Option<(String, String, i32)> = conn.query_row(
            "SELECT spiffe_id, expires_at, used FROM tokens WHERE token = ?1",
            params![token_str],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i32>(2)?,
                ))
            },
        ).optional().context("Failed to query token")?;

        if let Some((spiffe_id, expires_at_str, used)) = token_data {
            if used != 0 {
                anyhow::bail!("Token has already been used");
            }
            let expires_at = DateTime::parse_from_rfc3339(&expires_at_str)
                .context("Failed to parse expires_at datetime")?
                .with_timezone(&Utc);

            if Utc::now() > expires_at {
                anyhow::bail!("Token has expired");
            }

            // Mark token as used
            conn.execute(
                "UPDATE tokens SET used = 1 WHERE token = ?1",
                params![token_str],
            ).context("Failed to mark token as used")?;

            Ok(Some(spiffe_id))
        } else {
            Ok(None)
        }
    }

    pub fn register_node(
        &self,
        spiffe_id: &str,
        wireguard_pubkey: &str,
        overlay_ip: &str,
        advertised_endpoint: Option<&str>,
    ) -> Result<()> {
        let last_check_in = Utc::now().to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO nodes (spiffe_id, wireguard_pubkey, overlay_ip, advertised_endpoint, last_check_in)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![spiffe_id, wireguard_pubkey, overlay_ip, advertised_endpoint, last_check_in],
        ).context("Failed to register node")?;
        Ok(())
    }

    pub fn get_node(&self, spiffe_id: &str) -> Result<Option<RegisteredNode>> {
        let conn = self.conn.lock().unwrap();
        let node = conn.query_row(
            "SELECT spiffe_id, wireguard_pubkey, overlay_ip, advertised_endpoint, last_check_in FROM nodes WHERE spiffe_id = ?1",
            params![spiffe_id],
            |row| {
                Ok(RegisteredNode {
                    spiffe_id: row.get(0)?,
                    wireguard_pubkey: row.get(1)?,
                    overlay_ip: row.get(2)?,
                    advertised_endpoint: row.get(3)?,
                    last_check_in: row.get(4)?,
                })
            },
        ).optional().context("Failed to query node")?;
        Ok(node)
    }

    pub fn get_authorized_peers(&self, requester_id: &str, policies: &[PolicyConfig]) -> Result<Vec<RegisteredNode>> {
        let mut allowed_ids = std::collections::HashSet::new();

        for policy in policies {
            if policy.source == requester_id {
                allowed_ids.insert(&policy.destination);
            }
            if policy.destination == requester_id {
                allowed_ids.insert(&policy.source);
            }
        }

        if allowed_ids.is_empty() {
            return Ok(Vec::new());
        }

        let conn = self.conn.lock().unwrap();
        let mut peers = Vec::new();
        
        for peer_id in allowed_ids {
            let peer = conn.query_row(
                "SELECT spiffe_id, wireguard_pubkey, overlay_ip, advertised_endpoint, last_check_in 
                 FROM nodes WHERE spiffe_id = ?1",
                params![peer_id],
                |row| {
                    Ok(RegisteredNode {
                        spiffe_id: row.get(0)?,
                        wireguard_pubkey: row.get(1)?,
                        overlay_ip: row.get(2)?,
                        advertised_endpoint: row.get(3)?,
                        last_check_in: row.get(4)?,
                    })
                },
            ).optional().context("Failed to query authorized peer node")?;

            if let Some(p) = peer {
                peers.push(p);
            }
        }

        Ok(peers)
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RegisteredNode {
    pub spiffe_id: String,
    pub wireguard_pubkey: String,
    pub overlay_ip: String,
    pub advertised_endpoint: Option<String>,
    pub last_check_in: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_db_migrations_and_nodes() {
        let db = Db::open_in_memory().unwrap();
        db.run_migrations().unwrap();

        // Node registration
        db.register_node(
            "spiffe://spiffe-wg.local/node/home-llm",
            "pubkey12345=",
            "10.8.0.2",
            None,
        ).unwrap();

        let node = db.get_node("spiffe://spiffe-wg.local/node/home-llm").unwrap().unwrap();
        assert_eq!(node.wireguard_pubkey, "pubkey12345=");
        assert_eq!(node.overlay_ip, "10.8.0.2");
        assert_eq!(node.advertised_endpoint, None);

        // Fetching non-existent node
        let none = db.get_node("spiffe://spiffe-wg.local/node/unknown").unwrap();
        assert!(none.is_none());
    }

    #[test]
    fn test_token_lifecycle() {
        let db = Db::open_in_memory().unwrap();
        db.run_migrations().unwrap();

        let id = "spiffe://spiffe-wg.local/node/home-llm";
        let token = db.create_token(id, 60).unwrap(); // 60s TTL
        assert!(token.starts_with("swgt_"));

        // Consume token successfully
        let consumed_id = db.consume_token(&token).unwrap().unwrap();
        assert_eq!(consumed_id, id);

        // Try consuming again (should fail)
        let err = db.consume_token(&token);
        assert!(err.is_err());

        // Test non-existent token
        let not_found = db.consume_token("swgt_invalid").unwrap();
        assert!(not_found.is_none());
    }

    #[test]
    fn test_token_expiration() {
        let db = Db::open_in_memory().unwrap();
        db.run_migrations().unwrap();

        let id = "spiffe://spiffe-wg.local/node/home-llm";
        // Create token with -5s TTL (already expired)
        let token = db.create_token(id, -5).unwrap();

        let err = db.consume_token(&token);
        assert!(err.is_err(), "Expired token should return error");
        assert!(err.unwrap_err().to_string().contains("expired"));
    }

    #[test]
    fn test_authorized_peers_policy() {
        let db = Db::open_in_memory().unwrap();
        db.run_migrations().unwrap();

        let policies = vec![PolicyConfig {
            name: "test-policy".to_string(),
            source: "spiffe://spiffe-wg.local/node/home-llm".to_string(),
            destination: "spiffe://spiffe-wg.local/node/vps-registry".to_string(),
            allowed_ports: None,
        }];

        // Dynamic registration of vps-registry
        db.register_node(
            "spiffe://spiffe-wg.local/node/vps-registry",
            "vpspubkey=",
            "10.8.0.1",
            Some("vps.example.com:51820"),
        ).unwrap();

        // Dynamic registration of home-llm
        db.register_node(
            "spiffe://spiffe-wg.local/node/home-llm",
            "llmpubkey=",
            "10.8.0.2",
            None,
        ).unwrap();

        // 1. home-llm asks for peers (should see vps-registry)
        let peers_for_llm = db.get_authorized_peers("spiffe://spiffe-wg.local/node/home-llm", &policies).unwrap();
        assert_eq!(peers_for_llm.len(), 1);
        assert_eq!(peers_for_llm[0].spiffe_id, "spiffe://spiffe-wg.local/node/vps-registry");
        assert_eq!(peers_for_llm[0].wireguard_pubkey, "vpspubkey=");

        // 2. vps-registry asks for peers (should see home-llm)
        let peers_for_vps = db.get_authorized_peers("spiffe://spiffe-wg.local/node/vps-registry", &policies).unwrap();
        assert_eq!(peers_for_vps.len(), 1);
        assert_eq!(peers_for_vps[0].spiffe_id, "spiffe://spiffe-wg.local/node/home-llm");
        assert_eq!(peers_for_vps[0].wireguard_pubkey, "llmpubkey=");

        // 3. Unrelated node asks for peers (should see empty list)
        let peers_for_other = db.get_authorized_peers("spiffe://spiffe-wg.local/node/other", &policies).unwrap();
        assert!(peers_for_other.is_empty());
    }
}
