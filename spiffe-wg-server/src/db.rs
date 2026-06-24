use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use tracing::info;

use spiffe_wg_common::api::PortRange;
use spiffe_wg_common::config::PolicyConfig;

/// Nodes not checked in within this window are excluded from peer lists.
pub const NODE_STALE_SECS: i64 = 300;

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
        let conn = Connection::open_in_memory()
            .context("Failed to open in-memory SQLite database")?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn run_migrations(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch("
            CREATE TABLE IF NOT EXISTS nodes (
                spiffe_id         TEXT PRIMARY KEY,
                wireguard_pubkey  TEXT NOT NULL,
                overlay_ip        TEXT NOT NULL,
                advertised_endpoint TEXT,
                last_check_in     TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tokens (
                token      TEXT PRIMARY KEY,
                spiffe_id  TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used       INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS policies (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT NOT NULL,
                source      TEXT NOT NULL,
                destination TEXT NOT NULL,
                allowed_ports TEXT,
                UNIQUE(source, destination)
            );
        ").context("Failed to run database migrations")?;
        Ok(())
    }

    // ── Tokens ────────────────────────────────────────────────────────────

    pub fn create_token(&self, spiffe_id: &str, ttl_secs: i64) -> Result<String> {
        use rand::Rng;
        let token_bytes: [u8; 32] = rand::thread_rng().gen();
        let token_str = format!("swgt_{}", hex::encode(token_bytes));
        let expires_at = (Utc::now() + chrono::Duration::seconds(ttl_secs)).to_rfc3339();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO tokens (token, spiffe_id, expires_at, used) VALUES (?1, ?2, ?3, 0)",
            params![token_str, spiffe_id, expires_at],
        ).context("Failed to insert bootstrap token")?;
        Ok(token_str)
    }

    /// Return all tokens ordered by expiry (newest first).
    /// Only the first 12 characters of each token are returned for display.
    pub fn list_tokens(&self) -> Result<Vec<StoredToken>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT substr(token, 1, 12), spiffe_id, expires_at, used
             FROM tokens ORDER BY expires_at DESC",
        ).context("Failed to prepare list_tokens query")?;
        let rows = stmt.query_map([], |row| {
            Ok(StoredToken {
                token_prefix: row.get(0)?,
                spiffe_id:    row.get(1)?,
                expires_at:   row.get(2)?,
                used:         row.get::<_, i32>(3)? != 0,
            })
        }).context("Failed to query tokens")?;
        rows.collect::<rusqlite::Result<Vec<_>>>().context("Failed to collect tokens")
    }

    /// Mark a token as used (revoked) without consuming it.  Returns `true` if
    /// the token existed and was active.
    pub fn revoke_token(&self, token_str: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE tokens SET used = 1 WHERE token = ?1 AND used = 0",
            params![token_str],
        ).context("Failed to revoke token")?;
        Ok(n > 0)
    }

    pub fn consume_token(&self, token_str: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, i32)> = conn.query_row(
            "SELECT spiffe_id, expires_at, used FROM tokens WHERE token = ?1",
            params![token_str],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional().context("Failed to query token")?;

        let Some((spiffe_id, expires_at_str, used)) = row else {
            return Ok(None);
        };

        if used != 0 {
            anyhow::bail!("Token has already been used");
        }
        let expires_at = DateTime::parse_from_rfc3339(&expires_at_str)
            .context("Failed to parse token expiry")?
            .with_timezone(&Utc);
        if Utc::now() > expires_at {
            anyhow::bail!("Token has expired");
        }
        conn.execute("UPDATE tokens SET used = 1 WHERE token = ?1", params![token_str])
            .context("Failed to mark token as used")?;
        Ok(Some(spiffe_id))
    }

    // ── Nodes ─────────────────────────────────────────────────────────────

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
            "INSERT OR REPLACE INTO nodes
             (spiffe_id, wireguard_pubkey, overlay_ip, advertised_endpoint, last_check_in)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![spiffe_id, wireguard_pubkey, overlay_ip, advertised_endpoint, last_check_in],
        ).context("Failed to register node")?;
        Ok(())
    }

    pub fn get_node(&self, spiffe_id: &str) -> Result<Option<RegisteredNode>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT spiffe_id, wireguard_pubkey, overlay_ip, advertised_endpoint, last_check_in
             FROM nodes WHERE spiffe_id = ?1",
            params![spiffe_id],
            |row| Ok(RegisteredNode {
                spiffe_id: row.get(0)?,
                wireguard_pubkey: row.get(1)?,
                overlay_ip: row.get(2)?,
                advertised_endpoint: row.get(3)?,
                last_check_in: row.get(4)?,
            }),
        ).optional().context("Failed to query node")
    }

    // ── Policies ──────────────────────────────────────────────────────────

    /// Insert policies from config YAML into the DB.  Uses INSERT OR IGNORE so
    /// existing policies (added via CLI) are not overwritten and duplicates are
    /// skipped.  Called by `server init`.
    pub fn seed_policies(&self, policies: &[PolicyConfig]) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        for p in policies {
            let ports = encode_ports(p.allowed_ports.as_deref());
            conn.execute(
                "INSERT OR IGNORE INTO policies (name, source, destination, allowed_ports)
                 VALUES (?1, ?2, ?3, ?4)",
                params![p.name, p.source, p.destination, ports],
            ).context("Failed to seed policy")?;
        }
        Ok(())
    }

    /// Add a new policy at runtime.  Returns the new row ID.
    pub fn add_policy(
        &self,
        name: &str,
        source: &str,
        destination: &str,
        allowed_ports: Option<&[PortRange]>,
    ) -> Result<i64> {
        let ports = encode_ports(allowed_ports);
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO policies (name, source, destination, allowed_ports)
             VALUES (?1, ?2, ?3, ?4)",
            params![name, source, destination, ports],
        ).context("Failed to add policy")?;
        Ok(conn.last_insert_rowid())
    }

    /// Remove a policy by its DB ID.  Returns `true` if a row was deleted.
    pub fn remove_policy_by_id(&self, id: i64) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute("DELETE FROM policies WHERE id = ?1", params![id])
            .context("Failed to remove policy")?;
        Ok(n > 0)
    }

    /// Return all policies, ordered by ID, for display in the CLI.
    pub fn list_policies(&self) -> Result<Vec<StoredPolicy>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, source, destination, allowed_ports FROM policies ORDER BY id",
        ).context("Failed to prepare list_policies query")?;
        let rows = stmt.query_map([], |row| {
            let ports_str: Option<String> = row.get(4)?;
            Ok(StoredPolicy {
                id: row.get(0)?,
                name: row.get(1)?,
                source: row.get(2)?,
                destination: row.get(3)?,
                allowed_ports: decode_ports(ports_str.as_deref()),
            })
        }).context("Failed to iterate policies")?;
        rows.collect::<rusqlite::Result<Vec<_>>>().context("Failed to collect policies")
    }

    // ── Peer resolution ───────────────────────────────────────────────────

    /// Returns authorized peers for `requester_id` with per-peer port restrictions.
    ///
    /// Port enforcement is directional: `allowed_ports` restricts what the **source**
    /// can send to the **destination**.  The destination node enforces this on its own
    /// inbound traffic (via iptables), so:
    ///   - requester == destination → source peer gets `allowed_ports` attached
    ///   - requester == source      → destination peer gets `None`
    ///
    /// Stale peers (no check-in within `NODE_STALE_SECS`) are silently excluded.
    pub fn get_authorized_peers(&self, requester_id: &str) -> Result<Vec<AuthorizedPeer>> {
        let conn = self.conn.lock().unwrap();

        // Build peer_id → allowed_ports from the policies table in a single lock.
        let mut peer_ports: HashMap<String, Option<Vec<PortRange>>> = HashMap::new();
        {
            let mut stmt = conn.prepare(
                "SELECT source, destination, allowed_ports FROM policies",
            ).context("Failed to prepare policy query")?;
            let rows = stmt.query_map([], |row| {
                let ports_str: Option<String> = row.get(2)?;
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    ports_str,
                ))
            }).context("Failed to query policies")?;

            for r in rows {
                let (source, destination, ports_str) = r.context("Failed to read policy row")?;
                let ports = decode_ports(ports_str.as_deref());
                if destination == requester_id {
                    peer_ports.insert(source, ports);
                } else if source == requester_id {
                    peer_ports.entry(destination).or_insert(None);
                }
            }
        }

        if peer_ports.is_empty() {
            return Ok(Vec::new());
        }

        let mut peers = Vec::new();
        for (peer_id, allowed_ports) in peer_ports {
            let row = conn.query_row(
                "SELECT spiffe_id, wireguard_pubkey, overlay_ip, advertised_endpoint, last_check_in
                 FROM nodes WHERE spiffe_id = ?1",
                params![peer_id],
                |row| Ok(RegisteredNode {
                    spiffe_id: row.get(0)?,
                    wireguard_pubkey: row.get(1)?,
                    overlay_ip: row.get(2)?,
                    advertised_endpoint: row.get(3)?,
                    last_check_in: row.get(4)?,
                }),
            ).optional().context("Failed to query peer node")?;

            if let Some(node) = row {
                if let Ok(check_in) = DateTime::parse_from_rfc3339(&node.last_check_in) {
                    let age = Utc::now() - check_in.with_timezone(&Utc);
                    if age.num_seconds() > NODE_STALE_SECS {
                        info!(
                            peer = %node.spiffe_id,
                            age_secs = age.num_seconds(),
                            "Skipping stale peer"
                        );
                        continue;
                    }
                }
                peers.push(AuthorizedPeer {
                    spiffe_id: node.spiffe_id,
                    wireguard_pubkey: node.wireguard_pubkey,
                    overlay_ip: node.overlay_ip,
                    advertised_endpoint: node.advertised_endpoint,
                    last_check_in: node.last_check_in,
                    allowed_ports,
                });
            }
        }

        Ok(peers)
    }

    // ── Node management ───────────────────────────────────────────────────

    pub fn list_nodes(&self) -> Result<Vec<RegisteredNode>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT spiffe_id, wireguard_pubkey, overlay_ip, advertised_endpoint, last_check_in
             FROM nodes ORDER BY last_check_in DESC",
        ).context("Failed to prepare list_nodes query")?;
        let rows = stmt.query_map([], |row| Ok(RegisteredNode {
            spiffe_id:           row.get(0)?,
            wireguard_pubkey:    row.get(1)?,
            overlay_ip:          row.get(2)?,
            advertised_endpoint: row.get(3)?,
            last_check_in:       row.get(4)?,
        })).context("Failed to query nodes")?;
        rows.collect::<rusqlite::Result<Vec<_>>>().context("Failed to collect nodes")
    }

    /// Delete a node from the registry.  All peers that had this node in their
    /// authorized list will stop seeing it on the next sync cycle (within 30s).
    /// Returns `true` if the node existed and was removed.
    pub fn remove_node(&self, spiffe_id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute("DELETE FROM nodes WHERE spiffe_id = ?1", params![spiffe_id])
            .context("Failed to remove node")?;
        Ok(n > 0)
    }

    /// Return high-level counts for the `server status` command and metrics.
    pub fn db_status(&self) -> Result<DbStatus> {
        let conn = self.conn.lock().unwrap();
        let node_count: usize = conn
            .query_row("SELECT COUNT(*) FROM nodes", [], |r| r.get(0))
            .context("Failed to count nodes")?;
        let policy_count: usize = conn
            .query_row("SELECT COUNT(*) FROM policies", [], |r| r.get(0))
            .context("Failed to count policies")?;
        let now = Utc::now().to_rfc3339();
        let active_token_count: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM tokens WHERE used = 0 AND expires_at > ?1",
                params![now],
                |r| r.get(0),
            )
            .context("Failed to count active tokens")?;
        // RFC3339 strings are lexicographically ordered in UTC, so string < works correctly.
        let stale_threshold = (Utc::now() - chrono::Duration::seconds(NODE_STALE_SECS)).to_rfc3339();
        let stale_node_count: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM nodes WHERE last_check_in < ?1",
                params![stale_threshold],
                |r| r.get(0),
            )
            .context("Failed to count stale nodes")?;
        Ok(DbStatus { node_count, stale_node_count, policy_count, active_token_count })
    }
}

// ── Port serialisation ────────────────────────────────────────────────────────
// Stored as a comma-separated string ("443,8000-8080") or NULL for unrestricted.

fn encode_ports(ports: Option<&[PortRange]>) -> Option<String> {
    ports.filter(|p| !p.is_empty()).map(|p| {
        p.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(",")
    })
}

fn decode_ports(s: Option<&str>) -> Option<Vec<PortRange>> {
    s.map(|s| s.split(',').filter_map(|p| PortRange::parse(p.trim())).collect())
}

// ── Public types ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct StoredToken {
    /// First 12 characters of the token (safe to display).
    pub token_prefix: String,
    pub spiffe_id:    String,
    pub expires_at:   String,
    pub used:         bool,
}

#[derive(Debug, Clone)]
pub struct DbStatus {
    pub node_count:         usize,
    pub stale_node_count:   usize,
    pub policy_count:       usize,
    pub active_token_count: usize,
}

#[derive(Debug, Clone)]
pub struct StoredPolicy {
    pub id: i64,
    pub name: String,
    pub source: String,
    pub destination: String,
    pub allowed_ports: Option<Vec<PortRange>>,
}

#[derive(Debug, Clone)]
pub struct AuthorizedPeer {
    pub spiffe_id: String,
    pub wireguard_pubkey: String,
    pub overlay_ip: String,
    pub advertised_endpoint: Option<String>,
    pub last_check_in: String,
    pub allowed_ports: Option<Vec<PortRange>>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RegisteredNode {
    pub spiffe_id: String,
    pub wireguard_pubkey: String,
    pub overlay_ip: String,
    pub advertised_endpoint: Option<String>,
    pub last_check_in: String,
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> Db {
        let db = Db::open_in_memory().unwrap();
        db.run_migrations().unwrap();
        db
    }

    #[test]
    fn test_db_migrations_and_nodes() {
        let db = setup();
        db.register_node("spiffe://spiffe-wg.local/node/home-llm", "pubkey12345=", "10.8.0.2", None).unwrap();
        let node = db.get_node("spiffe://spiffe-wg.local/node/home-llm").unwrap().unwrap();
        assert_eq!(node.wireguard_pubkey, "pubkey12345=");
        assert_eq!(node.overlay_ip, "10.8.0.2");
        assert_eq!(node.advertised_endpoint, None);
        assert!(db.get_node("spiffe://spiffe-wg.local/node/unknown").unwrap().is_none());
    }

    #[test]
    fn test_token_lifecycle() {
        let db = setup();
        let id = "spiffe://spiffe-wg.local/node/home-llm";
        let token = db.create_token(id, 60).unwrap();
        assert!(token.starts_with("swgt_"));
        assert_eq!(db.consume_token(&token).unwrap().unwrap(), id);
        assert!(db.consume_token(&token).is_err());
        assert!(db.consume_token("swgt_invalid").unwrap().is_none());
    }

    #[test]
    fn test_token_expiration() {
        let db = setup();
        let token = db.create_token("spiffe://spiffe-wg.local/node/home-llm", -5).unwrap();
        let err = db.consume_token(&token).unwrap_err();
        assert!(err.to_string().contains("expired"));
    }

    #[test]
    fn test_policy_crud() {
        let db = setup();

        // Seed from config
        db.seed_policies(&[PolicyConfig {
            name: "seeded".to_string(),
            source: "spiffe://spiffe-wg.local/node/a".to_string(),
            destination: "spiffe://spiffe-wg.local/node/b".to_string(),
            allowed_ports: Some(vec![PortRange::single(443)]),
        }]).unwrap();

        // Seeding again is idempotent (INSERT OR IGNORE)
        db.seed_policies(&[PolicyConfig {
            name: "seeded-dup".to_string(),
            source: "spiffe://spiffe-wg.local/node/a".to_string(),
            destination: "spiffe://spiffe-wg.local/node/b".to_string(),
            allowed_ports: None,
        }]).unwrap();

        let list = db.list_policies().unwrap();
        assert_eq!(list.len(), 1, "duplicate should be ignored");
        assert_eq!(list[0].name, "seeded");
        assert_eq!(list[0].allowed_ports, Some(vec![PortRange::single(443)]));

        // Add via CLI
        let id = db.add_policy("cli-added", "spiffe://spiffe-wg.local/node/c",
                               "spiffe://spiffe-wg.local/node/d",
                               Some(&[PortRange::single(80), PortRange::single(443)])).unwrap();
        assert_eq!(db.list_policies().unwrap().len(), 2);

        // Remove
        assert!(db.remove_policy_by_id(id).unwrap());
        assert_eq!(db.list_policies().unwrap().len(), 1);
        assert!(!db.remove_policy_by_id(id).unwrap(), "double-remove returns false");
    }

    #[test]
    fn test_authorized_peers_policy() {
        let db = setup();
        db.register_node("spiffe://spiffe-wg.local/node/vps-registry", "vpspubkey=", "10.8.0.1", Some("vps.example.com:51820")).unwrap();
        db.register_node("spiffe://spiffe-wg.local/node/home-llm",     "llmpubkey=", "10.8.0.2", None).unwrap();
        db.seed_policies(&[PolicyConfig {
            name: "test-policy".to_string(),
            source: "spiffe://spiffe-wg.local/node/home-llm".to_string(),
            destination: "spiffe://spiffe-wg.local/node/vps-registry".to_string(),
            allowed_ports: None,
        }])
        .unwrap();

        // Source sees destination; no inbound restriction on source side.
        let peers = db.get_authorized_peers("spiffe://spiffe-wg.local/node/home-llm").unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].spiffe_id, "spiffe://spiffe-wg.local/node/vps-registry");
        assert_eq!(peers[0].wireguard_pubkey, "vpspubkey=");
        assert_eq!(peers[0].allowed_ports, None);

        // Destination sees source; no port restriction configured.
        let peers = db.get_authorized_peers("spiffe://spiffe-wg.local/node/vps-registry").unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].spiffe_id, "spiffe://spiffe-wg.local/node/home-llm");
        assert_eq!(peers[0].allowed_ports, None);

        // Unrelated node sees nothing.
        assert!(db.get_authorized_peers("spiffe://spiffe-wg.local/node/other").unwrap().is_empty());
    }

    #[test]
    fn test_allowed_ports_directional() {
        let db = setup();
        db.register_node("spiffe://spiffe-wg.local/node/vps-registry", "vpspubkey=", "10.8.0.1", Some("vps.example.com:51820")).unwrap();
        db.register_node("spiffe://spiffe-wg.local/node/home-llm",     "llmpubkey=", "10.8.0.2", None).unwrap();
        db.seed_policies(&[PolicyConfig {
            name: "restricted".to_string(),
            source: "spiffe://spiffe-wg.local/node/home-llm".to_string(),
            destination: "spiffe://spiffe-wg.local/node/vps-registry".to_string(),
            allowed_ports: Some(vec![PortRange::single(443), PortRange { start: 8000, end: 8080 }]),
        }])
        .unwrap();

        // Source sees destination; no inbound restriction on source's own interface.
        let peers = db.get_authorized_peers("spiffe://spiffe-wg.local/node/home-llm").unwrap();
        assert_eq!(peers[0].allowed_ports, None);

        // Destination sees source with allowed_ports so it can set up iptables.
        let peers = db.get_authorized_peers("spiffe://spiffe-wg.local/node/vps-registry").unwrap();
        assert_eq!(peers[0].allowed_ports,
            Some(vec![PortRange::single(443), PortRange { start: 8000, end: 8080 }]));
    }

    #[test]
    fn test_stale_node_excluded_from_peers() {
        let db = setup();
        db.seed_policies(&[PolicyConfig {
            name: "p".to_string(),
            source: "spiffe://spiffe-wg.local/node/a".to_string(),
            destination: "spiffe://spiffe-wg.local/node/b".to_string(),
            allowed_ports: None,
        }])
        .unwrap();

        db.register_node("spiffe://spiffe-wg.local/node/a", "akey=", "10.8.0.1", None).unwrap();

        // Insert b with a stale timestamp directly.
        {
            let stale_ts = (Utc::now() - chrono::Duration::seconds(NODE_STALE_SECS + 60)).to_rfc3339();
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO nodes (spiffe_id, wireguard_pubkey, overlay_ip, advertised_endpoint, last_check_in)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params!["spiffe://spiffe-wg.local/node/b", "bkey=", "10.8.0.2", None::<String>, stale_ts],
            ).unwrap();
        }

        assert!(db.get_authorized_peers("spiffe://spiffe-wg.local/node/a").unwrap().is_empty(),
                "stale peer should be excluded");

        // b re-checks in.
        db.register_node("spiffe://spiffe-wg.local/node/b", "bkey=", "10.8.0.2", None).unwrap();
        assert_eq!(db.get_authorized_peers("spiffe://spiffe-wg.local/node/a").unwrap().len(), 1);
    }
}
