use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use anyhow::{Context, Result};
use tracing::{info, warn};
use spiffe_wg_common::api::PortRange;

// ──────────────────────────────────────────────────────────────────────────────
// Public types
// ──────────────────────────────────────────────────────────────────────────────

/// A single desired WireGuard peer (derived from the control-plane sync response).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardPeer {
    /// Base64-encoded Curve25519 public key.
    pub pubkey: String,
    /// CIDR allowed-IPs for this peer (e.g. `["10.8.0.2/32"]`).
    pub allowed_ips: Vec<String>,
    /// Optional `host:port` endpoint (may be absent for behind-NAT peers).
    pub endpoint: Option<String>,
    /// SPIFFE ID (used only for logging).
    pub spiffe_id: String,
    /// Ports (or ranges) this peer is allowed to send to us. None = unrestricted.
    pub allowed_ports: Option<Vec<PortRange>>,
}

/// Manages a single WireGuard interface on behalf of the agent.
pub struct WireGuardManager {
    /// Kernel interface name, e.g. `spiffewg0`.
    pub interface: String,
    /// Path to the (base64-encoded) WireGuard private key file.
    pub private_key_path: PathBuf,
    /// UDP listen port.
    pub listen_port: u16,
    /// Interface overlay address in CIDR notation, e.g. `10.8.0.1/24`.
    pub overlay_cidr: String,
}

// ──────────────────────────────────────────────────────────────────────────────
// Core implementation
// ──────────────────────────────────────────────────────────────────────────────

impl WireGuardManager {
    /// Create a new manager. Does NOT touch the kernel yet.
    pub fn new(
        interface: impl Into<String>,
        private_key_path: impl Into<PathBuf>,
        listen_port: u16,
        overlay_cidr: impl Into<String>,
    ) -> Self {
        Self {
            interface: interface.into(),
            private_key_path: private_key_path.into(),
            listen_port,
            overlay_cidr: overlay_cidr.into(),
        }
    }

    // ── Interface lifecycle ────────────────────────────────────────────────

    /// Ensure the WireGuard interface exists and is fully configured.
    ///
    /// Idempotent: calling this when the interface is already up will only
    /// reconfigure if settings have drifted.
    pub fn ensure_interface(&self) -> Result<()> {
        if !self.interface_exists()? {
            self.create_interface()
                .context("Failed to create WireGuard interface")?;
            info!("Created interface '{}'", self.interface);
        } else {
            info!("Interface '{}' already exists", self.interface);
        }

        self.configure_interface()
            .context("Failed to configure WireGuard interface")?;

        self.assign_address()
            .context("Failed to assign overlay address to interface")?;

        self.set_interface_up()
            .context("Failed to bring WireGuard interface up")?;

        info!(
            "Interface '{}' is up with address {}",
            self.interface, self.overlay_cidr
        );
        Ok(())
    }

    fn interface_exists(&self) -> Result<bool> {
        let out = run_cmd("ip", &["link", "show", &self.interface])
            .unwrap_or_else(|_| String::new());
        Ok(out.contains(&self.interface))
    }

    fn create_interface(&self) -> Result<()> {
        run_cmd_status("ip", &["link", "add", &self.interface, "type", "wireguard"])
    }

    fn configure_interface(&self) -> Result<()> {
        // Write private key to a temp file so it never appears on the process
        // command line (visible via /proc).
        let key_content = std::fs::read_to_string(&self.private_key_path)
            .context("Failed to read WireGuard private key")?;
        let key_content = key_content.trim().to_string();

        // Write to a secure temp path under the data dir
        let tmp_key_path = self
            .private_key_path
            .parent()
            .unwrap_or(Path::new("/tmp"))
            .join(".wg-privkey.tmp");
        std::fs::write(&tmp_key_path, &key_content)
            .context("Failed to write temp private key file")?;
        // Restrict permissions immediately
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_key_path, std::fs::Permissions::from_mode(0o600))
                .context("Failed to set permissions on temp key file")?;
        }

        let port_str = self.listen_port.to_string();
        let result = run_cmd_status(
            "wg",
            &[
                "set",
                &self.interface,
                "private-key",
                tmp_key_path.to_str().unwrap(),
                "listen-port",
                &port_str,
            ],
        );

        // Always clean up the temp key file
        let _ = std::fs::remove_file(&tmp_key_path);
        result
    }

    fn assign_address(&self) -> Result<()> {
        // Check if address is already assigned
        let out = run_cmd("ip", &["addr", "show", &self.interface])
            .unwrap_or_default();
        if out.contains(&self.overlay_cidr) {
            return Ok(()); // already assigned
        }
        run_cmd_status("ip", &["addr", "add", &self.overlay_cidr, "dev", &self.interface])
    }

    fn set_interface_up(&self) -> Result<()> {
        run_cmd_status("ip", &["link", "set", &self.interface, "up"])
    }

    // ── Peer reconciliation ────────────────────────────────────────────────

    /// Bring the live peer state in line with `desired`.
    ///
    /// * Peers in `desired` but not live → added.
    /// * Peers live but not in `desired`  → removed.
    /// * Peers in both but with changed config → updated in-place.
    pub fn reconcile_peers(&self, desired: &[WireGuardPeer]) -> Result<()> {
        let current_pubkeys = self
            .get_current_peer_pubkeys()
            .context("Failed to read current WireGuard peers")?;

        let desired_pubkeys: HashSet<&str> = desired.iter().map(|p| p.pubkey.as_str()).collect();
        let current_set: HashSet<&str> = current_pubkeys.iter().map(String::as_str).collect();

        // Remove stale peers first
        for stale in current_set.difference(&desired_pubkeys) {
            info!("Removing stale peer {:.8}", stale);
            self.remove_peer(stale)
                .with_context(|| format!("Failed to remove WireGuard peer {}", stale))?;
        }

        // Add / update desired peers
        for peer in desired {
            let action = if current_set.contains(peer.pubkey.as_str()) {
                "Updating"
            } else {
                "Adding"
            };
            info!(
                "{} peer {:.8} (SPIFFE ID: {})",
                action, peer.pubkey, peer.spiffe_id
            );
            self.set_peer(peer)
                .with_context(|| format!("Failed to set WireGuard peer {}", peer.pubkey))?;
        }

        if desired.is_empty() {
            info!("No authorized peers — interface left with no peers");
        } else {
            info!("Peer reconciliation complete ({} peers active)", desired.len());
        }

        if let Err(e) = self.sync_port_rules(desired) {
            warn!("Port rule sync failed (iptables may be unavailable): {:?}", e);
        }

        Ok(())
    }

    /// Return the public keys of all currently configured peers on the interface.
    pub fn get_current_peer_pubkeys(&self) -> Result<Vec<String>> {
        // `wg show <iface> peers` prints one pubkey per line (or nothing)
        let out = run_cmd("wg", &["show", &self.interface, "peers"])
            .unwrap_or_default();
        let keys: Vec<String> = out
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect();
        Ok(keys)
    }

    /// Add or update a single peer.
    pub fn set_peer(&self, peer: &WireGuardPeer) -> Result<()> {
        let allowed_ips = peer.allowed_ips.join(",");

        let mut args: Vec<&str> = vec!["set", &self.interface, "peer", &peer.pubkey];

        if let Some(ep) = &peer.endpoint {
            args.push("endpoint");
            args.push(ep.as_str());
        }

        // Always set allowed-ips and persistent-keepalive
        args.push("allowed-ips");
        args.push(&allowed_ips);
        args.push("persistent-keepalive");
        args.push("25");

        run_cmd_status("wg", &args)
    }

    /// Remove a peer by its public key.
    pub fn remove_peer(&self, pubkey: &str) -> Result<()> {
        run_cmd_status("wg", &["set", &self.interface, "peer", pubkey, "remove"])
    }

    // ── Port enforcement ──────────────────────────────────────────────────

    /// Rebuild iptables rules for the interface's dedicated chain so that peers
    /// with `allowed_ports` can only send traffic on those TCP/UDP ports.
    ///
    /// Uses a chain named `SPIFFEWG-<interface>` jumped to from INPUT.  The chain
    /// is flushed and rebuilt on every call, making the operation idempotent.
    /// Peers with `allowed_ports = None` are accepted without restriction.
    pub fn sync_port_rules(&self, peers: &[WireGuardPeer]) -> Result<()> {
        let chain = format!("SPIFFEWG-{}", self.interface);

        // Create the chain if it doesn't already exist.
        let _ = Command::new("iptables")
            .args(["-N", &chain])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        // Ensure INPUT jumps into the chain (insert at position 1 if missing).
        let jump_exists = Command::new("iptables")
            .args(["-C", "INPUT", "-i", &self.interface, "-j", &chain])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !jump_exists {
            run_cmd_status("iptables", &["-I", "INPUT", "1", "-i", &self.interface, "-j", &chain])?;
        }

        // Flush chain to rebuild from scratch.
        run_cmd_status("iptables", &["-F", &chain])?;

        // Always allow ICMP so ping/traceroute keep working.
        run_cmd_status("iptables", &["-A", &chain, "-p", "icmp", "-j", "ACCEPT"])?;

        for peer in peers {
            // Extract the bare IP from the first allowed-IP CIDR (e.g. "10.8.0.2/32" → "10.8.0.2").
            let src_ip = peer.allowed_ips
                .first()
                .map(|cidr| cidr.split('/').next().unwrap_or(cidr).to_string())
                .unwrap_or_else(|| "0.0.0.0".to_string());

            match &peer.allowed_ports {
                Some(ports) if !ports.is_empty() => {
                    for pr in ports {
                        let dport = pr.to_iptables_dport();
                        for proto in &["tcp", "udp"] {
                            run_cmd_status("iptables", &[
                                "-A", &chain,
                                "-s", &src_ip,
                                "-p", proto,
                                "--dport", &dport,
                                "-j", "ACCEPT",
                            ])?;
                        }
                    }
                    // Block everything else from this peer.
                    run_cmd_status("iptables", &["-A", &chain, "-s", &src_ip, "-j", "DROP"])?;
                    let ranges: Vec<String> = ports.iter().map(|r| r.to_string()).collect();
                    info!("{} restricted to {}", peer.spiffe_id, ranges.join(", "));
                }
                _ => {
                    // No restriction: accept all traffic from this peer.
                    run_cmd_status("iptables", &["-A", &chain, "-s", &src_ip, "-j", "ACCEPT"])?;
                }
            }
        }

        Ok(())
    }

    // ── Diagnostics ───────────────────────────────────────────────────────

    /// Print a human-readable summary of the interface and its peers.
    pub fn show(&self) -> Result<()> {
        let out = run_cmd("wg", &["show", &self.interface])
            .context("Failed to run `wg show`")?;
        println!("{}", out);
        Ok(())
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Helpers
// ──────────────────────────────────────────────────────────────────────────────

/// Run a command and return its stdout as a String (stderr is discarded).
fn run_cmd(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("Failed to spawn `{} {}`", program, args.join(" ")))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Run a command and return an error if it exits non-zero.
fn run_cmd_status(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program)
        .args(args)
        .status()
        .with_context(|| format!("Failed to spawn `{} {}`", program, args.join(" ")))?;
    if !status.success() {
        anyhow::bail!(
            "`{} {}` exited with status {}",
            program,
            args.join(" "),
            status
        );
    }
    Ok(())
}

// ──────────────────────────────────────────────────────────────────────────────
// Helper: convert a PeerResponse overlay_ip → allowed-IPs /32 or /128
// ──────────────────────────────────────────────────────────────────────────────

/// Strip the CIDR prefix from an overlay address (e.g. `10.8.0.2/24` → `10.8.0.2`)
/// and return it as a host route (`10.8.0.2/32`).
pub fn overlay_to_host_route(overlay_ip: &str) -> String {
    let addr = overlay_ip.split('/').next().unwrap_or(overlay_ip);
    if addr.contains(':') {
        format!("{}/128", addr) // IPv6
    } else {
        format!("{}/32", addr)  // IPv4
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Tests
// ──────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_overlay_to_host_route_ipv4() {
        assert_eq!(overlay_to_host_route("10.8.0.2/24"), "10.8.0.2/32");
        assert_eq!(overlay_to_host_route("10.8.0.1/24"), "10.8.0.1/32");
        assert_eq!(overlay_to_host_route("192.168.100.5"), "192.168.100.5/32");
    }

    #[test]
    fn test_overlay_to_host_route_ipv6() {
        assert_eq!(overlay_to_host_route("fd00::1/64"), "fd00::1/128");
    }
}
