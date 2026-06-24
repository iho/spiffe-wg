//! End-to-end integration test for the spiffe-wg control plane + agent.
//!
//! Cargo automatically builds both binaries referenced below and injects
//! their paths via `CARGO_BIN_EXE_*` environment variables before running.
//!
//! Flow tested (no WireGuard, no root required):
//!   1. `server init`          — CA + DB initialisation
//!   2. `server token create`  — one-time bootstrap token
//!   3. `server run`           — mTLS HTTPS daemon (background)
//!   4. `agent bootstrap`      — token → SVID cert written to disk
//!   5. `agent sync` (via CLI) — mTLS handshake + peer list response

use std::{
    env,
    fs,
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn server_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_spiffe-wg-server"))
}

fn agent_bin() -> PathBuf {
    server_bin()
        .parent()
        .expect("binary has a parent dir")
        .join("spiffe-wg-agent")
}

fn tmp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("spiffe-wg-e2e")
        .join(label);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_server_config(dir: &Path) -> PathBuf {
    let cfg_path = dir.join("server.yaml");
    let yaml = format!(
        r#"trust_domain: "spiffe-wg.local"
db_path: "{db}"
listen_address: "127.0.0.1:18443"
ca:
  organization: "SPIFFE-WG E2E Test CA"
  svid_ttl_hours: 1
  cert_path: "{cert}"
  key_path:  "{key}"
policies:
  - name: "llm-to-registry"
    source: "spiffe://spiffe-wg.local/node/home-llm"
    destination: "spiffe://spiffe-wg.local/node/vps-registry"
"#,
        db   = dir.join("control-plane.db").display(),
        cert = dir.join("ca.crt").display(),
        key  = dir.join("ca.key").display(),
    );
    fs::write(&cfg_path, yaml).expect("write server.yaml");
    cfg_path
}

fn write_agent_config(dir: &Path, data_dir: &Path) -> PathBuf {
    let cfg_path = dir.join("agent.yaml");
    let yaml = format!(
        r#"node_identity: "spiffe://spiffe-wg.local/node/home-llm"
control_plane:
  endpoint: "https://127.0.0.1:18443"
  ca_cert: "{ca}"
  data_dir: "{data}"
wireguard:
  interface_name: "spiffewg0"
  listen_port: 51820
  overlay_ip: "10.8.0.2/24"
  advertised_endpoint: null
"#,
        ca   = data_dir.join("control-plane-ca.crt").display(),
        data = data_dir.display(),
    );
    fs::write(&cfg_path, yaml).expect("write agent.yaml");
    cfg_path
}

fn wait_for_port(port: u16, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    false
}

/// Kills the child process when dropped.
struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// ─── Test ─────────────────────────────────────────────────────────────────────

#[test]
fn e2e_bootstrap_and_sync() {
    let dir      = tmp_dir("e2e_bootstrap_sync");
    let data_dir = dir.join("agent-data");
    fs::create_dir_all(&data_dir).unwrap();

    let server_cfg = write_server_config(&dir);
    let agent_cfg  = write_agent_config(&dir, &data_dir);

    // ── Step 1: server init ───────────────────────────────────────────────
    println!("\n[e2e] Step 1: server init");
    let out = Command::new(server_bin())
        .args(["init", "-c", server_cfg.to_str().unwrap()])
        .output()
        .expect("server init spawn");
    assert!(
        out.status.success(),
        "server init failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let ca_cert = dir.join("ca.crt");
    assert!(ca_cert.exists(), "CA cert not created by init");
    println!("[e2e] ✓ CA initialised at {}", ca_cert.display());

    // ── Step 2: token create ─────────────────────────────────────────────
    println!("\n[e2e] Step 2: server token create");
    let out = Command::new(server_bin())
        .args([
            "token", "create",
            "--spiffe-id", "spiffe://spiffe-wg.local/node/home-llm",
            "--ttl", "5m",
            "-c", server_cfg.to_str().unwrap(),
        ])
        .output()
        .expect("token create spawn");
    assert!(
        out.status.success(),
        "token create failed:\n{}",
        String::from_utf8_lossy(&out.stderr),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let token = stdout
        .lines()
        .find(|l| l.starts_with("Token: "))
        .map(|l| l.trim_start_matches("Token: ").trim().to_string())
        .expect("could not parse token from output");
    assert!(token.starts_with("swgt_"), "unexpected token format");
    println!("[e2e] ✓ Token created: {}…", &token[..18]);

    // ── Step 3: server run (background) ──────────────────────────────────
    println!("\n[e2e] Step 3: server run (background)");
    let server_proc = Command::new(server_bin())
        .args(["run", "-c", server_cfg.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("server run spawn");
    let _server_guard = KillOnDrop(server_proc);

    let ready = wait_for_port(18443, Duration::from_secs(15));
    assert!(ready, "server did not open port 18443 within 15 s");
    // Allow TLS stack to fully initialise
    thread::sleep(Duration::from_millis(400));
    println!("[e2e] ✓ Server listening on port 18443");

    // ── Step 4: agent bootstrap ───────────────────────────────────────────
    println!("\n[e2e] Step 4: agent bootstrap");
    let out = Command::new(agent_bin())
        .args([
            "bootstrap",
            "-c",        agent_cfg.to_str().unwrap(),
            "--token",   &token,
            "--ca-cert", ca_cert.to_str().unwrap(),
        ])
        .output()
        .expect("agent bootstrap spawn");
    assert!(
        out.status.success(),
        "agent bootstrap failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let agent_cert = data_dir.join("agent.crt");
    let agent_key  = data_dir.join("agent.key");
    let local_ca   = data_dir.join("control-plane-ca.crt");
    assert!(agent_cert.exists(), "agent.crt not written");
    assert!(agent_key.exists(),  "agent.key not written");
    assert!(local_ca.exists(),   "control-plane-ca.crt not written");

    let cert_pem = fs::read_to_string(&agent_cert).unwrap();
    assert!(cert_pem.contains("BEGIN CERTIFICATE"));
    println!("[e2e] ✓ SVID + CA written to {}", data_dir.display());

    // ── Step 5: agent sync (mTLS, no WireGuard) ───────────────────────────
    // Verify the agent can connect back to the server using its freshly-issued
    // SVID cert and receive a (possibly empty) peer list.
    println!("\n[e2e] Step 5: agent sync via reqwest/mTLS");
    let sync_result = do_sync_call(&data_dir);
    match sync_result {
        Ok(peer_count) => {
            println!("[e2e] ✓ Sync returned {peer_count} peer(s)");
        }
        Err(e) => panic!("[e2e] Sync call failed: {e}"),
    }

    println!("\n[e2e] ✅ All end-to-end checks passed");
}

/// Drive one mTLS sync call using `reqwest` (same logic as the agent client).
/// Returns the number of peers in the response.
fn do_sync_call(data_dir: &Path) -> Result<usize, String> {

    // Read the agent's SVID cert+key and the CA cert
    let cert_pem = fs::read_to_string(data_dir.join("agent.crt"))
        .map_err(|e| format!("read agent.crt: {e}"))?;
    let key_pem = fs::read_to_string(data_dir.join("agent.key"))
        .map_err(|e| format!("read agent.key: {e}"))?;
    let ca_pem = fs::read_to_string(data_dir.join("control-plane-ca.crt"))
        .map_err(|e| format!("read control-plane-ca.crt: {e}"))?;

    // The reqwest builder is async — run it in a blocking runtime.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("build tokio runtime: {e}"))?;

    rt.block_on(async move {
        let ca_cert = reqwest::Certificate::from_pem(ca_pem.as_bytes())
            .map_err(|e| format!("parse CA cert: {e}"))?;

        let identity_pem = format!("{cert_pem}\n{key_pem}");
        let identity = reqwest::Identity::from_pem(identity_pem.as_bytes())
            .map_err(|e| format!("build identity: {e}"))?;

        let client = reqwest::Client::builder()
            .add_root_certificate(ca_cert)
            .tls_built_in_root_certs(false)   // trust only our test CA
            .identity(identity)
            .build()
            .map_err(|e| format!("build client: {e}"))?;

        let body = serde_json::json!({
            "wireguard_pubkey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "overlay_ip": "10.8.0.2/24",
            "advertised_endpoint": null
        });

        let resp = client
            .post("https://127.0.0.1:18443/api/v1/sync")
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("HTTP send: {e}"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("sync returned HTTP {status}: {text}"));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("parse response JSON: {e}"))?;

        let peers = json["peers"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0);
        Ok(peers)
    })
}
