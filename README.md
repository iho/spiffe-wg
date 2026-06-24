**spiffe-wg** — SPIFFE + WireGuard: Lightweight Zero-Trust Networking for Self-Hosters

`spiffe-wg` (SPIFFE-WG) is a minimal, Rust-based tool that brings **SPIFFE workload identity** together with **WireGuard** to create secure, dynamic overlay networks. Designed for solo developers, homelab enthusiasts, and small teams who want proper zero-trust networking without the complexity of Kubernetes, Istio, or full SPIRE deployments.

## Why spiffe-wg?

- **True zero-trust**: Nodes authenticate via short-lived SPIFFE SVIDs (X.509 certificates) and only see the peers they are explicitly authorized to talk to.
- **NAT-friendly**: Automatic endpoint discovery and updates — works great for home servers behind residential NAT talking to VPS nodes.
- **Lightweight**: Single static binaries, SQLite backend, <15 MB RAM footprint.
- **Self-hosted friendly**: Runs on bare metal, Docker Compose, VMs, or anywhere you can run WireGuard.
- **Fast revocation**: Compromised nodes are removed from peer lists within seconds; stale nodes are automatically excluded after 5 minutes without check-in.

## Core Components

- **`spiffe-wg-server`** — Central lightweight control plane (runs on a VPS or any reachable host).
  - Issues and rotates SVIDs (X.509 client certificates with SPIFFE URI SANs).
  - Manages node registration: WireGuard public keys, overlay IPs, and advertised endpoints.
  - Enforces policy-based authorization (who can talk to whom, on which ports).
  - Persists everything in SQLite — no external database required.
- **`spiffe-wg-agent`** — Runs on every node (home servers, VPSes, etc.).
  - Bootstraps with a one-time token from the control plane.
  - Periodically syncs authorized peers via mTLS (client cert from SVID).
  - Dynamically manages the local WireGuard interface (add/remove/update peers).
  - Enforces inbound port restrictions via iptables.
  - Automatically renews SVIDs at half-lifetime.
- **`spiffe-wg-common`** — Shared types, config structs, and API definitions.

## Building

```bash
cargo build --release
```

Binaries land in `target/release/`:
- `spiffe-wg-server`
- `spiffe-wg-agent`

Requires Rust 1.75+ and a Linux host with WireGuard kernel support and `wg`/`ip`/`iptables` in `PATH` (agent only).

## Configuration

### Server (`server.yaml`)

```yaml
trust_domain: "spiffe-wg.local"
db_path: "control-plane.db"
listen_address: "0.0.0.0:8443"
ca:
  organization: "SPIFFE-WG Local CA"
  svid_ttl_hours: 24
  cert_path: "ca.crt"
  key_path: "ca.key"
policies:
  - name: "llm-to-registry"
    source: "spiffe://spiffe-wg.local/node/home-llm"
    destination: "spiffe://spiffe-wg.local/node/vps-registry"
    # allowed_ports: [443, "8000-8080"]   # optional; omit for unrestricted
```

`policies` is optional. Policies can be managed at runtime without restarting the server (see [Policy management](#policy-management)).

### Agent (`agent.yaml`)

```yaml
node_identity: "spiffe://spiffe-wg.local/node/home-llm"
control_plane:
  endpoint: "https://<server-ip>:8443"
  ca_cert: "/etc/spiffe-wg/ca.crt"       # pinned control-plane CA
  data_dir: "/var/lib/spiffe-wg/agent"   # stores wg.key, wg.pub, agent.crt, agent.key
wireguard:
  interface_name: "spiffewg0"
  listen_port: 51820
  overlay_ip: "10.8.0.2/24"
  advertised_endpoint: null              # set to "1.2.3.4:51820" if publicly reachable
```

## Quickstart

### 1 — Initialize the control plane (one time)

```bash
# On your VPS / server host
spiffe-wg-server init --config server.yaml
```

This generates the root CA (`ca.crt` / `ca.key`), creates the SQLite database, and seeds any policies defined in `server.yaml`.

### 2 — Run the server

```bash
spiffe-wg-server run --config server.yaml
```

The server binds mTLS on `0.0.0.0:8443`. Logs go to stdout; set `RUST_LOG=debug` for verbose output.

### 3 — Create bootstrap tokens (one per node)

```bash
spiffe-wg-server token create \
  --spiffe-id spiffe://spiffe-wg.local/node/vps-registry \
  --ttl 1h \
  --config server.yaml

spiffe-wg-server token create \
  --spiffe-id spiffe://spiffe-wg.local/node/home-llm \
  --ttl 1h \
  --config server.yaml
```

Each command prints a single-use token to stdout. Tokens are invalidated immediately after use or when the TTL expires. TTL accepts `s`, `m`, `h`, `d` suffixes.

If you need to cancel a token before it is used:

```bash
# List tokens and their status (ACTIVE / USED / EXPIRED)
spiffe-wg-server token list --config server.yaml

# Revoke a specific token (paste the full value printed by `token create`)
spiffe-wg-server token revoke --token swgt_abc123… --config server.yaml
```

### 4 — Bootstrap each agent (one time per node)

Copy `ca.crt` from the server to each node, then:

```bash
# Run as root (WireGuard requires it)
spiffe-wg-agent bootstrap \
  --config agent.yaml \
  --token <token-from-step-3> \
  --ca-cert /etc/spiffe-wg/ca.crt
```

This:
1. Generates a WireGuard Curve25519 keypair (`wg.key`, `wg.pub`) under `data_dir`.
2. Exchanges the token for a signed SVID (`agent.crt`, `agent.key`) over plain HTTPS (CA-pinned).

### 5 — Run the agent

```bash
# Run as root (WireGuard + iptables require it)
spiffe-wg-agent run --config agent.yaml
```

The agent:
- Brings up the WireGuard interface and assigns the overlay IP.
- Syncs with the control plane every 30 seconds (mTLS with the SVID).
- Reconciles the WireGuard peer list against authorized peers.
- Enforces inbound port restrictions via iptables (`SPIFFEWG-<iface>` chain).
- Renews the SVID at half-lifetime automatically.
- Backs off exponentially (5 s → 300 s) on sync failures.

To inspect a running (or stopped) agent without attaching to its process:

```bash
# Shows SVID expiry, WireGuard public key, and live `wg show` output
spiffe-wg-agent status --config agent.yaml
```

## Server Status

```bash
# Print a summary of nodes, policies, and active tokens
spiffe-wg-server status --config server.yaml
```

The health endpoint is also available over HTTPS (no client cert required) for use with monitoring tools:

```bash
curl --cacert ca.crt https://<server>:8443/api/v1/health
# {"status":"ok","nodes":2,"policies":1,"active_tokens":0}
```

The server also exposes a Prometheus metrics endpoint at `GET /metrics` (no client cert required):

```bash
curl --cacert ca.crt https://<server>:8443/metrics
```

Available metrics:

| Metric | Type | Description |
|---|---|---|
| `spiffe_wg_nodes_total` | Gauge | Total registered nodes |
| `spiffe_wg_nodes_stale` | Gauge | Nodes not checked in within 5 minutes |
| `spiffe_wg_policies_total` | Gauge | Total configured policies |
| `spiffe_wg_active_tokens_total` | Gauge | Active (unused, non-expired) bootstrap tokens |
| `spiffe_wg_sync_requests_total` | Counter | Peer sync requests; label `outcome`: `success`, `error` |
| `spiffe_wg_bootstrap_requests_total` | Counter | Bootstrap attempts; label `outcome`: `success`, `auth_failure`, `error` |
| `spiffe_wg_svid_renewals_total` | Counter | SVID renewal requests; label `outcome`: `success`, `error` |

Prometheus scrape config:

```yaml
scrape_configs:
  - job_name: spiffe-wg-server
    scheme: https
    tls_config:
      ca_file: /etc/prometheus/spiffe-wg-ca.crt
    static_configs:
      - targets: ["<server>:8443"]
```

## Policy Management

Policies can be created, listed, and deleted without restarting the server. Changes take effect within the next sync cycle (≤ 30 s).

```bash
# List all policies
spiffe-wg-server policy list --config server.yaml

# Add an unrestricted policy
spiffe-wg-server policy add \
  --name "llm-to-registry" \
  --source "spiffe://spiffe-wg.local/node/home-llm" \
  --destination "spiffe://spiffe-wg.local/node/vps-registry" \
  --config server.yaml

# Add a port-restricted policy — single ports and ranges are both supported
spiffe-wg-server policy add \
  --name "llm-to-registry-restricted" \
  --source "spiffe://spiffe-wg.local/node/home-llm" \
  --destination "spiffe://spiffe-wg.local/node/vps-registry" \
  --ports "443,8000-8080" \
  --config server.yaml

# Remove a policy by ID (see `policy list` for IDs)
spiffe-wg-server policy remove --id 3 --config server.yaml
```

**Port enforcement semantics**: `--ports` restricts what the *destination* node accepts from the *source* on TCP and UDP. The source node sees no port restriction (it is sending, not receiving). ICMP is always allowed.

Each entry in `--ports` (or `allowed_ports` in YAML) can be a single port (`443`) or a contiguous range (`8000-8080`). Ranges map to iptables `--dport start:end` rules, so there is no per-port overhead for wide ranges.

## Node Management

```bash
# List all registered nodes with their last check-in time and staleness status
spiffe-wg-server node list --config server.yaml

# Remove a node (it will no longer appear as an authorized peer)
spiffe-wg-server node remove \
  --spiffe-id "spiffe://spiffe-wg.local/node/old-host" \
  --config server.yaml
```

Nodes that have not checked in within 5 minutes are marked **STALE** in `node list` and are automatically excluded from peer lists returned to other nodes. Removing a node from the database takes effect within the next sync cycle.

## Deployment with Docker

Compose files and Dockerfiles live in `contrib/docker/`. The server and agent have separate files because they run on different machines and have very different runtime requirements.

### Server

```bash
cd contrib/docker
# Edit server.yaml to set your listen address, CA paths, etc.
docker compose -f docker-compose.server.yml up -d

# After first start, extract the generated CA cert to copy to agent nodes
docker compose -f docker-compose.server.yml cp \
    server:/var/lib/spiffe-wg/server/ca.crt ./ca.crt
```

### Agent

The agent creates WireGuard interfaces in the **host network namespace**, so it must run with `--network host`. It also needs `CAP_NET_ADMIN` (for `ip`/`wg`) and `CAP_NET_RAW` (for iptables). The WireGuard kernel module must be loaded on the host before the container starts — the container cannot load kernel modules itself.

```bash
# On each node — load the WireGuard kernel module (once, persists after reboot
# if you add it to /etc/modules)
modprobe wireguard

cd contrib/docker
# Bootstrap once per node
docker compose -f docker-compose.agent.yml run --rm agent \
    spiffe-wg-agent bootstrap \
    --config /etc/spiffe-wg/agent.yaml \
    --token swgt_your_token_here

# Then run the daemon
docker compose -f docker-compose.agent.yml up -d
```

> **Why not `--privileged`?** `--privileged` grants every capability including loading kernel modules and bypassing seccomp. Using explicit `cap_add` gives the same network access needed by WireGuard and iptables while keeping all other restrictions in place.

## Deployment with systemd

Unit files are provided in `contrib/systemd/`.

```bash
# Install binaries
install -m 755 target/release/spiffe-wg-server /usr/local/bin/
install -m 755 target/release/spiffe-wg-agent  /usr/local/bin/

# Create service user for the server (agent runs as root for WireGuard)
useradd --system --no-create-home --shell /usr/sbin/nologin spiffe-wg
install -d -o spiffe-wg -m 750 /var/lib/spiffe-wg/server

# Place your server.yaml / agent.yaml in /etc/spiffe-wg/
install -d -m 750 /etc/spiffe-wg

# Server
cp contrib/systemd/spiffe-wg-server.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now spiffe-wg-server

# Agent (on each node)
cp contrib/systemd/spiffe-wg-agent.service /etc/systemd/system/
systemctl daemon-reload
# Bootstrap first, then enable the daemon
spiffe-wg-agent bootstrap --config /etc/spiffe-wg/agent.yaml --token <token>
systemctl enable --now spiffe-wg-agent
```

Logs appear in the journal:

```bash
journalctl -u spiffe-wg-server -f
journalctl -u spiffe-wg-agent  -f
```

## Logging

Both binaries use structured logging via the `tracing` crate. The default level is `info`.

```bash
# Verbose debug output
RUST_LOG=debug spiffe-wg-server run --config server.yaml

# Quiet — warnings and errors only
RUST_LOG=warn spiffe-wg-agent run --config agent.yaml

# Per-crate filtering
RUST_LOG=spiffe_wg_server=debug,info spiffe-wg-server run --config server.yaml
```

## Security Model

- **Bootstrap tokens** are single-use, time-limited (configurable TTL), and stored as hex-encoded random bytes.
- **Agents pin the control-plane CA** — they do not rely on public web PKI for control plane connections.
- **mTLS everywhere** — after bootstrap, all agent↔server communication requires a valid SVID signed by the CA.
- **SVIDs are short-lived** (default 24 h) and automatically renewed at half-lifetime.
- **WireGuard AllowedIPs** are set per-peer to overlay /32 host routes — overlay IP spoofing is prevented at the kernel level.
- **iptables port enforcement** adds application-layer port restrictions on top of WireGuard for policies with `allowed_ports`.
- **Stale node exclusion** — nodes not checked in for 5 minutes are excluded from peer sync responses.
- **Private key permissions** are set to `0o600` on creation (Unix).

## Project Status

Functional for single-server, multi-node Linux deployments. The following are working:

- [x] Root CA generation and SVID signing (rcgen + rustls)
- [x] Bootstrap (token exchange → SVID issuance)
- [x] mTLS sync with peer authorization
- [x] Automatic SVID renewal
- [x] WireGuard interface and peer reconciliation
- [x] iptables port enforcement
- [x] SQLite-backed policy and node management
- [x] Runtime policy CRUD (no restart required)
- [x] Node inspection and removal CLI
- [x] Stale node auto-exclusion
- [x] Structured logging with `RUST_LOG` control
- [x] Exponential backoff on sync failure
- [x] Token list and revoke CLI
- [x] `server status` summary command
- [x] Unauthenticated health endpoint (`GET /api/v1/health`)
- [x] `agent status` subcommand (SVID expiry + `wg show`)
- [x] systemd unit files (`contrib/systemd/`)

Roadmap:

- [x] Docker Compose and Dockerfiles (`contrib/docker/`)
- [ ] Optional WireGuard key rotation
- [x] Prometheus metrics endpoint (`GET /metrics`)
- [x] Port ranges in policies (`443`, `"8000-8080"` syntax)
- [ ] IPv6 overlay support

---

**Made for self-hosters who want proper zero-trust without the enterprise bloat.**
