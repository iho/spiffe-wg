**spys** — SPIFFE + WireGuard: Lightweight Zero-Trust Networking for Self-Hosters

`spys` (SPIFFE-WG) is a minimal, Rust-based tool that brings **SPIFFE workload identity** together with **WireGuard** to create secure, dynamic overlay networks. It is designed for solo developers, homelab enthusiasts, and small teams who want proper zero-trust networking without the complexity of Kubernetes, Istio, or full SPIRE deployments.

### Why spys?

- **True zero-trust**: Nodes authenticate via short-lived SPIFFE SVIDs (X.509 certificates) and only see the peers they are explicitly authorized to talk to.
- **NAT-friendly**: Automatic endpoint discovery and updates — works great for home servers behind residential NAT talking to VPS nodes.
- **Lightweight**: Single static binaries, SQLite backend, <15 MB RAM footprint.
- **Self-hosted friendly**: Runs on bare metal, Docker Compose, VMs, or anywhere you run WireGuard.
- **Fast revocation**: Compromised nodes are removed from peer lists within seconds.

### Core Components

- **`spiffe-wg-server`** — Central lightweight control plane (runs on a VPS or any reachable host).
  - Issues and rotates SVIDs.
  - Manages node registration, WireGuard public keys, overlay IPs, and advertised endpoints.
  - Enforces policy-based authorization (who can talk to whom).
- **`spiffe-wg-agent`** — Runs on every node (home servers, VPSes, etc.).
  - Bootstraps with a one-time token.
  - Periodically syncs authorized peers via mTLS.
  - Dynamically manages the local WireGuard interface (add/remove/update peers, endpoints, AllowedIPs).
- **`spiffe-wg-common`** — Shared types, config, and API definitions.

### Quick Start

See `spiffe_wg_design.md` for full architecture, configuration examples, and CLI workflows.

1. **Initialize the control plane** (on your VPS):
   ```bash
   spiffe-wg-server init --config server.yaml
   spiffe-wg-server run --config server.yaml
   ```

2. **Generate bootstrap tokens**:
   ```bash
   spiffe-wg-server token create --spiffe-id spiffe://spiffe-wg.local/node/vps-registry --ttl 1h
   spiffe-wg-server token create --spiffe-id spiffe://spiffe-wg.local/node/home-llm --ttl 1h
   ```

3. **Bootstrap and run agents** on each node:
   ```bash
   spiffe-wg-agent bootstrap --config agent.yaml --token <token> --ca-cert ca.crt
   spiffe-wg-agent run --config agent.yaml
   ```

The agents will automatically set up the `spiffewg0` interface and keep peer lists in sync.

### Features

- Short-lived SVIDs with automatic rotation.
- Policy-driven peer authorization (source → destination + optional port filters).
- Dynamic WireGuard interface management via Netlink (Linux) / cross-platform support.
- SQLite-based control plane (no external DB required).
- mTLS everywhere with rustls.
- Designed for geo-arbitrage / hybrid setups (home cluster ↔ VPS registry, etc.).

### Project Status

Early stage / actively developed (first commit today). The server binary is largely functional (bootstrap, sync, CA, policy enforcement). Agent implementation and full WireGuard Netlink integration are in progress.

### Building

```bash
cargo build --release
```

Binaries will be available in `target/release/` for:
- `spiffe-wg-server`
- `spiffe-wg-agent`

### Configuration

See `server.yaml` and `agent.yaml` examples in the repo root, and the detailed explanations in `spiffe_wg_design.md`.

### Security Notes

- Bootstrap tokens are one-time use and time-limited.
- Agents pin the control-plane CA (do not rely on public web PKI for the control plane).
- WireGuard AllowedIPs are strictly enforced per policy — overlay IP spoofing is prevented.

### Roadmap

- Full agent daemon with Netlink / interface reconciliation.
- Better CLI UX and status commands.
- Docker / systemd examples.
- Optional mutual WireGuard key rotation.
- Monitoring / metrics endpoint.
- More policy features (port ranges, tags, etc.).

---

**Made with ❤️ for self-hosters who want proper zero-trust without the enterprise bloat.**

Contributions, issues, and ideas are welcome!  
See `spiffe_wg_design.md` for the full technical specification.
