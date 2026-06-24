# SPIFFE-WG: Lightweight Zero-Trust Networking for Self-Hosters

This document provides a design specification and implementation blueprint for **spiffe-wg**, a lightweight Rust-based security tool integrating SPIFFE workload identity with WireGuard. It is designed for solo developers and small teams who want secure, dynamic, zero-trust overlay networks on bare metal, docker-compose, or VMs without Kubernetes.

---

## 1. System Architecture

In `spiffe-wg`, we map **SPIFFE Node Identities** directly to **WireGuard public keys** and overlay IP addresses. A central, lightweight control plane coordinates identity validation, token bootstrapping, IP allocation, policy enforcement, and peer-to-peer discovery.

```mermaid
sequenceDiagram
    participant AgentA as Agent A (Home LLM)
    participant CP as Control Plane (spiffe-wg-server)
    participant AgentB as Agent B (VPS Registry)

    Note over AgentA,CP: Phase 1: Bootstrapping SVIDs
    AgentA->>CP: 1. Bootstrap CLI with Token
    CP-->>AgentA: Validate token, sign SVID Certificate
    AgentB->>CP: 1. Bootstrap CLI with Token
    CP-->>AgentB: Validate token, sign SVID Certificate

    Note over AgentA,CP: Phase 2: Dynamic Peer Registration & Discovery
    AgentA->>CP: 2. Check-in via mTLS (Send WG PubKey, Endpoint)
    CP-->>AgentA: Authorized Peers List (empty / waiting for B)
    AgentB->>CP: 2. Check-in via mTLS (Send WG PubKey, Endpoint)
    CP-->>AgentB: Authorized Peers List (A, but no Endpoint yet)
    
    AgentA->>CP: 3. Periodic Poll (via mTLS)
    CP-->>AgentA: Peer B (PubKey, Public Endpoint, IP 10.8.0.1)
    
    Note over AgentA: Configures local wg interface:<br/>Adds Peer B (Endpoint: vps:51820)
    Note over AgentB: Configures local wg interface:<br/>Adds Peer A (No Endpoint, waits for handshake)
    
    AgentA->>AgentB: 4. WireGuard Handshake (NAT traversal to VPS)
    Note over AgentA,AgentB: Secure Overlay Tunnel Established!
```

---

## 2. Sample Configuration Files

### A. Control Plane Configuration (`server.yaml`)
The control plane runs on a central, publicly accessible server (e.g., your VPS). It contains the root certificate authority configuration, the database location, and access control policies.

```yaml
# server.yaml
trust_domain: "spiffe-wg.local"
db_path: "/var/lib/spiffe-wg/control-plane.db"
listen_address: "0.0.0.0:8443"

# Root CA settings for SVID generation (certificates)
ca:
  organization: "SPIFFE-WG Local CA"
  svid_ttl_hours: 24             # Short-lived SVIDs for automated rotation
  cert_path: "/var/lib/spiffe-wg/ca.crt"
  key_path: "/var/lib/spiffe-wg/ca.key"

# Access Control Policy: Defines overlay network topology.
# By default, a zero-trust model is enforced: no peers can talk unless explicitly listed here.
policies:
  - name: "llm-to-registry"
    source: "spiffe://spiffe-wg.local/node/home-llm"
    destination: "spiffe://spiffe-wg.local/node/vps-registry"
    allowed_ports: [443, 5000] # Optional port enforcement (layer-4 filter config)
```

### B. Agent Configuration - VPS Registry Node (`agent.yaml`)
This configuration resides on the VPS, which acts as a static node with a publicly routable IP.

```yaml
# agent.yaml (VPS Registry)
node_identity: "spiffe://spiffe-wg.local/node/vps-registry"
control_plane:
  endpoint: "https://control-plane.spiffe-wg.local:8443"
  ca_cert: "/etc/spiffe-wg/control-plane-ca.crt"
  data_dir: "/var/lib/spiffe-wg"

wireguard:
  interface_name: "spiffewg0"
  listen_port: 51820
  overlay_ip: "10.8.0.1/24"
  # Because this node is public, we advertise its endpoint so NAT-behind nodes can reach it.
  advertised_endpoint: "vps-registry.example.com:51820"
```

### C. Agent Configuration - Home LLM Node (`agent.yaml`)
This configuration runs on the home server, which is behind a residential NAT.

```yaml
# agent.yaml (Home LLM)
node_identity: "spiffe://spiffe-wg.local/node/home-llm"
control_plane:
  endpoint: "https://control-plane.spiffe-wg.local:8443"
  ca_cert: "/etc/spiffe-wg/control-plane-ca.crt"
  data_dir: "/var/lib/spiffe-wg"

wireguard:
  interface_name: "spiffewg0"
  listen_port: 51820
  overlay_ip: "10.8.0.2/24"
  # No advertised_endpoint: this node is behind NAT and will initiate the tunnel.
```

---

## 3. CLI Workflow

### Step 1: Initialize the Control Plane
On the VPS or orchestrator host, generate the CA and database:

```bash
# Initialize CA certificates and SQLite DB
spiffe-wg-server init --config /etc/spiffe-wg/server.yaml

# Start the control plane daemon
spiffe-wg-server run --config /etc/spiffe-wg/server.yaml
```

### Step 2: Register Nodes and Obtain Bootstrap Tokens
To authorize agents to connect and receive their initial credentials, generate one-time cryptographically secure bootstrap tokens.

```bash
# Generate bootstrap token for the VPS registry node
spiffe-wg-server token create \
  --spiffe-id spiffe://spiffe-wg.local/node/vps-registry \
  --ttl 1h

# Output: 
# Token: swgt_vps_8f9e2d84a1e941...
# Copy the CA cert to hand to the agent: /var/lib/spiffe-wg/ca.crt

# Generate bootstrap token for the Home LLM server
spiffe-wg-server token create \
  --spiffe-id spiffe://spiffe-wg.local/node/home-llm \
  --ttl 1h

# Output:
# Token: swgt_llm_df3a7a92c4b81e...
```

### Step 3: Bootstrap and Start Agent on VPS Registry Node
Distribute the corresponding token and `ca.crt` to the host:

```bash
# Verify the control plane CA and request the initial SVID (X.509 cert/key)
spiffe-wg-agent bootstrap \
  --config /etc/spiffe-wg/agent.yaml \
  --token swgt_vps_8f9e2d84a1e941... \
  --ca-cert /etc/spiffe-wg/control-plane-ca.crt

# Run the agent daemon
spiffe-wg-agent run --config /etc/spiffe-wg/agent.yaml
```

### Step 4: Bootstrap and Start Agent on Home LLM Node
Similarly, bootstrap the home server:

```bash
spiffe-wg-agent bootstrap \
  --config /etc/spiffe-wg/agent.yaml \
  --token swgt_llm_df3a7a92c4b81e... \
  --ca-cert /etc/spiffe-wg/control-plane-ca.crt

spiffe-wg-agent run --config /etc/spiffe-wg/agent.yaml
```

---

## 4. Generated WireGuard Configurations

The agent dynamically constructs and updates the local interface state. If compiled to emit a standard `wg-quick` configuration structure for backup/debugging purposes, here is what `spiffe-wg` creates for each agent:

### Generated on VPS Registry Node (`/etc/wireguard/spiffewg0.conf`)
```ini
[Interface]
PrivateKey = <Local Agent Private Key Generated in /var/lib/spiffe-wg/wg.key>
ListenPort = 51820
Address = 10.8.0.1/24

# Authorized Peer: Home LLM
# AllowedIPs is restricted to the specific overlay IP assigned to Home LLM (zero-trust routing)
[Peer]
PublicKey = <Home LLM WireGuard Public Key>
AllowedIPs = 10.8.0.2/32
# PersistentKeepalive is automatically set by the server for NAT-behind peers
PersistentKeepalive = 25
```

### Generated on Home LLM Node (`/etc/wireguard/spiffewg0.conf`)
```ini
[Interface]
PrivateKey = <Local Agent Private Key Generated in /var/lib/spiffe-wg/wg.key>
ListenPort = 51820
Address = 10.8.0.2/24

# Authorized Peer: VPS Registry
[Peer]
PublicKey = <VPS Registry WireGuard Public Key>
AllowedIPs = 10.8.0.1/32
Endpoint = vps-registry.example.com:51820
PersistentKeepalive = 25
```

---

## 5. Agent Management Logic

```
   ┌─────────────────────────────────────────────────────────────┐
   │                       spiffe-wg-agent                       │
   └──────────────────────────────┬──────────────────────────────┘
                                  │
          ┌───────────────────────┼────────────────────────┐
          ▼                       ▼                        ▼
 ┌─────────────────┐     ┌─────────────────┐      ┌──────────────────┐
 │ X.509 SVID CA   │     │ Sync Peers &    │      │ Interface        │
 │ Renewal Loop    │     │ Endpoint Info   │      │ Management       │
 └────────┬────────┘     └────────┬────────┘      └────────┬─────────┘
          │                       │                        │
          │                       │                        │
          ▼                       ▼                        ▼
 mTLS Renewal request   mTLS GET /peers          Add/Remove peers on
 every 4 hours          every 30 seconds         wg interface in kernel
```

### A. Dynamic Interface Management
Spawning shell commands like `wg` or `wg-quick` is fragile and platform-dependent. In Rust, the agent should directly manage the kernel interface using:
- **Linux**: Netlink socket interface.
- **macOS/BSD/Windows**: Userspace WireGuard (e.g. `wireguard-go`) or the platform's native virtual network configuration API.

**Implementation detail (Linux Netlink interface configuration)**:
The agent dynamically reconciles the interface state without dropping existing peer sessions:
1. Ensure the link (e.g., `spiffewg0`) exists. If not, create it: `ip link add dev spiffewg0 type wireguard`.
2. Assign the overlay IP (e.g., `10.8.0.2/24`) and bring the interface UP.
3. Every sync cycle:
   - Request authorized peers from the control plane.
   - Read current active peers from the kernel interface.
   - Calculate diff:
     - **Add** peers that exist in the control plane policy but not in the kernel interface.
     - **Update** endpoint details or allowed IPs for changed peers.
     - **Remove** peers no longer listed (immediate revocation).

### B. Peer Authorization via SPIFFE IDs
The server validates authorization using SPIFFE identities verified through client certificates:
1. When Agent A requests its peer list via mTLS, the Control Plane extracts Agent A's SPIFFE ID from the client certificate Subject Alternative Name (SAN) URI (e.g., `spiffe://spiffe-wg.local/node/home-llm`).
2. The Control Plane performs a lookup in the SQLite policy table.
3. It finds that `home-llm` is authorized to talk to `vps-registry`.
4. The Control Plane fetches `vps-registry`'s registered WireGuard public key and network metadata.
5. The list is packaged into a JSON response and returned to Agent A over the TLS channel.

### C. Certificate (SVID) Rotation Workflow
To maintain high security, the agent performs seamless in-memory certificate rotation:
1. The SVID (issued during bootstrap or previous rotation) has a lifetime of 24 hours.
2. The agent runs a background thread checking the SVID's expiration.
3. At **50% of the SVID's lifetime** (after 12 hours), the agent initiates rotation:
   - Generates a new ephemeral private key in memory.
   - Creates a Certificate Signing Request (CSR) signed by the new key.
   - Sends the CSR to the control plane's `/renew` endpoint over the *current* valid mTLS connection (authenticating with the *old* certificate).
   - The Control Plane verifies the CSR matches the SPIFFE ID in the current client certificate, signs it using the CA, and returns the new X.509 SVID.
   - The agent swaps the in-memory certificate/key pair and updates the local disk storage `/var/lib/spiffe-wg/agent.crt`.
   - New mTLS connections use the updated SVID. Old connection handles are dropped.

---

## 6. Rust Implementation Stack (Recommended)

To keep memory footprint under **15MB** and compile to a single static binary:

| Purpose | Recommended Crate | Rationale |
| :--- | :--- | :--- |
| **Control Plane API Server** | `axum` + `hyper` | Extremely fast, async-native, first-class support for HTTP/2 and mTLS. |
| **mTLS / TLS / Crypto** | `rustls` + `rcgen` | Modern, safe Rust implementation of TLS. Avoids standard OpenSSL linking bugs. `rcgen` for in-memory CSR generation. |
| **Database** | `sqlx` (with SQLite) | Compile-time query validation, async, requires no running database server (single file). |
| **WireGuard Control (Linux)** | `netlink-packet-wireguard` | Interacts directly with the Linux kernel Netlink subsystem for maximum performance and reliability. |
| **WireGuard Cross-platform** | `defguard_wireguard_rs` | A wrapper that simplifies managing wireguard interfaces across both Linux (Netlink) and userspace implementations (macOS/Windows). |
| **Configuration Parsing** | `serde` + `serde_yaml` | The gold standard for configuration deserialization in Rust. |

---

## 7. Security Considerations & Best Practices

1. **Overlay IP Squatting**: 
   Since peer authorization determines access, the agent must *only* trust IP mappings provided by the control plane. Manual IP assignments should be forbidden. If an agent tries to modify its local configurations to use another node's IP, the control plane will reject communications, and other agents' WireGuard configurations will not route traffic to the malicious node because the `AllowedIPs` filter matches strictly to the public key.
2. **NAT & Endpoint Recovery**:
   When home servers change residential WAN IPs, the WireGuard handshake fails. The agent solves this by continually sending heartbeat "check-in" packets to the control plane. If the control plane detects a changed public endpoint for the VPS, it updates the database, and the home agent pulls the updated endpoint within 30 seconds, restoring the tunnel automatically.
3. **Compromised Node Revocation**:
   If a home server is compromised, the administrator deletes the node configuration from `server.yaml` (or deletes it via the SQLite db). In the next poll cycle (max 30 seconds), all other peers receive an updated peer list omitting the compromised node. Their agents delete the public key from the kernel interface, closing the tunnel immediately.
4. **Bootstrapping Trust**:
   To prevent Man-in-the-Middle during bootstrapping, the agent *must* be pinned to the control plane CA root (`ca_cert`). Standard public web PKI should not be trusted for verifying control plane nodes to prevent external certificate generation attacks.
