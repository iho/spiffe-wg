# Zero-Trust Networking for Your Homelab — Without the Enterprise Bloat

If you run more than one server, you've already hit the problem: how do you let your home NAS talk to your VPS without exposing it to the internet? How do you make sure that if one machine is compromised, it can't reach the others? And how do you do all of this without buying into a $50k/year service mesh that assumes you're running Kubernetes?

The standard answer is "just set up WireGuard." And WireGuard is genuinely great — fast, auditable, minimal. But raw WireGuard is a building material, not a finished house. You still have to figure out:

- How do machines prove who they are?
- How does a new node join without you manually editing configs on every existing node?
- What happens when a machine gets compromised — how fast can you kick it out?
- How do you say "node A can reach port 443 on node B, but nothing else"?

Answering those questions correctly is what **spiffe-wg** is for.

---

## What spiffe-wg Actually Does

spiffe-wg combines two things that belong together but rarely meet outside of large enterprise deployments:

**WireGuard** handles the encrypted tunnels. Every packet between your nodes travels through a kernel-level VPN. There's no userspace overhead, no TLS handshake per request, no performance penalty.

**SPIFFE workload identity** handles authentication. Instead of static pre-shared keys that never rotate, every node gets a short-lived X.509 certificate — an SVID — with a cryptographically verified identity like `spiffe://your-domain/node/home-nas`. These certs expire in 24 hours by default and are automatically renewed. If a node goes dark, it stops renewing and falls off the network within minutes.

The result: an overlay network where every node knows exactly who its peers are, can prove it cryptographically, and loses access automatically when something goes wrong.

---

## The Setup in Plain Terms

There are two moving parts:

**The control plane** (`spiffe-wg-server`) runs on one machine — typically a cheap VPS with a public IP. It's the authority: it issues certificates, stores which nodes exist, and decides who's allowed to talk to whom. It uses SQLite, so there's no database to manage. It fits comfortably in 15 MB of RAM.

**The agent** (`spiffe-wg-agent`) runs on every node — your home server, your VPS, your Raspberry Pi. The agent calls home to the control plane every 30 seconds, gets an updated list of authorized peers, and silently adjusts the local WireGuard interface. New nodes appear automatically. Removed nodes disappear within 30 seconds.

You write policy once, on the server:

```yaml
policies:
  - name: "nas-to-vps"
    source: "spiffe://home.lab/node/home-nas"
    destination: "spiffe://home.lab/node/vps"
    allowed_ports: [443, "8000-9000"]
```

That's it. The NAS can reach ports 443 and 8000–9000 on the VPS. Nothing else. The VPS never needs to be reconfigured — when the policy changes, agents pick it up within one sync cycle.

---

## A Real Walkthrough

Here's what it looks like to set up two nodes — a VPS and a home server.

### Step 1: Start the control plane on your VPS

```bash
# server.yaml
trust_domain: "home.lab"
db_path: "/var/lib/spiffe-wg/control-plane.db"
listen_address: "0.0.0.0:8443"
ca:
  organization: "Home Lab CA"
  svid_ttl_hours: 24
  cert_path: "/var/lib/spiffe-wg/ca.crt"
  key_path: "/var/lib/spiffe-wg/ca.key"
```

```bash
spiffe-wg-server init --config server.yaml
spiffe-wg-server run  --config server.yaml
```

`init` generates a root CA and sets up the database. `run` starts the mTLS API server. Logs go to stdout; set `RUST_LOG=debug` if you want to see every connection.

### Step 2: Create bootstrap tokens

Every new node needs a one-time token to exchange for its certificate. Tokens expire when used or after the TTL — whichever comes first.

```bash
spiffe-wg-server token create \
  --spiffe-id spiffe://home.lab/node/vps \
  --ttl 1h

spiffe-wg-server token create \
  --spiffe-id spiffe://home.lab/node/home-nas \
  --ttl 1h
```

You get back a `swgt_...` string. Copy it — you'll need it once on each node.

### Step 3: Bootstrap each agent

Copy `ca.crt` from the VPS to each node (this is the only manual step — it pins the control plane CA so agents can't be redirected to a rogue server).

```bash
# agent.yaml (on home-nas)
node_identity: "spiffe://home.lab/node/home-nas"
control_plane:
  endpoint: "https://your-vps-ip:8443"
  ca_cert: "/etc/spiffe-wg/ca.crt"
  data_dir: "/var/lib/spiffe-wg/agent"
wireguard:
  interface_name: "spiffewg0"
  listen_port: 51820
  overlay_ip: "10.8.0.2/24"
  advertised_endpoint: null  # null = behind NAT, that's fine
```

```bash
spiffe-wg-agent bootstrap \
  --config agent.yaml \
  --token swgt_your_token_here
```

This generates a WireGuard keypair, exchanges the token for a signed SVID, and writes everything to the data directory. You only do this once per node.

### Step 4: Run the agents

```bash
spiffe-wg-agent run --config agent.yaml
```

The agent brings up `spiffewg0`, assigns the overlay IP, and starts syncing. Within one cycle it will have the authorized peer list and set up WireGuard accordingly. On Linux it also sets iptables rules to enforce any port restrictions you defined.

---

## What Happens When Things Go Wrong

**Node compromised**: remove it from the database. Peers stop seeing it within 30 seconds.

```bash
spiffe-wg-server node remove \
  --spiffe-id spiffe://home.lab/node/compromised-host
```

**Token leaked before use**: revoke it.

```bash
spiffe-wg-server token revoke --token swgt_the_leaked_token
```

**Node goes offline unexpectedly**: it stops checking in. After 5 minutes of silence it's automatically excluded from every other node's peer list — no action required.

**Need to change who can talk to whom**: add or remove a policy. No restart, no redeployment, no editing per-node config files.

```bash
# Add a new policy
spiffe-wg-server policy add \
  --name "monitoring" \
  --source "spiffe://home.lab/node/grafana" \
  --destination "spiffe://home.lab/node/home-nas" \
  --ports "9100"

# Remove a policy
spiffe-wg-server policy remove --id 3
```

---

## Checking on Things

Both binaries tell you what's happening without needing to read log files.

```bash
# Server: nodes, policies, active tokens at a glance
spiffe-wg-server status --config server.yaml

# Server: which nodes have checked in recently
spiffe-wg-server node list --config server.yaml

# Agent: SVID expiry, WireGuard key, live peer state
spiffe-wg-agent status --config agent.yaml
```

The server also exposes `GET /api/v1/health` — no client cert required — for uptime monitors:

```bash
curl --cacert ca.crt https://your-vps:8443/api/v1/health
# {"status":"ok","nodes":3,"policies":2,"active_tokens":0}
```

---

## Running as a Service

systemd unit files are included in `contrib/systemd/`. The server runs as a dedicated non-root user. The agent runs as root (WireGuard and iptables require it) but with capabilities scoped to `CAP_NET_ADMIN` and `CAP_NET_RAW`.

```bash
cp contrib/systemd/spiffe-wg-server.service /etc/systemd/system/
cp contrib/systemd/spiffe-wg-agent.service  /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now spiffe-wg-server   # on the VPS
systemctl enable --now spiffe-wg-agent    # on each node
```

---

## Why Not Just Use WireGuard Directly?

You can. But then you own every problem that spiffe-wg solves:

| Problem | Raw WireGuard | spiffe-wg |
|---|---|---|
| Node authentication | Pre-shared keys you manage manually | Short-lived SVIDs, cryptographically signed |
| New node joins | Edit config on every existing node | One `token create`, agents update automatically |
| Node leaves / gets compromised | Edit config on every existing node | One `node remove`, peers update within 30s |
| Key rotation | Manual | Automatic at half-lifetime |
| Per-peer port restrictions | Not supported | Policy-based, enforced via iptables |
| Peer discovery behind NAT | Manual endpoint tracking | Automatic via control plane |

If you have 2 nodes that never change, raw WireGuard is fine. Once you're managing 5+ nodes with any kind of policy, the operational overhead adds up fast. spiffe-wg is what you reach for when that happens.

---

## Who This Is For

**Homelab operators** running a mix of home servers and cloud VMs. You want your machines talking to each other securely without exposing services to the internet and without running a full service mesh.

**Small teams** deploying on bare metal or small cloud setups. You want proper identity-based access control but don't want to run Kubernetes just to get it.

**Security-minded self-hosters** who know that static VPN keys that never rotate are a liability and want something better without paying enterprise prices for it.

---

## Getting Started

```bash
git clone <repo>
cargo build --release

# Deploy the server binary to your VPS
# Deploy the agent binary to each node
# Follow the walkthrough above
```

The only external dependencies are WireGuard kernel support, `wg`, `ip`, and `iptables` — all standard on any modern Linux system.

If something breaks or you have a question, open an issue. This is early-stage software and feedback from real deployments is worth more than anything else right now.
