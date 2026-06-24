use std::path::PathBuf;
use std::sync::Arc;
use clap::{Args, Parser, Subcommand};
use anyhow::{Context, Result};
use axum::{
    extract::{State, Extension},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use tower::ServiceExt;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;

use chrono::DateTime;
use tracing::{error, info, warn};
use db::NODE_STALE_SECS;
use spiffe_wg_common::ServerConfig;
use serde::Serialize;
use spiffe_wg_common::api::{
    BootstrapRequest, BootstrapResponse, PeerResponse, PortRange, RenewResponse, SyncRequest, SyncResponse
};

pub mod db;
pub mod ca;
pub mod tls;
pub mod metrics;

#[derive(Parser, Debug)]
#[command(name = "spiffe-wg-server")]
#[command(about = "spiffe-wg control plane daemon and administration tool", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize CA certificates and database, and seed policies from config
    Init(InitArgs),
    /// Run the control plane daemon
    Run(RunArgs),
    /// Show a summary of registered nodes, policies, and tokens
    Status(StatusArgs),
    /// Manage bootstrap tokens
    Token(TokenArgs),
    /// Manage access-control policies at runtime (no restart required)
    Policy(PolicyArgs),
    /// Inspect and manage registered nodes
    Node(NodeArgs),
}

#[derive(Args, Debug)]
struct InitArgs {
    /// Path to server config file
    #[arg(short, long, default_value = "server.yaml")]
    config: PathBuf,
}

#[derive(Args, Debug)]
struct RunArgs {
    /// Path to server config file
    #[arg(short, long, default_value = "server.yaml")]
    config: PathBuf,
}

#[derive(Args, Debug)]
struct StatusArgs {
    #[arg(short, long, default_value = "server.yaml")]
    config: PathBuf,
}

#[derive(Args, Debug)]
struct TokenArgs {
    #[command(subcommand)]
    command: TokenSubcommands,
}

#[derive(Subcommand, Debug)]
enum TokenSubcommands {
    /// Create a new bootstrap token for a client agent
    Create(TokenCreateArgs),
    /// List all tokens (token values are truncated for safety)
    List(TokenListArgs),
    /// Revoke an active token before it is used
    Revoke(TokenRevokeArgs),
}

#[derive(Args, Debug)]
struct TokenListArgs {
    #[arg(short, long, default_value = "server.yaml")]
    config: PathBuf,
}

#[derive(Args, Debug)]
struct TokenRevokeArgs {
    /// Full token value (as printed by `token create`)
    #[arg(long)]
    token: String,
    #[arg(short, long, default_value = "server.yaml")]
    config: PathBuf,
}

#[derive(Args, Debug)]
struct TokenCreateArgs {
    /// SPIFFE ID to assign to the node (e.g. spiffe://spiffe-wg.local/node/name)
    #[arg(long)]
    spiffe_id: String,

    /// Time-to-live for the bootstrap token (e.g., 1h, 30m)
    #[arg(long, default_value = "1h")]
    ttl: String,

    /// Path to server config file
    #[arg(short, long, default_value = "server.yaml")]
    config: PathBuf,
}

#[derive(Args, Debug)]
struct NodeArgs {
    #[command(subcommand)]
    command: NodeSubcommands,
}

#[derive(Subcommand, Debug)]
enum NodeSubcommands {
    /// List all registered nodes and their last check-in time
    List(PolicyConfigArg),
    /// Remove a node from the registry (takes effect within one sync cycle)
    Remove(NodeRemoveArgs),
}

#[derive(Args, Debug)]
struct NodeRemoveArgs {
    /// SPIFFE ID of the node to remove
    #[arg(long)]
    spiffe_id: String,
    #[arg(short, long, default_value = "server.yaml")]
    config: PathBuf,
}

#[derive(Args, Debug)]
struct PolicyArgs {
    #[command(subcommand)]
    command: PolicySubcommands,
}

#[derive(Subcommand, Debug)]
enum PolicySubcommands {
    /// List all policies
    List(PolicyConfigArg),
    /// Add a new policy
    Add(PolicyAddArgs),
    /// Remove a policy by its ID (see `policy list`)
    Remove(PolicyRemoveArgs),
}

#[derive(Args, Debug)]
struct PolicyConfigArg {
    #[arg(short, long, default_value = "server.yaml")]
    config: PathBuf,
}

#[derive(Args, Debug)]
struct PolicyAddArgs {
    /// Human-readable policy name
    #[arg(long)]
    name: String,
    /// Source SPIFFE ID
    #[arg(long)]
    source: String,
    /// Destination SPIFFE ID
    #[arg(long)]
    destination: String,
    /// Comma-separated ports or ranges to allow, e.g. "443,8000-8080" (omit for unrestricted)
    #[arg(long)]
    ports: Option<String>,
    #[arg(short, long, default_value = "server.yaml")]
    config: PathBuf,
}

#[derive(Args, Debug)]
struct PolicyRemoveArgs {
    /// Policy ID shown by `policy list`
    #[arg(long)]
    id: i64,
    #[arg(short, long, default_value = "server.yaml")]
    config: PathBuf,
}

#[derive(Clone)]
struct AppState {
    db: db::Db,
    ca: Arc<ca::Ca>,
    config: ServerConfig,
    metrics: Arc<metrics::Metrics>,
}

#[derive(Clone, Debug)]
pub struct ClientSpiffeId(pub String);

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Init(args) => {
            let config = ServerConfig::load_from_file(&args.config)?;
            info!(trust_domain = %config.trust_domain, db = ?config.db_path, "Initializing control plane");

            let db = db::Db::open(&config.db_path)?;
            db.run_migrations()?;

            let _ca = ca::Ca::load_or_generate(
                &config.ca.cert_path,
                &config.ca.key_path,
                &config.ca.organization,
            )?;
            info!(cert = ?config.ca.cert_path, "CA ready");

            if !config.policies.is_empty() {
                db.seed_policies(&config.policies)?;
                info!(count = config.policies.len(), "Policies seeded from config");
            }

            info!("Initialization complete");
        }
        Commands::Run(args) => {
            let config = ServerConfig::load_from_file(&args.config)?;
            info!(db = ?config.db_path, ca = ?config.ca.cert_path, "Config loaded");

            let db = db::Db::open(&config.db_path)?;
            db.run_migrations()?;

            let ca = ca::Ca::load_or_generate(
                &config.ca.cert_path,
                &config.ca.key_path,
                &config.ca.organization,
            )?;

            // Generate server TLS credentials:
            // Include the listen IP so clients can verify the hostname.
            let listen_ip = config.listen_address
                .split(':')
                .next()
                .unwrap_or("127.0.0.1")
                .replace("0.0.0.0", "127.0.0.1");
            info!(san = %listen_ip, "Generating server TLS credentials");
            let extra_sans: Vec<&str> = if listen_ip == "127.0.0.1" {
                vec!["127.0.0.1"]
            } else {
                vec![listen_ip.as_str(), "127.0.0.1"]
            };
            let (server_cert, server_key) = ca.sign_server_cert(
                "spiffe://spiffe-wg.local/node/control-plane",
                24 * 365,
                &extra_sans,
            )?;

            // Build mTLS server configuration
            let server_config = tls::create_mtls_server_config(
                &ca.ca_cert_pem,
                &server_cert,
                &server_key,
            )?;

            let server_metrics = Arc::new(
                metrics::Metrics::new().context("Failed to initialize metrics")?
            );

            let state = AppState {
                db,
                ca: Arc::new(ca),
                config: config.clone(),
                metrics: server_metrics,
            };

            let app = Router::new()
                .route("/api/v1/health", get(health_handler))
                .route("/api/v1/bootstrap", post(bootstrap_handler))
                .route("/api/v1/sync", post(sync_handler))
                .route("/api/v1/renew", post(renew_handler))
                .route("/metrics", get(metrics_handler))
                .with_state(state);

            let listener = tokio::net::TcpListener::bind(&config.listen_address)
                .await
                .context("Failed to bind TCP listener")?;

            let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

            // Run accept loop in a background task
            let handle = tokio::spawn(async move {
                loop {
                    let (stream, peer_addr) = match listener.accept().await {
                        Ok(val) => val,
                        Err(e) => {
                            error!(err = ?e, "Failed to accept TCP connection");
                            continue;
                        }
                    };

                    let acceptor = tls_acceptor.clone();
                    let app = app.clone();

                    tokio::spawn(async move {
                        let tls_stream = match acceptor.accept(stream).await {
                            Ok(s) => s,
                            Err(e) => {
                                warn!(peer_addr = %peer_addr, err = ?e, "TLS handshake failed");
                                return;
                            }
                        };

                        // Extract client certificate details to verify SPIFFE ID
                        let mut client_spiffe_id = None;
                        let (_, session) = tls_stream.get_ref();
                        if let Some(certs) = session.peer_certificates() {
                            if !certs.is_empty() {
                                if let Ok(id) = tls::extract_spiffe_id(certs[0].as_ref()) {
                                    client_spiffe_id = Some(id);
                                }
                            }
                        }

                        let io = TokioIo::new(tls_stream);
                        let tower_service = app.clone();

                        let service = tower::service_fn(move |mut req: axum::http::Request<hyper::body::Incoming>| {
                            let inner = tower_service.clone();
                            let spiffe_id_opt = client_spiffe_id.clone();
                            async move {
                                if let Some(spiffe_id) = spiffe_id_opt {
                                    req.extensions_mut().insert(ClientSpiffeId(spiffe_id));
                                }
                                inner.oneshot(req).await
                            }
                        });

                        // Wrap Tower service in hyper-compatible adapter
                        let hyper_service = TowerToHyperService::new(service);

                        // Serve the connection using hyper-util auto builder
                        if let Err(err) = auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                            .serve_connection(io, hyper_service)
                            .await
                        {
                            warn!(peer_addr = %peer_addr, err = ?err, "Connection error");
                        }
                    });
                }
            });

            info!(addr = %config.listen_address, "Control plane listening");
            tokio::signal::ctrl_c().await?;
            info!("Shutting down");
            handle.abort();
        }
        Commands::Status(args) => {
            let config = ServerConfig::load_from_file(&args.config)?;
            let db = db::Db::open(&config.db_path)?;
            let s = db.db_status()?;
            println!("Control plane status");
            println!("  DB:              {:?}", config.db_path);
            println!("  Trust domain:    {}", config.trust_domain);
            println!("  Listen address:  {}", config.listen_address);
            println!("  Nodes:           {}", s.node_count);
            println!("  Policies:        {}", s.policy_count);
            println!("  Active tokens:   {}", s.active_token_count);
        }
        Commands::Token(token_args) => {
            match token_args.command {
                TokenSubcommands::Create(args) => {
                    let config = ServerConfig::load_from_file(&args.config)?;
                    let db = db::Db::open(&config.db_path)?;

                    let ttl_secs = parse_ttl_to_secs(&args.ttl)?;
                    let token = db.create_token(&args.spiffe_id, ttl_secs)?;
                    // Print to stdout (not the log) so the token is easy to capture.
                    println!("Token: {}", token);
                    info!(spiffe_id = %args.spiffe_id, ttl = %args.ttl, "Bootstrap token created");
                }
                TokenSubcommands::List(args) => {
                    let config = ServerConfig::load_from_file(&args.config)?;
                    let db = db::Db::open(&config.db_path)?;
                    let tokens = db.list_tokens()?;
                    if tokens.is_empty() {
                        println!("No tokens found.");
                    } else {
                        let now = chrono::Utc::now();
                        println!("{:<15} {:<50} {:<32} {}",
                            "PREFIX", "SPIFFE ID", "Expires At", "Status");
                        println!("{}", "-".repeat(105));
                        for t in tokens {
                            let status = if t.used {
                                "USED"
                            } else {
                                let expires = DateTime::parse_from_rfc3339(&t.expires_at)
                                    .map(|dt| dt.with_timezone(&chrono::Utc))
                                    .unwrap_or(chrono::DateTime::<chrono::Utc>::MIN_UTC);
                                if now > expires { "EXPIRED" } else { "ACTIVE" }
                            };
                            println!("{:<15} {:<50} {:<32} {}",
                                format!("{}…", t.token_prefix),
                                t.spiffe_id,
                                t.expires_at,
                                status);
                        }
                    }
                }
                TokenSubcommands::Revoke(args) => {
                    let config = ServerConfig::load_from_file(&args.config)?;
                    let db = db::Db::open(&config.db_path)?;
                    if db.revoke_token(&args.token)? {
                        println!("Token revoked.");
                    } else {
                        println!("Token not found or already used/expired.");
                    }
                }
            }
        }
        Commands::Policy(policy_args) => {
            match policy_args.command {
                PolicySubcommands::List(args) => {
                    let config = ServerConfig::load_from_file(&args.config)?;
                    let db = db::Db::open(&config.db_path)?;
                    let policies = db.list_policies()?;
                    if policies.is_empty() {
                        println!("No policies configured.");
                    } else {
                        println!("{:<5} {:<20} {:<45} {:<45} {}",
                            "ID", "Name", "Source", "Destination", "Ports");
                        println!("{}", "-".repeat(130));
                        for p in policies {
                            let ports = match &p.allowed_ports {
                                Some(v) if !v.is_empty() =>
                                    v.iter().map(|r| r.to_string()).collect::<Vec<_>>().join(", "),
                                _ => "all".to_string(),
                            };
                            println!("{:<5} {:<20} {:<45} {:<45} {}", p.id, p.name, p.source, p.destination, ports);
                        }
                    }
                }
                PolicySubcommands::Add(args) => {
                    let config = ServerConfig::load_from_file(&args.config)?;
                    let db = db::Db::open(&config.db_path)?;
                    let ports: Option<Vec<PortRange>> = args.ports.map(|s| {
                        s.split(',').filter_map(|p| PortRange::parse(p.trim())).collect()
                    });
                    let id = db.add_policy(&args.name, &args.source, &args.destination, ports.as_deref())?;
                    println!("Policy added (ID {}).", id);
                }
                PolicySubcommands::Remove(args) => {
                    let config = ServerConfig::load_from_file(&args.config)?;
                    let db = db::Db::open(&config.db_path)?;
                    if db.remove_policy_by_id(args.id)? {
                        println!("Policy {} removed.", args.id);
                    } else {
                        println!("Policy {} not found.", args.id);
                    }
                }
            }
        }
        Commands::Node(node_args) => {
            match node_args.command {
                NodeSubcommands::List(args) => {
                    let config = ServerConfig::load_from_file(&args.config)?;
                    let db = db::Db::open(&config.db_path)?;
                    let nodes = db.list_nodes()?;
                    if nodes.is_empty() {
                        println!("No nodes registered.");
                    } else {
                        println!("{:<50} {:<15} {:<30} {}",
                            "SPIFFE ID", "Overlay IP", "Last Check-in", "Status");
                        println!("{}", "-".repeat(110));
                        let now = chrono::Utc::now();
                        for n in nodes {
                            let (age_secs, status) = DateTime::parse_from_rfc3339(&n.last_check_in)
                                .ok()
                                .map(|dt| {
                                    let age = (now - dt.with_timezone(&chrono::Utc)).num_seconds();
                                    let s = if age > NODE_STALE_SECS { "STALE" } else { "OK" };
                                    (age, s)
                                })
                                .unwrap_or((0, "?"));
                            println!("{:<50} {:<15} {:<30} {} ({}s ago)",
                                n.spiffe_id, n.overlay_ip, n.last_check_in, status, age_secs);
                        }
                    }
                }
                NodeSubcommands::Remove(args) => {
                    let config = ServerConfig::load_from_file(&args.config)?;
                    let db = db::Db::open(&config.db_path)?;
                    if db.remove_node(&args.spiffe_id)? {
                        println!("Node {} removed.", args.spiffe_id);
                    } else {
                        println!("Node {} not found.", args.spiffe_id);
                    }
                }
            }
        }
    }

    Ok(())
}

async fn bootstrap_handler(
    State(state): State<AppState>,
    Json(payload): Json<BootstrapRequest>,
) -> impl IntoResponse {
    let token_prefix = &payload.token[..8.min(payload.token.len())];
    match state.db.consume_token(&payload.token) {
        Ok(Some(spiffe_id)) => {
            info!(spiffe_id = %spiffe_id, token_prefix = %token_prefix, "Bootstrap token consumed, issuing SVID");
            let ttl_hours = state.config.ca.svid_ttl_hours;
            match state.ca.sign_svid(&spiffe_id, ttl_hours) {
                Ok((cert_pem, key_pem)) => {
                    state.metrics.bootstrap_requests.with_label_values(&["success"]).inc();
                    let resp = BootstrapResponse {
                        certificate_pem: cert_pem,
                        private_key_pem: key_pem,
                        ca_certificate_pem: state.ca.ca_cert_pem.clone(),
                    };
                    (StatusCode::OK, Json(resp)).into_response()
                }
                Err(e) => {
                    state.metrics.bootstrap_requests.with_label_values(&["error"]).inc();
                    error!(spiffe_id = %spiffe_id, err = ?e, "Failed to sign SVID");
                    (StatusCode::INTERNAL_SERVER_ERROR, "Failed to sign SVID").into_response()
                }
            }
        }
        Ok(None) => {
            state.metrics.bootstrap_requests.with_label_values(&["auth_failure"]).inc();
            warn!(token_prefix = %token_prefix, "Invalid or expired bootstrap token");
            (StatusCode::BAD_REQUEST, "Invalid or expired bootstrap token").into_response()
        }
        Err(e) => {
            state.metrics.bootstrap_requests.with_label_values(&["error"]).inc();
            error!(err = ?e, "Database error during bootstrap");
            (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response()
        }
    }
}

async fn sync_handler(
    State(state): State<AppState>,
    Extension(client_spiffe_id): Extension<ClientSpiffeId>,
    Json(payload): Json<SyncRequest>,
) -> impl IntoResponse {
    let spiffe_id = client_spiffe_id.0;
    if let Err(e) = state.db.register_node(
        &spiffe_id,
        &payload.wireguard_pubkey,
        &payload.overlay_ip,
        payload.advertised_endpoint.as_deref(),
    ) {
        state.metrics.sync_requests.with_label_values(&["error"]).inc();
        error!(spiffe_id = %spiffe_id, err = ?e, "Failed to register node");
        return (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response();
    }

    match state.db.get_authorized_peers(&spiffe_id) {
        Ok(peers) => {
            state.metrics.sync_requests.with_label_values(&["success"]).inc();
            info!(spiffe_id = %spiffe_id, peers = peers.len(), "Sync OK");
            let peer_responses: Vec<PeerResponse> = peers
                .into_iter()
                .map(|p| PeerResponse {
                    spiffe_id: p.spiffe_id,
                    wireguard_pubkey: p.wireguard_pubkey,
                    overlay_ip: p.overlay_ip,
                    advertised_endpoint: p.advertised_endpoint,
                    allowed_ports: p.allowed_ports,
                })
                .collect();
            (StatusCode::OK, Json(SyncResponse { peers: peer_responses })).into_response()
        }
        Err(e) => {
            state.metrics.sync_requests.with_label_values(&["error"]).inc();
            error!(spiffe_id = %spiffe_id, err = ?e, "Failed to get authorized peers");
            (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response()
        }
    }
}

async fn renew_handler(
    State(state): State<AppState>,
    Extension(client_spiffe_id): Extension<ClientSpiffeId>,
) -> impl IntoResponse {
    let spiffe_id = client_spiffe_id.0;
    let ttl_hours = state.config.ca.svid_ttl_hours;
    match state.ca.sign_svid(&spiffe_id, ttl_hours) {
        Ok((cert_pem, key_pem)) => {
            state.metrics.svid_renewals.with_label_values(&["success"]).inc();
            info!(spiffe_id = %spiffe_id, "SVID renewed");
            (StatusCode::OK, Json(RenewResponse {
                certificate_pem: cert_pem,
                private_key_pem: key_pem,
            })).into_response()
        }
        Err(e) => {
            state.metrics.svid_renewals.with_label_values(&["error"]).inc();
            error!(spiffe_id = %spiffe_id, err = ?e, "Failed to renew SVID");
            (StatusCode::INTERNAL_SERVER_ERROR, "Failed to renew SVID").into_response()
        }
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    nodes: usize,
    policies: usize,
    active_tokens: usize,
}

async fn health_handler(State(state): State<AppState>) -> impl IntoResponse {
    match state.db.db_status() {
        Ok(s) => (
            StatusCode::OK,
            Json(HealthResponse {
                status: "ok",
                nodes: s.node_count,
                policies: s.policy_count,
                active_tokens: s.active_token_count,
            }),
        ).into_response(),
        Err(e) => {
            error!(err = ?e, "Health check DB query failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "database error").into_response()
        }
    }
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    // Refresh gauges from DB on every scrape so Prometheus always sees current values.
    if let Ok(s) = state.db.db_status() {
        state.metrics.nodes_total.set(s.node_count as i64);
        state.metrics.nodes_stale.set(s.stale_node_count as i64);
        state.metrics.policies_total.set(s.policy_count as i64);
        state.metrics.active_tokens.set(s.active_token_count as i64);
    }
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        state.metrics.render(),
    )
}

fn parse_ttl_to_secs(ttl: &str) -> Result<i64> {
    let ttl = ttl.trim();
    if ttl.is_empty() {
        anyhow::bail!("TTL cannot be empty");
    }
    let (digits, unit): (String, String) = ttl.chars().partition(|c| c.is_ascii_digit());
    let value: i64 = digits.parse().context("Failed to parse TTL number")?;
    let factor = match unit.to_lowercase().as_str() {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => anyhow::bail!("Unknown TTL unit: {}. Use 's', 'm', 'h', or 'd'", unit),
    };
    Ok(value * factor)
}
