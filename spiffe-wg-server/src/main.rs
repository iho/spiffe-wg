use std::path::PathBuf;
use std::sync::Arc;
use clap::{Args, Parser, Subcommand};
use anyhow::{Context, Result};
use axum::{
    extract::{State, Extension},
    http::StatusCode,
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use tower::ServiceExt;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;

use spiffe_wg_common::ServerConfig;
use spiffe_wg_common::api::{
    BootstrapRequest, BootstrapResponse, PeerResponse, RenewResponse, SyncRequest, SyncResponse
};

pub mod db;
pub mod ca;
pub mod tls;

#[derive(Parser, Debug)]
#[command(name = "spiffe-wg-server")]
#[command(about = "spiffe-wg control plane daemon and administration tool", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize CA certificates and database
    Init(InitArgs),
    /// Run the control plane daemon
    Run(RunArgs),
    /// Manage bootstrap tokens
    Token(TokenArgs),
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
struct TokenArgs {
    #[command(subcommand)]
    command: TokenSubcommands,
}

#[derive(Subcommand, Debug)]
enum TokenSubcommands {
    /// Create a new bootstrap token for a client agent
    Create(TokenCreateArgs),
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

#[derive(Clone)]
struct AppState {
    db: db::Db,
    ca: Arc<ca::Ca>,
    config: ServerConfig,
}

#[derive(Clone, Debug)]
pub struct ClientSpiffeId(pub String);

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init(args) => {
            println!("Loading config from: {:?}", args.config);
            let config = ServerConfig::load_from_file(&args.config)?;
            println!("Trust domain: {}", config.trust_domain);
            
            println!("Initializing control plane database at: {:?}", config.db_path);
            let db = db::Db::open(&config.db_path)?;
            db.run_migrations()?;
            
            println!("Initializing Certificate Authority at: {:?}", config.ca.cert_path);
            let _ca = ca::Ca::load_or_generate(
                &config.ca.cert_path,
                &config.ca.key_path,
                &config.ca.organization,
            )?;
            println!("Initialization complete.");
        }
        Commands::Run(args) => {
            println!("Loading config from: {:?}", args.config);
            let config = ServerConfig::load_from_file(&args.config)?;
            println!("Database: {:?}", config.db_path);
            println!("CA Certificate: {:?}", config.ca.cert_path);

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
            println!("Generating server TLS credentials (SAN: {} + 127.0.0.1)…", listen_ip);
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

            let state = AppState {
                db,
                ca: Arc::new(ca),
                config: config.clone(),
            };

            let app = Router::new()
                .route("/api/v1/bootstrap", post(bootstrap_handler))
                .route("/api/v1/sync", post(sync_handler))
                .route("/api/v1/renew", post(renew_handler))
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
                            eprintln!("Failed to accept TCP connection: {:?}", e);
                            continue;
                        }
                    };

                    let acceptor = tls_acceptor.clone();
                    let app = app.clone();

                    tokio::spawn(async move {
                        let tls_stream = match acceptor.accept(stream).await {
                            Ok(s) => s,
                            Err(e) => {
                                eprintln!("TLS handshake failed for {}: {:?}", peer_addr, e);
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
                            eprintln!("Error serving connection from {}: {:?}", peer_addr, err);
                        }
                    });
                }
            });

            println!("Starting spiffe-wg control plane on {}", config.listen_address);
            println!("Control plane is running. Press Ctrl+C to stop.");
            tokio::signal::ctrl_c().await?;
            println!("Shutting down control plane...");
            handle.abort();
        }
        Commands::Token(token_args) => {
            match token_args.command {
                TokenSubcommands::Create(args) => {
                    let config = ServerConfig::load_from_file(&args.config)?;
                    let db = db::Db::open(&config.db_path)?;

                    println!("Generating bootstrap token using server config: {:?}", args.config);
                    println!("Assigning identity: {}", args.spiffe_id);
                    println!("Token TTL: {}", args.ttl);
                    
                    let ttl_secs = parse_ttl_to_secs(&args.ttl)?;
                    let token = db.create_token(&args.spiffe_id, ttl_secs)?;
                    
                    println!("\nSuccessfully generated bootstrap token:");
                    println!("Token: {}", token);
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
    println!("Bootstrap request received with token: {}", payload.token);
    match state.db.consume_token(&payload.token) {
        Ok(Some(spiffe_id)) => {
            println!("Token valid. Generating SVID for: {}", spiffe_id);
            let ttl_hours = state.config.ca.svid_ttl_hours;
            match state.ca.sign_svid(&spiffe_id, ttl_hours) {
                Ok((cert_pem, key_pem)) => {
                    let resp = BootstrapResponse {
                        certificate_pem: cert_pem,
                        private_key_pem: key_pem,
                        ca_certificate_pem: state.ca.ca_cert_pem.clone(),
                    };
                    (StatusCode::OK, Json(resp)).into_response()
                }
                Err(e) => {
                    eprintln!("Failed to sign client SVID: {:?}", e);
                    (StatusCode::INTERNAL_SERVER_ERROR, "Failed to sign SVID").into_response()
                }
            }
        }
        Ok(None) => {
            println!("Invalid or expired token");
            (StatusCode::BAD_REQUEST, "Invalid or expired bootstrap token").into_response()
        }
        Err(e) => {
            eprintln!("Database error during bootstrap: {:?}", e);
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
    println!("Sync request from authenticated node: {}", spiffe_id);
    println!("  WireGuard public key: {}", payload.wireguard_pubkey);
    println!("  Overlay IP: {}", payload.overlay_ip);
    println!("  Advertised Endpoint: {:?}", payload.advertised_endpoint);

    // Register node state in DB
    if let Err(e) = state.db.register_node(
        &spiffe_id,
        &payload.wireguard_pubkey,
        &payload.overlay_ip,
        payload.advertised_endpoint.as_deref(),
    ) {
        eprintln!("Failed to register node in database: {:?}", e);
        return (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response();
    }

    // Query authorized peers according to policies
    match state.db.get_authorized_peers(&spiffe_id, &state.config.policies) {
        Ok(peers) => {
            let peer_responses: Vec<PeerResponse> = peers
                .into_iter()
                .map(|p| PeerResponse {
                    spiffe_id: p.spiffe_id,
                    wireguard_pubkey: p.wireguard_pubkey,
                    overlay_ip: p.overlay_ip,
                    advertised_endpoint: p.advertised_endpoint,
                })
                .collect();
            (StatusCode::OK, Json(SyncResponse { peers: peer_responses })).into_response()
        }
        Err(e) => {
            eprintln!("Failed to get authorized peers: {:?}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response()
        }
    }
}

async fn renew_handler(
    State(state): State<AppState>,
    Extension(client_spiffe_id): Extension<ClientSpiffeId>,
) -> impl IntoResponse {
    let spiffe_id = client_spiffe_id.0;
    println!("[renew] Renew request from: {}", spiffe_id);
    let ttl_hours = state.config.ca.svid_ttl_hours;
    match state.ca.sign_svid(&spiffe_id, ttl_hours) {
        Ok((cert_pem, key_pem)) => {
            (StatusCode::OK, Json(RenewResponse {
                certificate_pem: cert_pem,
                private_key_pem: key_pem,
            })).into_response()
        }
        Err(e) => {
            eprintln!("[renew] Failed to sign renewed SVID for {}: {:?}", spiffe_id, e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Failed to renew SVID").into_response()
        }
    }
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
