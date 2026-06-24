use anyhow::Result;
use prometheus::{IntCounterVec, IntGauge, Opts, Registry, TextEncoder};

/// Server-wide Prometheus metrics.
///
/// Gauges are refreshed from the database on each `/metrics` scrape.
/// Counters are incremented inline by the request handlers.
#[derive(Clone)]
pub struct Metrics {
    pub registry: Registry,

    // ── Gauges — refreshed on scrape ─────────────────────────────────────
    pub nodes_total:    IntGauge,
    pub nodes_stale:    IntGauge,
    pub policies_total: IntGauge,
    pub active_tokens:  IntGauge,

    // ── Counters — incremented per event ─────────────────────────────────
    /// Labels: `outcome` = "success" | "auth_failure" | "error"
    pub bootstrap_requests: IntCounterVec,
    /// Labels: `outcome` = "success" | "error"
    pub sync_requests: IntCounterVec,
    /// Labels: `outcome` = "success" | "error"
    pub svid_renewals: IntCounterVec,
}

impl Metrics {
    pub fn new() -> Result<Self> {
        let registry = Registry::new();

        let nodes_total = gauge(&registry, "spiffe_wg_nodes_total", "Total registered nodes")?;
        let nodes_stale = gauge(&registry, "spiffe_wg_nodes_stale", "Nodes not checked in within 5 minutes")?;
        let policies_total = gauge(&registry, "spiffe_wg_policies_total", "Total configured policies")?;
        let active_tokens = gauge(&registry, "spiffe_wg_active_tokens_total", "Active (unused, non-expired) bootstrap tokens")?;

        let bootstrap_requests = counter_vec(
            &registry,
            "spiffe_wg_bootstrap_requests_total",
            "Bootstrap token exchange attempts",
            &["outcome"],
        )?;
        let sync_requests = counter_vec(
            &registry,
            "spiffe_wg_sync_requests_total",
            "WireGuard peer sync requests",
            &["outcome"],
        )?;
        let svid_renewals = counter_vec(
            &registry,
            "spiffe_wg_svid_renewals_total",
            "SVID renewal requests",
            &["outcome"],
        )?;

        Ok(Self {
            registry,
            nodes_total,
            nodes_stale,
            policies_total,
            active_tokens,
            bootstrap_requests,
            sync_requests,
            svid_renewals,
        })
    }

    /// Encode all registered metrics in Prometheus text format.
    pub fn render(&self) -> String {
        TextEncoder::new()
            .encode_to_string(&self.registry.gather())
            .unwrap_or_default()
    }
}

fn gauge(registry: &Registry, name: &str, help: &str) -> Result<IntGauge> {
    let g = IntGauge::with_opts(Opts::new(name, help))
        .map_err(|e| anyhow::anyhow!("Failed to create gauge {}: {}", name, e))?;
    registry.register(Box::new(g.clone()))
        .map_err(|e| anyhow::anyhow!("Failed to register gauge {}: {}", name, e))?;
    Ok(g)
}

fn counter_vec(registry: &Registry, name: &str, help: &str, labels: &[&str]) -> Result<IntCounterVec> {
    let c = IntCounterVec::new(Opts::new(name, help), labels)
        .map_err(|e| anyhow::anyhow!("Failed to create counter {}: {}", name, e))?;
    registry.register(Box::new(c.clone()))
        .map_err(|e| anyhow::anyhow!("Failed to register counter {}: {}", name, e))?;
    Ok(c)
}
