//! Prometheus collectors for the gateway, on a private registry. Port of the Go
//! `internal/metrics` (same metric names and labels).

use std::time::Instant;

use chrono::{DateTime, Utc};
use prometheus::{
    register_gauge_vec_with_registry, register_histogram_vec_with_registry,
    register_histogram_with_registry, register_int_counter_vec_with_registry,
    register_int_counter_with_registry, Encoder, GaugeVec, Histogram, HistogramVec, IntCounter,
    IntCounterVec, Registry, TextEncoder,
};

/// All gateway metrics, registered on a private registry.
pub struct Metrics {
    registry: Registry,
    pub inbound_messages: IntCounterVec,
    pub attachments: IntCounterVec,
    pub verdicts: IntCounterVec,
    pub outbound_messages: IntCounterVec,
    pub dlp_findings: IntCounterVec,
    pub dlp_scan_seconds: Histogram,
    pub external_tool_seconds: HistogramVec,
    pub holds: IntCounterVec,
    pub portal_requests: IntCounterVec,
    pub inbound_auth: IntCounterVec,
    pub tls_cert_expiry: GaugeVec,
    pub webhook_dropped: IntCounter,
    /// Analysis jobs that could not be queued, by source (ingest/janitor/reanalyze).
    pub enqueue_failures: IntCounterVec,
    /// New greylist triplets let through unrecorded because the table was
    /// full (fail open).
    pub greylist_full: IntCounter,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        let r = Registry::new();
        let inbound_messages = register_int_counter_vec_with_registry!(
            "secmail_inbound_messages_total",
            "Inbound messages processed, by result (relayed/rejected/tempfail).",
            &["result"],
            r
        )
        .unwrap();
        let attachments = register_int_counter_vec_with_registry!(
            "secmail_attachments_total",
            "Attachments quarantined, by initial status (pending/reused-clean/reused-malicious).",
            &["status"],
            r
        )
        .unwrap();
        let verdicts = register_int_counter_vec_with_registry!(
            "secmail_verdicts_total",
            "Analyzer verdicts applied, by status (error: also analyses given up on).",
            &["status"],
            r
        )
        .unwrap();
        let outbound_messages = register_int_counter_vec_with_registry!(
            "secmail_outbound_messages_total",
            "Outbound messages inspected, by DLP action (allow/notify/hold/block/exempt/dryrun).",
            &["action"],
            r
        )
        .unwrap();
        let dlp_findings = register_int_counter_vec_with_registry!(
            "secmail_dlp_findings_total",
            "DLP findings, by severity.",
            &["severity"],
            r
        )
        .unwrap();
        let dlp_scan_seconds = register_histogram_with_registry!(
            "secmail_dlp_scan_seconds",
            "Outbound DLP scan duration per message.",
            vec![0.01, 0.05, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0],
            r
        )
        .unwrap();
        let external_tool_seconds = register_histogram_vec_with_registry!(
            "secmail_external_tool_seconds",
            "External tool runtime, by tool.",
            &["tool"],
            vec![0.05, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 60.0],
            r
        )
        .unwrap();
        let holds = register_int_counter_vec_with_registry!(
            "secmail_holds_total",
            "DLP holds, by event (created/released/rejected/expired).",
            &["event"],
            r
        )
        .unwrap();
        let portal_requests = register_int_counter_vec_with_registry!(
            "secmail_portal_requests_total",
            "Download-portal token lookups, by outcome.",
            &["outcome"],
            r
        )
        .unwrap();
        let inbound_auth = register_int_counter_vec_with_registry!(
            "secmail_inbound_auth_total",
            "Inbound authentication results, by method and result.",
            &["method", "result"],
            r
        )
        .unwrap();
        let tls_cert_expiry = register_gauge_vec_with_registry!(
            "secmail_tls_cert_expiry_timestamp_seconds",
            "Serving-certificate NotAfter as a Unix timestamp, by component.",
            &["component"],
            r
        )
        .unwrap();
        let webhook_dropped = register_int_counter_with_registry!(
            "secmail_webhook_dropped_total",
            "Webhook events dropped because the delivery queue was full.",
            r
        )
        .unwrap();
        let greylist_full = register_int_counter_with_registry!(
            "secmail_greylist_full_total",
            "New greylist triplets allowed through unrecorded because the table was full.",
            r
        )
        .unwrap();
        let enqueue_failures = register_int_counter_vec_with_registry!(
            "secmail_enqueue_failures_total",
            "Analysis jobs the queue refused, by source (ingest/janitor/reanalyze).",
            &["source"],
            r
        )
        .unwrap();

        Metrics {
            registry: r,
            inbound_messages,
            attachments,
            verdicts,
            outbound_messages,
            dlp_findings,
            dlp_scan_seconds,
            external_tool_seconds,
            holds,
            portal_requests,
            inbound_auth,
            tls_cert_expiry,
            webhook_dropped,
            enqueue_failures,
            greylist_full,
        }
    }

    /// Records a component's serving-certificate expiry.
    pub fn set_cert_expiry(&self, component: &str, not_after: DateTime<Utc>) {
        self.tls_cert_expiry
            .with_label_values(&[component])
            .set(not_after.timestamp() as f64);
    }

    /// Times an external-tool call: hold the returned guard; dropping it records
    /// the elapsed seconds under `tool`.
    pub fn time_tool(&self, tool: &str) -> ToolTimer<'_> {
        ToolTimer {
            metrics: self,
            tool: tool.to_string(),
            start: Instant::now(),
        }
    }

    /// Renders the metrics in Prometheus text format.
    pub fn render(&self) -> String {
        let mut buf = Vec::new();
        let encoder = TextEncoder::new();
        let families = self.registry.gather();
        encoder.encode(&families, &mut buf).unwrap();
        let mut out = String::from_utf8(buf).unwrap_or_default();
        out.push_str(&process_metrics());
        out
    }
}

/// The process_* metrics of the Prometheus client libraries, read from /proc
/// (nothing where there is none).
fn process_metrics() -> String {
    let read = |f: &str| std::fs::read_to_string(f).unwrap_or_default();
    // utime + stime and starttime in clock ticks: USER_HZ is 100 on every
    // Linux architecture we build for. The command name, in parentheses, may
    // hold anything.
    const HZ: f64 = 100.0;
    let stat = read("/proc/self/stat");
    let stat: Vec<f64> = stat.rsplit_once(')').map_or(Vec::new(), |(_, r)| {
        r.split_whitespace()
            .map(|v| v.parse().unwrap_or(0.0))
            .collect()
    });
    let field = |n: usize| stat.get(n - 3).copied(); // numbered as in proc(5)
    let boot = read("/proc/stat")
        .lines()
        .find_map(|l| l.strip_prefix("btime ")?.trim().parse::<f64>().ok());
    let status = read("/proc/self/status");
    let rss = status.lines().find_map(|l| {
        let kb = l.strip_prefix("VmRSS:")?.trim().strip_suffix("kB")?;
        kb.trim().parse::<f64>().ok().map(|k| k * 1024.0)
    });
    let limits = read("/proc/self/limits");
    let limit = |name: &str| {
        let v = limits.lines().find_map(|l| l.strip_prefix(name))?;
        let soft = v.split_whitespace().next()?;
        // Unlimited, as the Go client shows it.
        Some(soft.parse::<f64>().unwrap_or(u64::MAX as f64))
    };
    let fds = std::fs::read_dir("/proc/self/fd")
        .ok()
        .map(|d| d.count().saturating_sub(1) as f64);
    let start = field(22).zip(boot).map(|(s, b)| b + s / HZ);
    let mut out = String::new();
    for (name, kind, help, value) in [
        (
            "process_cpu_seconds_total",
            "counter",
            "Total user and system CPU time spent in seconds.",
            field(14).zip(field(15)).map(|(u, s)| (u + s) / HZ),
        ),
        (
            "process_max_fds",
            "gauge",
            "Maximum number of open file descriptors.",
            limit("Max open files"),
        ),
        (
            "process_open_fds",
            "gauge",
            "Number of open file descriptors.",
            fds,
        ),
        (
            "process_resident_memory_bytes",
            "gauge",
            "Resident memory size in bytes.",
            rss,
        ),
        (
            "process_start_time_seconds",
            "gauge",
            "Start time of the process since unix epoch in seconds.",
            start,
        ),
        (
            "process_virtual_memory_bytes",
            "gauge",
            "Virtual memory size in bytes.",
            field(23),
        ),
        (
            "process_virtual_memory_max_bytes",
            "gauge",
            "Maximum amount of virtual memory available in bytes.",
            limit("Max address space"),
        ),
    ] {
        if let Some(v) = value {
            out.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {v}\n"
            ));
        }
    }
    out
}

/// Dropping this records the elapsed external-tool time.
pub struct ToolTimer<'a> {
    metrics: &'a Metrics,
    tool: String,
    start: Instant,
}

impl Drop for ToolTimer<'_> {
    fn drop(&mut self) {
        self.metrics
            .external_tool_seconds
            .with_label_values(&[&self.tool])
            .observe(self.start.elapsed().as_secs_f64());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_and_render() {
        let m = Metrics::new();
        m.inbound_messages.with_label_values(&["relayed"]).inc();
        m.inbound_messages.with_label_values(&["relayed"]).inc();
        m.inbound_auth.with_label_values(&["spf", "pass"]).inc();
        m.holds.with_label_values(&["created"]).inc();
        let out = m.render();
        assert!(out.contains("secmail_inbound_messages_total"));
        assert!(out.contains(r#"result="relayed""#));
        assert!(out.contains(r#"secmail_inbound_messages_total{result="relayed"} 2"#));
        assert!(out.contains("secmail_inbound_auth_total"));
    }

    const ALERTS: &str = include_str!("../../deploy/prometheus-alerts.yml");
    const DASHBOARD: &str = include_str!("../../deploy/grafana-dashboard.json");

    /// TestPendingHoldExpressions: what counts as an undecided hold.
    #[test]
    fn pending_hold_expressions() {
        let re = regex::Regex::new(
            r#"event="created"\}\)\s*- \(sum\(secmail_holds_total\{event=~"([^"\\]+)"\}\) or vector\(0\)\)"#,
        );
        let re = re.unwrap();
        for f in [ALERTS, DASHBOARD] {
            let f = f.replace("\\\"", "\"");
            let m = re.captures(&f).expect("a pending-hold expression");
            let ends: Vec<&str> = m.get(1).unwrap().as_str().split('|').collect();
            for (event, is_end) in [
                ("released", true),
                ("released_partial", true),
                ("relay_unknown", true),
                ("rejected", true),
                ("expired", true),
                ("created", false),
                ("release_reopened", false),
            ] {
                assert_eq!(ends.contains(&event), is_end, "{event}");
            }
        }
    }

    /// Every metric the alerts and the dashboard use exists, with the labels
    /// they select and group by.
    #[test]
    fn deployed_expressions_match_the_metrics() {
        let m = Metrics::new();
        m.inbound_messages.with_label_values(&["x"]).inc();
        m.verdicts.with_label_values(&["x"]).inc();
        m.outbound_messages.with_label_values(&["x"]).inc();
        m.dlp_findings.with_label_values(&["x"]).inc();
        m.dlp_scan_seconds.observe(1.0);
        m.external_tool_seconds
            .with_label_values(&["x"])
            .observe(1.0);
        m.holds.with_label_values(&["x"]).inc();
        m.portal_requests.with_label_values(&["x"]).inc();
        m.inbound_auth.with_label_values(&["x", "x"]).inc();
        m.tls_cert_expiry.with_label_values(&["x"]).set(1.0);
        let out = m.render();
        let name = regex::Regex::new(r"secmail_[a-z_]+").unwrap();
        let label = regex::Regex::new(r"(secmail_[a-z_]+)\{([a-z]+)=").unwrap();
        let mut seen = 0;
        for f in [ALERTS, DASHBOARD] {
            let f = f.replace("\\\"", "\"");
            for n in name.find_iter(&f).map(|n| n.as_str()) {
                let ok = out.contains(&format!("\n{n}{{")) || out.contains(&format!("\n{n} "));
                assert!(ok, "{n}");
                seen += 1;
            }
            for c in label.captures_iter(&f) {
                assert!(out.contains(&format!("\n{}{{", &c[1])), "{}", &c[1]);
                assert!(out.contains(&format!("{}=\"", &c[2])), "{}", &c[2]);
            }
        }
        assert!(seen > 10);
        for name in [
            "secmail_webhook_dropped_total",
            "secmail_greylist_full_total",
        ] {
            assert!(out.contains(&format!("\n{name} 0\n")), "{name}");
        }
        #[cfg(target_os = "linux")]
        for name in [
            "process_cpu_seconds_total",
            "process_open_fds",
            "process_resident_memory_bytes",
            "process_start_time_seconds",
        ] {
            let v = out
                .lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
            assert!(v.unwrap().parse::<f64>().unwrap() >= 0.0, "{name}");
        }
    }

    #[test]
    fn cert_expiry_gauge() {
        let m = Metrics::new();
        let t = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        m.set_cert_expiry("smtp", t);
        let out = m.render();
        assert!(out.contains("secmail_tls_cert_expiry_timestamp_seconds"));
        assert!(out.contains("1700000000"));
    }

    #[test]
    fn tool_timer_records() {
        let m = Metrics::new();
        {
            let _t = m.time_tool("ocr");
        }
        assert!(m
            .render()
            .contains(r#"secmail_external_tool_seconds_count{tool="ocr"}"#));
    }
}
