//! Measures allocation and time for the deterministic analysis of one page (audit finding F8).
//!
//! This is a separate crate because the counting allocator needs `unsafe`, which the main crate
//! forbids.
//!
//! The question is whether cloning the HTTP body into `AuditReport` or any other allocation
//! deserves optimising before it is changed. Run with:
//!
//! ```text
//! cargo run --release --manifest-path scripts/allocation-profile/Cargo.toml
//! ```
//!
//! Numbers are one machine, a synthetic page built by repeating a fixture body, and a counting
//! global allocator. They support a decision; they are not a performance claim.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use netzzwergenwacht::analysis;
use netzzwergenwacht::domain::{
    AuditTarget, CollectorOutcome, EvidenceSnapshot, HttpEvidence, HttpHeader, Measurement,
    MeasurementUnit, TargetPolicy,
};

struct Counting;

static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: delegates to `System` and only updates counters.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(live, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

struct Measured {
    allocations: usize,
    bytes: usize,
    peak_above_start: usize,
    millis: f64,
}

fn measure<T>(work: impl FnOnce() -> T) -> (T, Measured) {
    let (a0, b0, live0) = (
        ALLOCATIONS.load(Ordering::Relaxed),
        BYTES.load(Ordering::Relaxed),
        LIVE.load(Ordering::Relaxed),
    );
    PEAK.store(live0, Ordering::Relaxed);
    let started = Instant::now();
    let value = work();
    let millis = started.elapsed().as_secs_f64() * 1_000.0;
    (
        value,
        Measured {
            allocations: ALLOCATIONS.load(Ordering::Relaxed) - a0,
            bytes: BYTES.load(Ordering::Relaxed) - b0,
            peak_above_start: PEAK.load(Ordering::Relaxed).saturating_sub(live0),
            millis,
        },
    )
}

fn snapshot_of_size(target_bytes: usize) -> EvidenceSnapshot {
    let fixture = std::fs::read_to_string(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/zwergenpruefstand/ecommerce-product.html"),
    )
    .unwrap();
    let start = fixture.find("<body").unwrap();
    let end = fixture.rfind("</body>").unwrap();
    let (head, body) = (&fixture[..start], &fixture[start..end]);
    let mut html = String::from(head);
    while html.len() < target_bytes {
        html.push_str(body);
    }
    html.push_str("</body></html>");
    let target = AuditTarget::parse("https://example.org/", TargetPolicy::PublicOnly).unwrap();
    EvidenceSnapshot {
        target,
        captured_at_unix_secs: 1_700_000_000,
        http: CollectorOutcome::Captured {
            data: HttpEvidence {
                final_url: "https://example.org/".to_owned(),
                status_code: 200,
                redirect_chain: Vec::new(),
                headers: vec![HttpHeader {
                    name: "content-type".to_owned(),
                    value: "text/html; charset=utf-8".to_owned(),
                }],
                elapsed_ms: Measurement::Measured {
                    value: 40,
                    unit: MeasurementUnit::Milliseconds,
                },
                body_bytes: html.len(),
                body_truncated: false,
                body_text: html,
            },
        },
        tls: CollectorOutcome::default(),
        browser: CollectorOutcome::default(),
        lighthouse: CollectorOutcome::default(),
        axe: CollectorOutcome::default(),
        external_links: CollectorOutcome::default(),
        user_agent_comparisons: CollectorOutcome::default(),
    }
}

fn breakdown(size: usize) {
    use netzzwergenwacht::analysis::document::DocumentObservations;
    use netzzwergenwacht::analysis::{accessibility, browser, content, network, performance, security, semantics, seo, visual};
    let snapshot = snapshot_of_size(size);
    let CollectorOutcome::Captured { data: http } = &snapshot.http else { return };
    println!("\nbreakdown at {} bytes", http.body_text.len());
    println!("{:<14} {:>9} {:>12} {:>14}", "step", "ms", "allocations", "bytes");
    let row = |name: &str, m: &Measured| println!("{:<14} {:>9.1} {:>12} {:>14}", name, m.millis, m.allocations, m.bytes);
    let (obs, m) = measure(|| DocumentObservations::from_html(&http.body_text));
    row("from_html", &m);
    let (_, m) = measure(|| network::analyse_with_baseline(&snapshot, Some(&obs), None)); row("network", &m);
    let (_, m) = measure(|| security::analyse_with_document(&snapshot, Some(&obs))); row("security", &m);
    let (_, m) = measure(|| performance::analyse_with_document(&snapshot, Some(&obs))); row("performance", &m);
    let (_, m) = measure(|| semantics::analyse_with_http(&obs, Some(http))); row("semantics", &m);
    let (_, m) = measure(|| accessibility::analyse_with_browser(&obs, &snapshot.axe, &snapshot.browser)); row("accessibility", &m);
    let (_, m) = measure(|| seo::analyse(http, &obs)); row("seo", &m);
    let (_, m) = measure(|| content::analyse(http, &obs)); row("content", &m);
    let (_, m) = measure(|| browser::analyse_with_document(&snapshot, Some(&obs))); row("browser", &m);
    let (_, m) = measure(|| visual::analyse_with_document(&snapshot, Some(&obs))); row("visual", &m);
}

fn main() {
    breakdown(1024 * 1024);
    println!(
        "{:>10} {:>12} {:>14} {:>14} {:>10} | {:>12} {:>12}",
        "body", "run_all ms", "allocations", "bytes", "peak", "clone bytes", "clone share"
    );
    for size in [100 * 1024, 1024 * 1024, 5 * 1024 * 1024] {
        let snapshot = snapshot_of_size(size);
        let body_len = match &snapshot.http {
            CollectorOutcome::Captured { data } => data.body_text.len(),
            _ => 0,
        };
        // Warm up once so lazily initialised statics do not skew the measured run.
        drop(analysis::run_all(&snapshot));
        let (report, run) = measure(|| analysis::run_all(&snapshot));
        drop(report);
        let (cloned, clone) = measure(|| (snapshot.http.clone(), snapshot.target.clone()));
        drop(cloned);
        println!(
            "{:>10} {:>12.1} {:>14} {:>14} {:>10} | {:>12} {:>11.1}%",
            body_len,
            run.millis,
            run.allocations,
            run.bytes,
            run.peak_above_start,
            clone.bytes,
            100.0 * clone.bytes as f64 / run.bytes.max(1) as f64
        );
    }
}
