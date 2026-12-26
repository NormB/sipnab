// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Prometheus exposition format metrics.
//!
//! Collects and formats sipnab operational metrics in the
//! [Prometheus text exposition format](https://prometheus.io/docs/instrumenting/exposition_formats/).
//! This module provides the data model and formatting only; the metrics
//! are served over HTTP by the REST API's `/metrics` endpoint
//! (`super::api`, feature `api`) and by the standalone
//! `super::prometheus_server`.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

use crate::capture::input_limits::InputLimit;

// ── Public types ─────────────────────────────────────────────────────

/// The `le` boundaries the four histogram families publish.
///
/// Derived from the thresholds this run already resolved rather than written
/// again here, and that is the whole point of the type. The shipped sets were
/// literals beside the diagnosis thresholds and the quality bands, and they
/// disagreed with them: the post-dial-delay buckets stopped at 10 s while the
/// shipped `[diagnosis] post_dial_delay_secs` is 11, so no query over this
/// endpoint could reproduce the finding sipnab itself raised, and on an
/// international trunk — where a PDD past ten seconds is ordinary — every
/// observation landed in `+Inf` and carried no information at all. The jitter
/// buckets carried the 50 ms bad boundary and not the 30 ms warn boundary
/// under it.
///
/// Prometheus buckets are `le`, "at or below", and each sipnab boundary is the
/// point at which a value stops being acceptable. So the bucket AT a boundary
/// counts the observations that met it, and the ratio of that bucket to
/// `_count` is the compliance figure — the same question sipnab answers, asked
/// of the same number.
#[derive(Debug, Clone, PartialEq)]
pub struct HistogramBuckets {
    /// Post-dial delay boundaries, in seconds.
    pub pdd_seconds: Vec<f64>,
    /// Mean Opinion Score boundaries.
    pub mos: Vec<f64>,
    /// Jitter boundaries, in milliseconds.
    pub jitter_ms: Vec<f64>,
    /// Packet loss boundaries, as a percentage.
    pub loss_percent: Vec<f64>,
}

/// Resolution below the shipped post-dial-delay threshold: a ladder over the
/// range where answering is still fast, which no threshold names.
const PDD_HEALTHY_LADDER: &[f64] = &[0.5, 1.0, 2.0, 3.0, 5.0];
/// Resolution below the shipped jitter boundaries, for the same reason.
const JITTER_HEALTHY_LADDER: &[f64] = &[5.0, 10.0, 20.0];
/// Resolution below the shipped loss boundaries.
const LOSS_HEALTHY_LADDER: &[f64] = &[0.1, 0.5];
/// Half-steps up the MOS scale. Unlike the three above, MOS is a bounded
/// 1..=5 score, so its ladder spans the whole scale rather than only the
/// healthy end of it, and 5.0 closes it: a score cannot exceed 5, so nothing
/// belongs in `+Inf` at all.
const MOS_SCALE: &[f64] = &[1.0, 2.0, 2.5, 3.5, 4.5, 5.0];

impl HistogramBuckets {
    /// Compose the boundaries from thresholds that were already resolved.
    ///
    /// Takes the resolved sets rather than a `Cli` and a `Config` so no fourth
    /// precedence chain exists here — the same reason
    /// `crate::sip::dsl::AliasThresholds::from_parts` takes its parts.
    ///
    /// Each family is its own resolution ladder — fixed rungs describing how
    /// finely the range is measured, which no threshold names — plus every
    /// boundary this run will actually report on, plus multiples above the
    /// worst of those so a value past the last threshold still lands somewhere
    /// countable rather than in `+Inf`. At the shipped settings the result is
    /// the set this endpoint always published, with the boundaries it could
    /// not express added.
    #[must_use]
    pub fn from_parts(
        signaling: &crate::sip::diagnosis::SignalingThresholds,
        bands: &crate::rtp::bands::QualityBands,
    ) -> Self {
        let pdd = signaling.post_dial_delay_sec;
        Self {
            pdd_seconds: ladder(PDD_HEALTHY_LADDER, &[pdd, pdd * 2.0]),
            // MOS runs the other way — higher is better — so the headroom
            // bucket belongs BELOW the worst boundary, not above the best.
            mos: ladder(MOS_SCALE, &[bands.mos_bad, bands.mos_warn]),
            jitter_ms: ladder(
                JITTER_HEALTHY_LADDER,
                &[
                    bands.jitter_warn_ms,
                    bands.jitter_bad_ms,
                    bands.jitter_bad_ms * 2.0,
                    bands.jitter_bad_ms * 4.0,
                ],
            ),
            loss_percent: ladder(
                LOSS_HEALTHY_LADDER,
                &[
                    bands.loss_warn_pct,
                    bands.loss_warn_pct * 2.0,
                    bands.loss_bad_pct,
                    bands.loss_bad_pct * 2.0,
                    bands.loss_bad_pct * 4.0,
                ],
            ),
        }
    }
}

impl Default for HistogramBuckets {
    fn default() -> Self {
        Self::from_parts(
            &crate::sip::diagnosis::SignalingThresholds::BUILT_IN,
            &crate::rtp::bands::QualityBands::default(),
        )
    }
}

/// One family's boundaries: the healthy-range ladder and the run's own
/// boundaries, sorted, with duplicates and non-finite values dropped.
///
/// De-duplication is not cosmetic. Prometheus requires strictly increasing
/// `le` values, and a run whose warn boundary lands exactly on a ladder rung
/// (30 ms of jitter against a 30 ms rung, say) would otherwise publish the
/// same boundary twice and produce a histogram no scraper will accept.
fn ladder(healthy: &[f64], boundaries: &[f64]) -> Vec<f64> {
    let mut all: Vec<f64> = healthy
        .iter()
        .chain(boundaries)
        .copied()
        .filter(|v| v.is_finite() && *v > 0.0)
        .collect();
    crate::sort::sort_by_dyn(&mut all, &mut |a, b| {
        a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal)
    });
    all.dedup_by(|a, b| (*a - *b).abs() < f64::EPSILON);
    all
}

/// The buckets `[diagnosis]` and `[quality]` declared, once the run has read
/// its config.
///
/// Process-global and written once at startup, the same shape as
/// `crate::sip::diagnosis::set_signaling_thresholds`: the value is a property
/// of the run, and both metrics surfaces have to agree on it.
static CONFIGURED_BUCKETS: std::sync::OnceLock<HistogramBuckets> = std::sync::OnceLock::new();

/// Declare the histogram boundaries for this process. Call once, at startup.
///
/// # Side effects
///
/// Writes a process-global `OnceLock`; the first writer wins, so a later call
/// is ignored rather than moving the boundaries mid-run — which would break
/// every counter a scraper had already accumulated.
pub fn set_histogram_buckets(buckets: HistogramBuckets) {
    let _ = CONFIGURED_BUCKETS.set(buckets);
}

/// The boundaries this run publishes: what the config declared, else the
/// boundaries derived from the shipped thresholds.
#[must_use]
pub fn configured_buckets() -> HistogramBuckets {
    CONFIGURED_BUCKETS.get().cloned().unwrap_or_default()
}

/// The `le` boundaries `sipnab_mcp_tool_duration_seconds` publishes.
///
/// Fixed rather than derived, unlike [`HistogramBuckets`]: those four families
/// measure the CALL, whose acceptable range an operator configures, and this
/// one measures sipnab answering a question, which no sipnab setting bounds.
/// The ladder spans the range a tool call actually occupies — a store lookup
/// answers in well under a millisecond, a whole-capture sweep takes seconds —
/// so both ends of it are distinguishable rather than piled into one bucket.
///
/// Published in SECONDS, not the milliseconds the audit line uses, because the
/// Prometheus convention is base units and a histogram named `_seconds`
/// carrying milliseconds is a metric every dashboard reads wrong.
pub const MCP_TOOL_LATENCY_BUCKETS_SECONDS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// What one MCP tool was asked to do since the process started.
///
/// Bucket COUNTS rather than the raw observations the four capture histograms
/// keep: this one accumulates for the life of the process across every tool
/// call an agent makes, and retaining an f64 per call is an unbounded
/// allocation driven by a remote caller.
#[derive(Debug, Clone, PartialEq)]
pub struct McpToolTally {
    /// Calls by the audit line's outcome word (`ok`, `tool_error`,
    /// `refused`), which is where `sipnab_mcp_tool_calls_total{tool,outcome}`
    /// gets its second label.
    pub calls_by_outcome: BTreeMap<String, u64>,
    /// Observations per [`MCP_TOOL_LATENCY_BUCKETS_SECONDS`] interval, NOT
    /// cumulative: entry `i` counts the calls that fell above boundary `i-1`
    /// and at or below boundary `i`. The exposition accumulates them, which is
    /// the same shape `format_histogram` produces from raw observations, so
    /// the two histogram styles publish identically.
    ///
    /// Calls past the last boundary appear in no entry here and in
    /// [`Self::latency_count`], which is exactly the `+Inf` bucket.
    pub latency_buckets: Vec<u64>,
    /// Calls timed, which is the histogram's `_count` and its `+Inf` bucket.
    pub latency_count: u64,
    /// Total seconds across those calls, which is the histogram's `_sum`.
    pub latency_sum_seconds: f64,
    /// Content bytes this tool has returned, the source of
    /// `sipnab_mcp_tool_response_bytes_total{tool}`.
    pub response_bytes: u64,
}

impl Default for McpToolTally {
    /// A tally whose bucket vector already matches
    /// [`MCP_TOOL_LATENCY_BUCKETS_SECONDS`].
    ///
    /// Hand-written rather than derived because a derived `Default` gives an
    /// EMPTY vector, and every observation would then land past the last
    /// boundary — a histogram reporting that every call sipnab ever answered
    /// took longer than ten seconds.
    fn default() -> Self {
        Self {
            calls_by_outcome: BTreeMap::new(),
            latency_buckets: vec![0; MCP_TOOL_LATENCY_BUCKETS_SECONDS.len()],
            latency_count: 0,
            latency_sum_seconds: 0.0,
            response_bytes: 0,
        }
    }
}

impl McpToolTally {
    /// Record one call's duration.
    ///
    /// # Arguments
    ///
    /// * `seconds` — how long the call took.
    ///
    /// # Side effects
    ///
    /// Bumps the matching bucket (none, when the observation is past the last
    /// boundary), the count and the sum.
    pub fn observe_latency(&mut self, seconds: f64) {
        if let Some(i) = MCP_TOOL_LATENCY_BUCKETS_SECONDS
            .iter()
            .position(|&le| seconds <= le)
            && let Some(bucket) = self.latency_buckets.get_mut(i)
        {
            *bucket = bucket.saturating_add(1);
        }
        self.latency_count = self.latency_count.saturating_add(1);
        self.latency_sum_seconds += seconds;
    }
}

/// The OpenSIPS `E_SIPNAB_TH_MAP` families: events by outcome, mappings
/// expired, and mappings held and pending now. Every outcome is written on
/// every scrape, zeros included, so an alert on one reads 0 rather than no
/// data.
fn write_th_mappings(out: &mut String, t: &crate::sip::th_mapping::ThMappingCounts) {
    write_help_type(
        out,
        "sipnab_th_mapping_events_total",
        "OpenSIPS E_SIPNAB_TH_MAP events received, by outcome",
        "counter",
    );
    for (outcome, n) in [
        ("accepted", t.accepted),
        ("duplicate", t.duplicate),
        ("conflict", t.conflict),
        ("malformed", t.malformed),
        ("refused_full", t.refused_full),
    ] {
        let _ = writeln!(
            out,
            "sipnab_th_mapping_events_total{{outcome=\"{outcome}\"}} {n}"
        );
    }
    out.push('\n');
    write_help_type(
        out,
        "sipnab_th_mappings_expired_total",
        "E_SIPNAB_TH_MAP mappings dropped after their lifetime with neither leg held",
        "counter",
    );
    let _ = writeln!(out, "sipnab_th_mappings_expired_total {}", t.expired);
    out.push('\n');
    write_help_type(
        out,
        "sipnab_th_mappings_held",
        "E_SIPNAB_TH_MAP mappings held now",
        "gauge",
    );
    let _ = writeln!(out, "sipnab_th_mappings_held {}", t.held);
    out.push('\n');
    write_help_type(
        out,
        "sipnab_th_mappings_pending",
        "E_SIPNAB_TH_MAP mappings held whose two legs are not both captured",
        "gauge",
    );
    let _ = writeln!(out, "sipnab_th_mappings_pending {}", t.pending);
    out.push('\n');
}

/// The OpenSIPS topology-hiding legs held now, by status, and the undecoded
/// ones whose caller leg was captured. Every status is written on every
/// scrape, zeros included; no per-call label.
fn write_th_callid(out: &mut String, t: &crate::sip::dialog_store::ThCallidSummary) {
    write_help_type(
        out,
        "sipnab_th_callid_legs",
        "OpenSIPS topology-hiding legs held now, by status",
        "gauge",
    );
    for (status, n) in t.by_status() {
        let _ = writeln!(out, "sipnab_th_callid_legs{{status=\"{status}\"}} {n}");
    }
    out.push('\n');
    write_help_type(
        out,
        "sipnab_th_callid_undecoded_with_peer",
        "Undecoded topology-hiding legs whose caller leg was captured: check the secret and prefix",
        "gauge",
    );
    let _ = writeln!(
        out,
        "sipnab_th_callid_undecoded_with_peer {}",
        t.undecoded_with_peer
    );
    out.push('\n');
}

/// Collected metrics for Prometheus exposition.
///
/// All counters use monotonically increasing values. Histograms store
/// raw observation values that are bucketed during formatting.
#[derive(Debug, Clone, Default)]
pub struct PrometheusMetrics {
    /// SIP dialog counts by state (e.g., `"completed"`, `"failed"`).
    pub dialogs_total: HashMap<String, u64>,
    /// SIP message counts by method (e.g., `"INVITE"`, `"REGISTER"`).
    pub messages_total: HashMap<String, u64>,
    /// SIP response counts by code class (e.g., `"2xx"`, `"4xx"`).
    pub responses_total: HashMap<String, u64>,
    /// Number of currently active RTP streams.
    pub rtp_streams_active: u64,
    /// Dialogs in one of six active states: `Trying`, `Ringing`, `InCall`,
    /// `Transferring`, `Pending`, `Active` (gauge).
    ///
    /// Two of those six are SUBSCRIBE dialogs carrying no media, so a box
    /// serving only presence traffic reports a non-zero value here and a zero
    /// in [`Self::calls_active`]. Alert on the other one.
    pub dialogs_active: u64,
    /// Calls that are up right now: dialogs in `InCall` only (gauge).
    ///
    /// The concurrent-call figure — channels in use. By construction never
    /// greater than [`Self::dialogs_active`].
    pub calls_active: u64,
    /// OpenSIPS `E_SIPNAB_TH_MAP` mapping events and the mappings held, from
    /// [`crate::sip::dialog_store::DialogStore::th_mapping_counts`].
    pub th_mappings: crate::sip::th_mapping::ThMappingCounts,
    /// OpenSIPS topology-hiding legs held now, by status, from
    /// [`crate::sip::dialog_store::DialogStore::th_callid_summary`].
    pub th_callid: crate::sip::dialog_store::ThCallidSummary,
    /// RTP stream counts by status (e.g., `"established"`, `"orphaned"`).
    pub rtp_streams_total: HashMap<String, u64>,
    /// Total captured packets.
    pub capture_packets_total: u64,
    /// Frames that reached the parser and produced nothing, by reason label
    /// (see [`crate::capture::UndecodableReason::label`]).
    ///
    /// The truthful companion to `capture_packets_total`, which counts frames
    /// BEFORE parsing and so climbs identically whether sipnab understood them
    /// or not. Frames whose reason the tally could not retain appear under
    /// `reason_not_retained`, so the family always sums to
    /// `capture_undecodable_total`.
    pub capture_undecodable_frames: HashMap<String, u64>,
    /// Total of [`Self::capture_undecodable_frames`], kept apart so the
    /// fraction stays exact even when the per-reason tally overflowed.
    pub capture_undecodable_total: u64,
    /// What the input made sipnab refuse or drop at its fixed limits, indexed
    /// by [`InputLimit::index`].
    pub input_limit_drops: [u64; InputLimit::COUNT],
    /// Packets currently buffered in the capture→processing queue (gauge).
    pub capture_queue_depth_packets: u64,
    /// Times a capture send had to block because the queue cap was reached.
    pub capture_backpressure_blocks_total: u64,
    /// Security alert counts by type (e.g., `"reg_flood"`, `"scanner"`).
    pub security_alerts_total: HashMap<String, u64>,
    /// Post-dial delay observations in seconds for histogram bucketing.
    pub pdd_histogram: Vec<f64>,
    /// MOS score observations for histogram bucketing.
    pub mos_histogram: Vec<f64>,
    /// Jitter observations in milliseconds for histogram bucketing.
    pub jitter_histogram: Vec<f64>,
    /// Packet loss percentage observations for histogram bucketing.
    pub loss_histogram: Vec<f64>,
    /// The `le` boundaries the four histogram families above are bucketed at.
    ///
    /// Carried on the metrics rather than read from the process global inside
    /// the formatter, so `format_metrics` stays a pure function of its input
    /// and a test can publish any boundaries it likes.
    pub buckets: HistogramBuckets,
    /// What each MCP tool was asked to do, keyed by tool name.
    ///
    /// Empty on a build without the `mcp` feature and on one that has it but
    /// has served no tool call — the two are indistinguishable here on
    /// purpose, because both mean "no MCP work has happened" and neither is
    /// something to publish a zero series about.
    pub mcp_tool_calls: BTreeMap<String, McpToolTally>,
    /// TCP/SIP reassembly timeout count.
    pub reassembly_timeouts_total: u64,
    /// Media diagnosis counts by type (e.g., `"one_way_audio"`, `"nat_mismatch"`).
    pub diagnosis_total: HashMap<String, u64>,
    /// The three ways this run's analysis can be incomplete or mistimed.
    pub capture_quality: CaptureQuality,
    /// The capture-source table: sources held, `max_capture_sources`, and
    /// packets whose new source it refused because it was full.
    pub capture_sources: crate::capture::packet::CaptureSourceCounts,
    /// The HEP listener's aggregate counts, when this run has a listener.
    ///
    /// Aggregates only, never a series per sender: sender addresses describe
    /// the estate, and a `metrics`-scoped token reaches `/metrics` and nothing
    /// else, so a per-sender label would hand a scrape job what the
    /// full-scope `GET /v1/hep/senders` withholds from it — and a spoofed
    /// flood would set the label cardinality.
    pub hep_listener: Option<crate::capture::hep_roster::HepListenerCounts>,
    /// The `--hep-send` exporter's counts, when this run exports.
    pub hep_export: Option<crate::capture::hep_export::HepExportSnapshot>,
    /// The vCon export spools this run writes, by rule.
    #[cfg(feature = "vcon")]
    pub vcon_spools: Vec<crate::app::vcon_spool::SpoolCounts>,
    /// The fleet member's delivery to its center, when this run is a member.
    #[cfg(any(feature = "api", feature = "mcp"))]
    pub fleet_report: Option<crate::output::inventory::FleetReportInfo>,
    /// When a TLS connection of sipnab's own last used an algorithm
    /// `--tls-profile approved` does not offer. No series names a peer, for
    /// the reason [`Self::hep_listener`] gives; the log does.
    pub tls_unapproved: Vec<TlsUnapprovedUse>,
    /// The connections this run's HTTP listeners closed on their own account.
    pub listener_drops: Vec<ListenerDrops>,
    /// When the certificates of this run's TLS listeners expire.
    pub tls_certificates: Vec<TlsCertificateExpiry>,
}

/// The connections one listener closed on its own account for one reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerDrops {
    /// `api`, `mcp`, `fleet` or `metrics`.
    pub listener: &'static str,
    /// `full`, `slow` or `stalled`.
    pub reason: &'static str,
    /// How many since the process started.
    pub count: u64,
}

/// The end of what one TLS listener serves: of the certificate that expires
/// first, when it has two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCertificateExpiry {
    /// `api` (the fleet center's too), `mcp`, `metrics` or `hep`.
    pub listener: String,
    /// The seconds until then, negative once it has expired.
    pub seconds: i64,
}

/// An algorithm that `--tls-profile approved` does not offer and a TLS
/// connection of sipnab's own used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsUnapprovedUse {
    /// `inbound` for a client of a listener, `outbound` for a server sipnab
    /// connects to.
    pub direction: &'static str,
    /// `X25519` or `ChaCha20-Poly1305`.
    pub algorithm: &'static str,
    /// When it was last used, in seconds since 1970.
    pub last_use: i64,
}

impl PrometheusMetrics {
    /// Read what the capture meter carries: the queue depth, the backpressure
    /// count, and the HEP listener's counts when a listener hung its roster
    /// on it.
    ///
    /// The ONE place both scrape doors — the standalone `--metrics` server
    /// and the REST `/metrics` route — take these from, so the two cannot
    /// publish different series for one capture.
    pub fn apply_meter(&mut self, meter: &crate::capture::channel::CaptureMeter) {
        self.capture_queue_depth_packets = meter.in_flight() as u64;
        self.capture_backpressure_blocks_total = meter.backpressure_blocks();
        self.hep_listener = meter.hep_roster().map(|r| r.counters());
        self.hep_export = meter.hep_export().map(|c| c.snapshot());
    }
}

/// How much of the wire the analysis actually saw, and whether its clock can
/// be believed.
///
/// Separate counters rather than one total, because they
/// have different remedies and an operator who reads a sum is pushed
/// toward the wrong one:
///
/// * `kernel_dropped_packets` — the capture ring was full when the packet
///   arrived. Raise `-B`/`--buffer`, narrow the BPF filter, or cut
///   `--snaplen`.
/// * `interface_dropped_packets` — the NIC or its driver discarded the packet
///   before libpcap ever saw it. **A bigger buffer cannot recover these**;
///   the link is faster than the host can accept, so the answer is at the
///   NIC, the driver, or the mirror configuration.
/// * `unwritten_packets` — libpcap had the packet and the output does not: the
///   stop gave up on it, or a write failed. Give the stop its time, or the
///   output its disk.
/// * `invalid_timestamps` — the pcap timestamp was unusable and the packet
///   was stamped with the wall clock instead. Nothing was lost, but every
///   timing figure derived from that run (post-dial delay, RFC 3550 jitter,
///   MOS, call duration) is unreliable.
///
/// Reported on every machine-readable surface — `/v1/stats`, the MCP `stats`
/// tool and the Prometheus exposition. The first of them existed for some
/// time before that and reached only a `warn` line on stderr, which neither
/// an agent driving the MCP tools nor a dashboard ever reads: a run could
/// drop a third of the wire and every machine-readable answer about it looked
/// exactly like a clean one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaptureQuality {
    /// Packets the kernel discarded because the capture ring was full
    /// (`ps_drop`). Non-zero means dialogs may be missing messages and RTP
    /// loss figures overstate what was on the wire.
    pub kernel_dropped_packets: u64,
    /// Packets the interface or its driver discarded before libpcap saw them
    /// (`ps_ifdrop`). Counted apart from the kernel drops because raising the
    /// buffer does nothing for these.
    pub interface_dropped_packets: u64,
    /// Packets libpcap had captured that did not reach the output: left in the
    /// capture buffer or in sipnab's queue by a stop that could not wait for
    /// them, or not written to `-O`. Known once the capture has ended.
    pub unwritten_packets: u64,
    /// Packets whose pcap timestamp was corrupt and were stamped with the
    /// wall clock instead. Non-zero means the run's timing analysis is
    /// unreliable even where no packet was lost.
    pub invalid_timestamps: u64,
    /// Frames that arrived intact and produced nothing, because no decoder
    /// here could read them.
    ///
    /// The fourth loss channel, and the only one that is about sipnab rather
    /// than the host: nothing was dropped, the bytes are all present, and the
    /// analysis still saw none of them. It is what separates "this capture
    /// holds no SIP" from "I could not read one single frame of this", which
    /// every count in this response otherwise renders identically.
    ///
    /// Deliberately **not** part of [`Self::degraded`] — see that method.
    pub undecodable_frames: u64,
    /// Frames the capture's snaplen cut short (`caplen < origlen`).
    ///
    /// Not loss and not a decode failure: the frames arrived and mostly
    /// decoded, and what is missing is payload. Reported because the
    /// `--snaplen` warnings fire once per run and cannot say how MUCH of a
    /// capture came in truncated.
    pub snapped_frames: u64,
    /// IP datagrams whose first fragment was captured and which never
    /// completed: their later fragments never arrived (issue #926).
    ///
    /// The loss a port-based capture filter causes. Only the first fragment
    /// of a SIP message larger than the path MTU carries ports, so the
    /// filter passed it and the kernel discarded the rest without counting
    /// a drop: the request was missing and every other counter here read
    /// zero. Counted when reassembly gives the datagram up, at its TTL, at
    /// the entry cap, or at the end of the input.
    pub incomplete_ip_datagrams: u64,
    /// TLS records that hold application data and that no key opened, counted
    /// with a key and without one.
    ///
    /// SIP inside them is in no dialog, so a quiet dialog list beside a number
    /// here is not a quiet network. Falls when a key that arrived late opens
    /// one. Not part of [`Self::degraded`], for the reason undecodable frames
    /// are not: a link that also carries HTTPS always has some.
    pub undecrypted_tls_records: u64,
    /// STUN/TURN transactions that were sent and never answered.
    ///
    /// The only counter here that is about the NETWORK rather than about the
    /// capture: these frames arrived perfectly, and the reply to them did not.
    /// It is the signal behind a one-way-audio complaint, and it belonged
    /// beside the others rather than in a log line only a headless run prints.
    pub unanswered_nat_requests: u64,
    /// TURN allocations still carrying traffic past the lifetime they were
    /// last granted, with no Refresh seen.
    ///
    /// The second counter here about the NETWORK rather than about the
    /// capture, and the one with no other symptom at all: the relay tore the
    /// allocation down, the media stopped mid-call, and no SIP message
    /// anywhere says why. It sits beside `unanswered_nat_requests` because a
    /// NAT finding that reaches only the batch summary is a finding a
    /// dashboard and an agent cannot see (backlog NAT3).
    pub lapsed_turn_allocations: u64,
    /// Media streams observed crossing an allocation that had already lapsed.
    ///
    /// The scale beside `lapsed_turn_allocations`, and the reason that
    /// counter is worth paging on: an allocation that lapsed with nothing on
    /// it cost nobody a call, and one carrying four streams cut off four
    /// conversations mid-sentence. Until relayed media was attributable to
    /// the allocation that carried it, the two rendered identically.
    pub lapsed_turn_allocation_streams: u64,
    /// Candidate pairs where both ICE agents claimed the same role, or where
    /// one answered `487 Role Conflict`.
    ///
    /// The third series here about the NETWORK rather than the capture.
    /// [RFC 8445 section 7.3.1.1](https://www.rfc-editor.org/rfc/rfc8445.html#section-7.3.1.1) has ICE resolve this itself, so it is not always fatal —
    /// which is exactly why it belongs on a dashboard rather than only in an
    /// alert: a fleet where it happens constantly is misconfigured whether or
    /// not any single call survived it.
    pub ice_role_conflicts: u64,
}

/// The three STUN-store readings the capture-quality block publishes.
///
/// One function rather than three, and one `report()` rather than three: each
/// call clones the whole transaction and allocation table, and taking that
/// snapshot once also means the three numbers describe the same instant
/// instead of three consecutive ones.
fn nat_quality() -> (u64, u64, u64) {
    let report = crate::stun::report();
    (
        report.lapsed_allocations().count() as u64,
        report.lapsed_relayed_streams(),
        report.ice_summary().role_conflicts_total,
    )
}

impl CaptureQuality {
    /// Read the process-global capture counters.
    ///
    /// Zero on a build without the `native` feature, which has no live
    /// capture and therefore no ring to overflow — reported as "nothing
    /// observed" rather than omitted, so the block's key set does not change
    /// between builds.
    #[must_use]
    pub fn current() -> Self {
        let (lapsed_turn_allocations, lapsed_turn_allocation_streams, ice_role_conflicts) =
            nat_quality();
        #[cfg(feature = "native")]
        {
            let (kernel_dropped_packets, interface_dropped_packets) =
                crate::capture::live::kernel_drop_counts();
            Self {
                kernel_dropped_packets,
                interface_dropped_packets,
                unwritten_packets: crate::capture::unwritten_packets(),
                invalid_timestamps: crate::capture::live::INVALID_PCAP_TIMESTAMPS
                    .load(std::sync::atomic::Ordering::Relaxed),
                undecodable_frames: crate::capture::undecodable_frames(),
                snapped_frames: crate::capture::snapped_frames(),
                incomplete_ip_datagrams: crate::capture::reassembly::incomplete_ip_datagrams(),
                undecrypted_tls_records: crate::capture::unread_tls_records(),
                unanswered_nat_requests: crate::stun::unanswered_requests().0.len() as u64,
                lapsed_turn_allocations,
                lapsed_turn_allocation_streams,
                ice_role_conflicts,
            }
        }
        #[cfg(not(feature = "native"))]
        {
            Self {
                undecodable_frames: crate::capture::undecodable_frames(),
                snapped_frames: crate::capture::snapped_frames(),
                incomplete_ip_datagrams: crate::capture::reassembly::incomplete_ip_datagrams(),
                undecrypted_tls_records: crate::capture::unread_tls_records(),
                unanswered_nat_requests: crate::stun::unanswered_requests().0.len() as u64,
                lapsed_turn_allocations,
                lapsed_turn_allocation_streams,
                ice_role_conflicts,
                ..Self::default()
            }
        }
    }

    /// Whether anything was observed to be wrong with this capture: `true`
    /// when any of the four LOSS counters has moved.
    ///
    /// Deliberately not called "complete". `false` means **nothing was
    /// observed to go wrong**, not that the capture provably saw every
    /// packet: loss upstream of the capture point — an oversubscribed SPAN
    /// port, a tap that never mirrored one direction, a filter that excluded
    /// the traffic — is invisible to every counter here. The claim is only
    /// ever made in the `true` direction, which is the direction there is
    /// evidence for.
    ///
    /// [`Self::undecodable_frames`] is **excluded on purpose**, and this is a
    /// judgement worth stating rather than a slip. Almost every Ethernet
    /// capture ever taken carries ARP, and ARP is a frame sipnab decodes and
    /// correctly declines to analyze — so folding undecodable frames in here
    /// would make `degraded` true for practically every capture, and a flag
    /// that is always true carries no information at all. The question
    /// "how much of this capture did sipnab actually read" has its own answer
    /// in `sipnab_capture_undecoded_fraction`, which is a proportion and can
    /// be alerted on with a threshold that means something.
    #[must_use]
    pub fn degraded(&self) -> bool {
        self.kernel_dropped_packets > 0
            || self.interface_dropped_packets > 0
            || self.unwritten_packets > 0
            || self.invalid_timestamps > 0
    }
}

/// SIP response classes, as label values for `sipnab_responses_total{code}`.
///
/// Closed set ([RFC 3261 section 7.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-7.2)), so a scrape can initialize every one of them
/// to zero. That matters more than it looks: an empty labeled family is
/// omitted from the exposition entirely, and a rule over a series that does
/// not exist is no-data, not zero — an alert on "5xx responses appeared"
/// would never fire on a proxy that had been healthy up to that point.
pub const RESPONSE_CLASSES: [&str; 6] = ["1xx", "2xx", "3xx", "4xx", "5xx", "6xx"];

/// Media-diagnosis findings counted by `sipnab_diagnosis_total{type}`, also
/// zero-initialized on every scrape for the reason above.
pub const DIAGNOSIS_TYPES: [&str; 3] = ["one_way_audio", "nat_mismatch", "no_media"];

impl PrometheusMetrics {
    /// Start a scrape: process-wide counters loaded, closed label sets
    /// initialized to zero.
    ///
    /// Every collector must build its metrics from here rather than from
    /// [`Default`]. The counters fed by the data plane — captured packets,
    /// reassembly timeouts, security alerts — live in the modules that own
    /// those events, and a collector that skipped this step would publish a
    /// literal `0` for a capture that was in fact running: the exact defect
    /// that made `sipnab_capture_packets_total` unusable.
    ///
    /// # Returns
    ///
    /// Metrics carrying the process counters, with the store-derived fields
    /// left empty for the caller to fill.
    pub fn for_scrape() -> Self {
        let undecodable = crate::capture::undecodable_report();
        let mut m = Self {
            capture_packets_total: crate::capture::captured_packets(),
            capture_undecodable_total: undecodable.frames,
            input_limit_drops: crate::capture::input_limits::input_limit_drops(),
            reassembly_timeouts_total: crate::capture::reassembly::reassembly_timeouts(),
            capture_quality: CaptureQuality::current(),
            capture_sources: crate::capture::packet::capture_source_counts(),
            buckets: configured_buckets(),
            #[cfg(feature = "vcon")]
            vcon_spools: crate::app::vcon_spool::watched_counts(),
            #[cfg(any(feature = "api", feature = "mcp"))]
            fleet_report: crate::output::inventory::fleet_report(),
            #[cfg(any(
                feature = "hep",
                feature = "api",
                feature = "metrics",
                feature = "vcon",
                feature = "g729"
            ))]
            tls_unapproved: crate::tls_files::unapproved::uses(),
            #[cfg(any(feature = "api", feature = "metrics"))]
            listener_drops: crate::listener_drops::rows(),
            #[cfg(any(feature = "hep", feature = "api", feature = "metrics"))]
            tls_certificates: crate::tls_files::expiry::left(chrono::Utc::now()),
            ..Self::default()
        };
        for t in &undecodable.reasons {
            m.capture_undecodable_frames
                .insert(t.reason.label(), t.frames);
        }
        // Frames whose reason the tally could not keep still belong in the
        // family, or `sum()` over it would silently understate the total —
        // the same class of quietly-not-adding-up this whole counter removes.
        if undecodable.reasons_dropped > 0 {
            m.capture_undecodable_frames.insert(
                "reason_not_retained".to_string(),
                undecodable.reasons_dropped,
            );
        }
        for class in RESPONSE_CLASSES {
            m.responses_total.insert(class.to_string(), 0);
        }
        for kind in DIAGNOSIS_TYPES {
            m.diagnosis_total.insert(kind.to_string(), 0);
        }
        for (kind, count) in crate::security::alerts_by_type() {
            m.security_alerts_total.insert(kind, count);
        }
        // Read here rather than in the collectors, for the reason this whole
        // method exists: the MCP server runs on its own thread and neither
        // store knows it happened, so a collector building from `default()`
        // would publish a zero for a server that had answered thousands of
        // calls.
        #[cfg(feature = "mcp")]
        {
            m.mcp_tool_calls = crate::mcp::metrics::tallies();
        }
        m
    }

    /// Share of this run's frames that produced nothing, 0.0–1.0.
    ///
    /// The single number that separates "this capture holds no SIP" (0.0,
    /// beside a zero message count) from "sipnab could not read this capture"
    /// (1.0, beside the same zero). Both used to render identically on every
    /// surface sipnab has.
    ///
    /// Published even though it is derivable, for the reason
    /// `sipnab_capture_quality_degraded` is: a labeled family with no members
    /// is omitted from the exposition entirely, so an alert rule over the
    /// per-reason series is no-data — not zero — on every healthy scrape, and
    /// would never fire when a capture first went unreadable.
    ///
    /// # Returns
    ///
    /// `undecodable / captured`, or `0.0` when no packet was captured (which
    /// is "nothing was observed to fail", not "everything failed").
    #[must_use]
    pub fn undecoded_fraction(&self) -> f64 {
        if self.capture_packets_total == 0 {
            return 0.0;
        }
        self.capture_undecodable_total as f64 / self.capture_packets_total as f64
    }

    /// Count one SIP response under its class label.
    ///
    /// # Arguments
    ///
    /// * `status_code` — the response's status code (100–699).
    ///
    /// # Side effects
    ///
    /// Bumps `responses_total` for the class; a code outside 1xx–6xx (which
    /// the parser does not produce) is ignored rather than inventing a
    /// label.
    pub fn record_response(&mut self, status_code: u16) {
        let Some(class) = RESPONSE_CLASSES.get(usize::from(status_code / 100).wrapping_sub(1))
        else {
            return;
        };
        *self
            .responses_total
            .entry((*class).to_string())
            .or_insert(0) += 1;
    }

    /// Count one dialog's media diagnosis, one increment per finding.
    ///
    /// A dialog with two findings counts under both — the metric answers
    /// "how many calls show this problem", per problem.
    ///
    /// # Arguments
    ///
    /// * `diagnosis` — the media diagnosis computed for one dialog.
    ///
    /// # Side effects
    ///
    /// Bumps `diagnosis_total` for each flag the diagnosis raised.
    pub fn record_media_diagnosis(&mut self, diagnosis: &crate::rtp::diagnosis::MediaDiagnosis) {
        // Destructured rather than field-tested so that adding a flag to
        // `MediaDiagnosis` without deciding whether it is counted here fails
        // to compile, instead of quietly never appearing in the metric.
        let crate::rtp::diagnosis::MediaDiagnosis {
            one_way_audio,
            nat_mismatch,
            no_media,
            private_media_address,
            stun_sdp_mismatch,
            sdp_media: _,
            actual_media: _,
            hints: _,
            codec_asymmetry: _,
            ptime_asymmetry: _,
            payload_type_asymmetry: _,
            duration_asymmetry: _,
            late_media: _,
            // Not a finding and deliberately not counted as one: a relayed
            // call is doing exactly what it was configured to do, and a
            // series that ticked on every one of them would say only how much
            // of the fleet uses TURN. The condition that IS a fault — the
            // allocation lapsing under the media — is already published as
            // `sipnab_nat_lapsed_turn_allocations`, and counting it a second
            // time here would double a single problem.
            media_relay: _,
            // Counted below, but through `amplitude` rather than as a flag:
            // absent means the run kept no audio, and a series that treated
            // "not measured" as "not found" would publish a healthy fleet made
            // entirely of calls nobody decoded.
            amplitude,
        } = diagnosis;
        for (raised, kind) in [
            (one_way_audio, "one_way_audio"),
            (nat_mismatch, "nat_mismatch"),
            (no_media, "no_media"),
            // Counted, not merely hinted: a fleet advertising private media
            // addresses is a misconfiguration with a shape, and one call
            // showing it is far less interesting than the rate.
            (private_media_address, "private_media_address"),
        ] {
            if *raised {
                *self.diagnosis_total.entry(kind.to_string()).or_insert(0) += 1;
            }
        }
        // The two amplitude findings, and only when there was audio to look at.
        // These count calls where the samples were DECODED and the measurement
        // fired. On a run without `--retain-audio` nothing here ever ticks,
        // which is correct: the series says "calls found silent", not "calls
        // that were fine".
        if let Some(a) = amplitude {
            for (raised, kind) in [(a.dead_air, "dead_air"), (a.clipping, "clipping")] {
                if raised {
                    *self.diagnosis_total.entry(kind.to_string()).or_insert(0) += 1;
                }
            }
        }

        // The escalation, as its own series rather than as a second metric
        // name: `private_media_address` says an unroutable `c=` line was
        // offered where it cannot work, and this subset says STUN is on record
        // proving nothing rewrote it. A dashboard that wants "how many calls
        // are DEFINITELY broken this way" reads this one; the ratio between
        // the two is how much of the fleet's warning is confirmed.
        if stun_sdp_mismatch.is_some() {
            *self
                .diagnosis_total
                .entry("private_media_address_confirmed".to_string())
                .or_insert(0) += 1;
        }
    }
}

// ── Formatting ───────────────────────────────────────────────────────

/// Format all collected metrics in Prometheus exposition format.
///
/// Produces a complete text block with `# HELP`, `# TYPE`, and metric
/// lines. All metric names are prefixed with `sipnab_`.
///
/// Histogram metrics use cumulative bucket format with `_bucket`,
/// `_count`, and `_sum` suffixes. Labeled counter families with no
/// entries are omitted entirely; scalar counters/gauges and histogram
/// sections are always emitted (with zero values). On native builds the
/// `sipnab_kill_responses_sent_total{mode=...}` counters are read from
/// the process-isolation module as a side input. Pure otherwise —
/// nothing is served or written here.
pub fn format_metrics(metrics: &PrometheusMetrics) -> String {
    let mut out = String::with_capacity(4096);

    // ── Counters ─────────────────────────────────────────────────
    format_labeled_counter(
        &mut out,
        "sipnab_dialogs_total",
        "Total SIP dialogs by state",
        "state",
        &metrics.dialogs_total,
    );

    format_labeled_counter(
        &mut out,
        "sipnab_messages_total",
        "SIP messages in tracked dialogs, labeled by the method that opened each dialog",
        "method",
        &metrics.messages_total,
    );

    format_labeled_counter(
        &mut out,
        "sipnab_responses_total",
        "Total SIP responses by code class",
        "code",
        &metrics.responses_total,
    );

    // Active dialogs (gauge)
    write_help_type(
        &mut out,
        "sipnab_dialogs_active",
        "Dialogs in an active state (Trying, Ringing, InCall, Transferring, Pending, Active) - includes SUBSCRIBE dialogs, so not a call count",
        "gauge",
    );
    let _ = writeln!(out, "sipnab_dialogs_active {}", metrics.dialogs_active);
    out.push('\n');

    // Calls up right now (gauge)
    write_help_type(
        &mut out,
        "sipnab_calls_active",
        "Calls currently up (dialogs in InCall) - the concurrent-call figure",
        "gauge",
    );
    let _ = writeln!(out, "sipnab_calls_active {}", metrics.calls_active);
    out.push('\n');
    write_th_mappings(&mut out, &metrics.th_mappings);
    write_th_callid(&mut out, &metrics.th_callid);

    // Active streams (gauge)
    write_help_type(
        &mut out,
        "sipnab_rtp_streams_active",
        "Active RTP streams",
        "gauge",
    );
    let _ = writeln!(
        out,
        "sipnab_rtp_streams_active {}",
        metrics.rtp_streams_active
    );
    out.push('\n');

    format_labeled_counter(
        &mut out,
        "sipnab_rtp_streams_total",
        "Total RTP streams by status",
        "status",
        &metrics.rtp_streams_total,
    );

    // Capture packets
    write_help_type(
        &mut out,
        "sipnab_capture_packets_total",
        "Total captured packets",
        "counter",
    );
    let _ = writeln!(
        out,
        "sipnab_capture_packets_total {}",
        metrics.capture_packets_total
    );
    out.push('\n');

    // The capture-source table (interfaces, files, HEP senders, traced
    // processes). A refusal means packets from a new source lost their frame
    // pointer: `--json` carries no `frame` for `--show-frame` to follow.
    for (name, help, kind, value) in [
        (
            "sipnab_capture_sources",
            "Capture sources held in the source table",
            "gauge",
            metrics.capture_sources.held,
        ),
        (
            "sipnab_capture_sources_max",
            "The source table's limit (max_capture_sources)",
            "gauge",
            metrics.capture_sources.limit,
        ),
        (
            "sipnab_capture_sources_refused_total",
            "Packets whose new capture source the full table refused",
            "counter",
            metrics.capture_sources.refused,
        ),
    ] {
        write_help_type(&mut out, name, help, kind);
        let _ = writeln!(out, "{name} {value}");
        out.push('\n');
    }

    // What the capture counter above does NOT say. `capture_packets_total`
    // counts frames before parsing, so it climbs identically for a link type
    // sipnab has no decoder for — which is how a run that understood 0% of a
    // capture scraped the same as a clean one. These two are the correction:
    // the per-reason family names WHAT could not be decoded and by which
    // number, and the fraction says how much of the scrape above to believe.
    format_labeled_counter(
        &mut out,
        "sipnab_capture_undecodable_frames_total",
        "Frames that reached the parser and produced nothing, by reason (the reason label \
         carries the DLT / EtherType / IP protocol number)",
        "reason",
        &metrics.capture_undecodable_frames,
    );
    write_help_type(
        &mut out,
        "sipnab_capture_undecoded_fraction",
        "Share of captured frames sipnab could not decode, 0-1. At 1 the rest of this \
         scrape describes nothing that was read, and a zero in it is not evidence of absence",
        "gauge",
    );
    let _ = writeln!(
        out,
        "sipnab_capture_undecoded_fraction {}",
        metrics.undecoded_fraction()
    );
    out.push('\n');

    // Every limit on every scrape, at 0 until it acts: a rate over a series
    // that first appears during an attack has no start to count from.
    write_help_type(
        &mut out,
        "sipnab_input_limit_drops_total",
        "What sipnab refused or dropped because the input reached one of its fixed limits, by limit",
        "counter",
    );
    for limit in InputLimit::ALL {
        let _ = writeln!(
            out,
            "sipnab_input_limit_drops_total{{limit=\"{}\"}} {}",
            limit.label(),
            metrics.input_limit_drops[limit.index()]
        );
    }
    out.push('\n');

    // Capture queue (the dynamic, capped capture→processing buffer)
    write_help_type(
        &mut out,
        "sipnab_capture_queue_depth_packets",
        "Packets currently buffered between capture and processing",
        "gauge",
    );
    let _ = writeln!(
        out,
        "sipnab_capture_queue_depth_packets {}",
        metrics.capture_queue_depth_packets
    );
    out.push('\n');
    write_help_type(
        &mut out,
        "sipnab_capture_backpressure_blocks_total",
        "Times a capture send blocked because the queue cap was reached",
        "counter",
    );
    let _ = writeln!(
        out,
        "sipnab_capture_backpressure_blocks_total {}",
        metrics.capture_backpressure_blocks_total
    );
    out.push('\n');

    // The HEP listener, when this run has one. Omitted entirely otherwise: a
    // zero would claim a listener that heard nothing. Aggregates only -- see
    // `PrometheusMetrics::hep_listener` for why no series names a sender.
    if let Some(hep) = &metrics.hep_listener {
        write_help_type(
            &mut out,
            "sipnab_hep_senders",
            "Senders the HEP listener is tracking (capture id and address as each claims)",
            "gauge",
        );
        let _ = writeln!(out, "sipnab_hep_senders {}", hep.senders);
        out.push('\n');
        write_help_type(
            &mut out,
            "sipnab_hep_datagrams_received_total",
            "HEP packets the listener received, admitted or refused",
            "counter",
        );
        let _ = writeln!(out, "sipnab_hep_datagrams_received_total {}", hep.received);
        out.push('\n');
        // Every reason, zeros included, from the roster's own vocabulary: an
        // alert on one reads zero rather than no-data, and a new reason
        // reaches the scrape the day it is added.
        write_help_type(
            &mut out,
            "sipnab_hep_datagrams_refused_total",
            "HEP packets the listener refused, by reason",
            "counter",
        );
        for reason in crate::capture::hep_roster::HepRefusal::ALL {
            let _ = writeln!(
                out,
                "sipnab_hep_datagrams_refused_total{{reason=\"{}\"}} {}",
                reason.as_str(),
                hep.refused_by_reason[reason.index()]
            );
        }
        out.push('\n');
    }

    #[cfg(feature = "vcon")]
    write_vcon_spools(&mut out, &metrics.vcon_spools);

    // The fleet member's delivery, when this run reports to a center. Omitted
    // otherwise, as the HEP series are: a zero would claim a member.
    #[cfg(any(feature = "api", feature = "mcp"))]
    if let Some(report) = &metrics.fleet_report {
        write_fleet_report(&mut out, report);
    }

    write_tls_unapproved(&mut out, &metrics.tls_unapproved);
    write_listener_drops(&mut out, &metrics.listener_drops);
    write_tls_certificates(&mut out, &metrics.tls_certificates);

    // The `--hep-send` exporter, when this run has one: what it delivered and
    // every kind of failure, zeros included. Over UDP "sent" means handed to
    // the kernel -- a dead collector produces no failure -- which is the
    // documented meaning of the series, not a defect in it.
    if let Some(export) = &metrics.hep_export {
        write_help_type(
            &mut out,
            "sipnab_hep_export_packets_total",
            "Packets the --hep-send exporter delivered as far as its transport can tell",
            "counter",
        );
        let _ = writeln!(out, "sipnab_hep_export_packets_total {}", export.sent);
        out.push('\n');
        write_help_type(
            &mut out,
            "sipnab_hep_export_failures_total",
            "Packets the --hep-send exporter failed to deliver, by the step that failed",
            "counter",
        );
        for kind in crate::capture::hep_export::ExportFailure::ALL {
            let _ = writeln!(
                out,
                "sipnab_hep_export_failures_total{{kind=\"{}\"}} {}",
                kind.as_str(),
                export.failures[kind.index()]
            );
        }
        out.push('\n');
        // The queue in front of the sender. `queued = packets + dropped +
        // depth` always holds, so an operator can read loss straight off
        // `dropped_total` and backlog off `queue_depth`.
        for (name, help, value) in [
            (
                "sipnab_hep_export_queued_total",
                "Packets the capture handed to the --hep-send exporter's queue",
                export.queued,
            ),
            (
                "sipnab_hep_export_replayed_total",
                "Packets the --hep-send exporter delivered after waiting out a collector outage",
                export.replayed,
            ),
            (
                "sipnab_hep_export_reconnects_total",
                "Times the --hep-send collector became reachable again after an outage",
                export.reconnects,
            ),
        ] {
            write_help_type(&mut out, name, help, "counter");
            let _ = writeln!(out, "{name} {value}");
            out.push('\n');
        }
        write_help_type(
            &mut out,
            "sipnab_hep_export_dropped_total",
            "Packets the --hep-send exporter discarded undelivered, by reason",
            "counter",
        );
        for reason in crate::capture::hep_export::DropReason::ALL {
            let _ = writeln!(
                out,
                "sipnab_hep_export_dropped_total{{reason=\"{}\"}} {}",
                reason.as_str(),
                export.dropped[reason.index()]
            );
        }
        out.push('\n');
        write_help_type(
            &mut out,
            "sipnab_hep_export_queue_depth",
            "Packets queued for the --hep-send collector now, neither sent nor dropped",
            "gauge",
        );
        let _ = writeln!(out, "sipnab_hep_export_queue_depth {}", export.depth());
        out.push('\n');
    }

    // Capture quality. Separate counters, never a sum: a bigger ring buffer
    // fixes kernel drops and does nothing for interface drops, and a corrupt
    // timestamp loses no packet at all — it invalidates the timing figures.
    // A single "lost" series would point an operator at the wrong remedy.
    write_help_type(
        &mut out,
        "sipnab_capture_kernel_dropped_packets_total",
        "Packets the kernel discarded because the capture ring was full",
        "counter",
    );
    let _ = writeln!(
        out,
        "sipnab_capture_kernel_dropped_packets_total {}",
        metrics.capture_quality.kernel_dropped_packets
    );
    out.push('\n');
    write_help_type(
        &mut out,
        "sipnab_capture_interface_dropped_packets_total",
        "Packets the interface or driver discarded before libpcap saw them",
        "counter",
    );
    let _ = writeln!(
        out,
        "sipnab_capture_interface_dropped_packets_total {}",
        metrics.capture_quality.interface_dropped_packets
    );
    out.push('\n');
    write_help_type(
        &mut out,
        "sipnab_capture_unwritten_packets_total",
        "Captured packets a stop left behind or -O did not take",
        "counter",
    );
    let _ = writeln!(
        out,
        "sipnab_capture_unwritten_packets_total {}",
        metrics.capture_quality.unwritten_packets
    );
    out.push('\n');
    write_help_type(
        &mut out,
        "sipnab_capture_invalid_timestamps_total",
        "Packets whose pcap timestamp was unusable and were stamped with the wall clock",
        "counter",
    );
    let _ = writeln!(
        out,
        "sipnab_capture_invalid_timestamps_total {}",
        metrics.capture_quality.invalid_timestamps
    );
    out.push('\n');
    write_help_type(
        &mut out,
        "sipnab_capture_snapped_frames_total",
        "Frames the capture's snaplen cut short (caplen < origlen)",
        "counter",
    );
    let _ = writeln!(
        out,
        "sipnab_capture_snapped_frames_total {}",
        metrics.capture_quality.snapped_frames
    );
    out.push('\n');
    write_help_type(
        &mut out,
        "sipnab_capture_incomplete_ip_datagrams_total",
        "IP datagrams whose first fragment was captured and whose later fragments never arrived",
        "counter",
    );
    let _ = writeln!(
        out,
        "sipnab_capture_incomplete_ip_datagrams_total {}",
        metrics.capture_quality.incomplete_ip_datagrams
    );
    out.push('\n');
    // A gauge: a key that arrives late opens records and takes them back out.
    write_help_type(
        &mut out,
        "sipnab_capture_undecrypted_tls_records",
        "TLS application-data records no key opened, so the SIP in them is in no dialog",
        "gauge",
    );
    let _ = writeln!(
        out,
        "sipnab_capture_undecrypted_tls_records {}",
        metrics.capture_quality.undecrypted_tls_records
    );
    out.push('\n');
    // A GAUGE, not a counter: this is the number of transactions still
    // outstanding, and an answer that arrives late removes one. A counter
    // would have to be monotonic and could never record the answer.
    write_help_type(
        &mut out,
        "sipnab_nat_unanswered_requests",
        "STUN/TURN transactions sent with no reply -- the signal behind one-way audio",
        "gauge",
    );
    let _ = writeln!(
        out,
        "sipnab_nat_unanswered_requests {}",
        metrics.capture_quality.unanswered_nat_requests
    );
    out.push('\n');
    // A gauge for the same reason: an allocation that is refreshed after the
    // fact stops being lapsed, and a monotonic counter could never unsay it.
    write_help_type(
        &mut out,
        "sipnab_nat_lapsed_turn_allocations",
        "TURN allocations still carrying traffic past their granted lifetime, no Refresh seen",
        "gauge",
    );
    let _ = writeln!(
        out,
        "sipnab_nat_lapsed_turn_allocations {}",
        metrics.capture_quality.lapsed_turn_allocations
    );
    out.push('\n');
    // The scale beside the series above, and the reason it is worth alerting
    // on: an allocation that lapsed with nothing on it cost nobody a call.
    write_help_type(
        &mut out,
        "sipnab_nat_lapsed_turn_allocation_streams",
        "Media streams observed crossing a TURN allocation that had already lapsed",
        "gauge",
    );
    let _ = writeln!(
        out,
        "sipnab_nat_lapsed_turn_allocation_streams {}",
        metrics.capture_quality.lapsed_turn_allocation_streams
    );
    out.push('\n');
    // A gauge for the third time: ICE resolves a role conflict by having one
    // agent switch role, and a later nomination on the same pair unsays the
    // severity of it — which a monotonic counter could never record.
    write_help_type(
        &mut out,
        "sipnab_nat_ice_role_conflicts",
        "Candidate pairs where both ICE agents claimed one role, or 487 Role Conflict was seen",
        "gauge",
    );
    let _ = writeln!(
        out,
        "sipnab_nat_ice_role_conflicts {}",
        metrics.capture_quality.ice_role_conflicts
    );
    out.push('\n');
    // Derivable from the three counters above, and published anyway: this is
    // the single series a dashboard or an alert rule reads to know whether
    // the rest of the scrape describes the whole capture or part of it.
    write_help_type(
        &mut out,
        "sipnab_capture_quality_degraded",
        "1 when packets were dropped or timestamps were invalid, 0 when nothing was observed wrong",
        "gauge",
    );
    let _ = writeln!(
        out,
        "sipnab_capture_quality_degraded {}",
        u8::from(metrics.capture_quality.degraded())
    );
    out.push('\n');

    format_labeled_counter(
        &mut out,
        "sipnab_security_alerts_total",
        "Total security alerts by type",
        "type",
        &metrics.security_alerts_total,
    );

    // Scanner-kill responses sent, split by how the source was set: `raw`
    // (source-spoofed via a raw socket) vs `ephemeral` (sipnab's own port).
    // Alert on an unexpected `ephemeral` count to catch a silent fallback.
    #[cfg(all(not(target_arch = "wasm32"), feature = "native"))]
    {
        let (raw, ephemeral) = crate::process_isolation::kill_responses_sent();
        write_help_type(
            &mut out,
            "sipnab_kill_responses_sent_total",
            "Total scanner-kill responses sent, by source mode",
            "counter",
        );
        let _ = writeln!(
            out,
            "sipnab_kill_responses_sent_total{{mode=\"raw\"}} {raw}"
        );
        let _ = writeln!(
            out,
            "sipnab_kill_responses_sent_total{{mode=\"ephemeral\"}} {ephemeral}"
        );
        out.push('\n');
    }

    // Reassembly timeouts
    write_help_type(
        &mut out,
        "sipnab_reassembly_timeouts_total",
        "Total TCP/SIP reassembly timeouts",
        "counter",
    );
    let _ = writeln!(
        out,
        "sipnab_reassembly_timeouts_total {}",
        metrics.reassembly_timeouts_total
    );
    out.push('\n');

    format_labeled_counter(
        &mut out,
        "sipnab_diagnosis_total",
        "Total media diagnosis findings by type",
        "type",
        &metrics.diagnosis_total,
    );

    format_mcp_tool_metrics(&mut out, &metrics.mcp_tool_calls);

    // ── Histograms ───────────────────────────────────────────────
    format_histogram(
        &mut out,
        "sipnab_pdd_seconds",
        "Post-dial delay in seconds",
        &metrics.pdd_histogram,
        &metrics.buckets.pdd_seconds,
    );

    format_histogram(
        &mut out,
        "sipnab_mos",
        "Mean Opinion Score",
        &metrics.mos_histogram,
        &metrics.buckets.mos,
    );

    format_histogram(
        &mut out,
        "sipnab_jitter_ms",
        "RTP jitter in milliseconds",
        &metrics.jitter_histogram,
        &metrics.buckets.jitter_ms,
    );

    format_histogram(
        &mut out,
        "sipnab_loss_percent",
        "RTP packet loss percentage",
        &metrics.loss_histogram,
        &metrics.buckets.loss_percent,
    );

    out
}

// ── Internal helpers ─────────────────────────────────────────────────

/// The vCon export spools: what waits for the forwarder and what a store or
/// sipnab's own check refused, by rule, and the later versions withheld. A run
/// that writes no spool publishes none of them.
#[cfg(feature = "vcon")]
fn write_vcon_spools(out: &mut String, spools: &[crate::app::vcon_spool::SpoolCounts]) {
    if spools.is_empty() {
        return;
    }
    for (name, help, failed) in [
        (
            "sipnab_vcon_spool_waiting_containers",
            "vCon containers waiting in a rule's spool for the forwarder",
            false,
        ),
        (
            "sipnab_vcon_spool_failed_containers",
            "vCon containers refused and kept in the failed directory of a rule's spool",
            true,
        ),
    ] {
        write_help_type(out, name, help, "gauge");
        for spool in spools {
            let _ = writeln!(
                out,
                "{name}{{rule=\"{}\"}} {}",
                escape_label_value(&spool.rule),
                if failed { spool.failed } else { spool.waiting }
            );
        }
        out.push('\n');
    }
    for (name, help, value) in [
        (
            "sipnab_vcon_versions_withheld_total",
            "Calls that changed after their vCon was written and were not written again, because \
             the new container would have held less",
            crate::app::vcon_versions::withheld(),
        ),
        (
            "sipnab_vcon_versions_unchanged_total",
            "Times messages arrived for a call whose vCon was written and all were ones it holds, \
             so nothing was written",
            crate::app::vcon_versions::unchanged(),
        ),
    ] {
        write_help_type(out, name, help, "counter");
        let _ = writeln!(out, "{name} {value}");
        out.push('\n');
    }
}

/// The fleet member's series: what waits, what failed, when the center last
/// took a delivery and when the token expires. A time the member does not
/// know (nothing delivered yet, a token without `exp`) publishes no sample.
#[cfg(any(feature = "api", feature = "mcp"))]
fn write_fleet_report(out: &mut String, report: &crate::output::inventory::FleetReportInfo) {
    let epoch = |at: &Option<String>| {
        at.as_deref()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.timestamp())
    };
    let oldest_age = epoch(&report.oldest_waiting_at)
        .map(|at| chrono::Utc::now().timestamp().saturating_sub(at).max(0));
    let rows: [(&str, &str, Option<i64>); 6] = [
        (
            "sipnab_fleet_report_waiting_files",
            "Files waiting in the fleet member's spool, every kind",
            i64::try_from(report.waiting_files).ok(),
        ),
        (
            "sipnab_fleet_report_waiting_call_batches",
            "Sealed files of call records waiting in the fleet member's spool",
            i64::try_from(report.waiting_call_batches).ok(),
        ),
        (
            "sipnab_fleet_report_failed_files",
            "Files the fleet center refused for good, kept in the spool's failed/",
            i64::try_from(report.failed_files).ok(),
        ),
        (
            "sipnab_fleet_report_oldest_waiting_seconds",
            "Age of the oldest file waiting in the fleet member's spool",
            oldest_age,
        ),
        (
            "sipnab_fleet_report_last_delivered_timestamp_seconds",
            "When the fleet center last took a delivery, Unix seconds",
            epoch(&report.last_delivered_at),
        ),
        (
            "sipnab_fleet_report_token_expires_timestamp_seconds",
            "When the fleet member's token expires, Unix seconds",
            epoch(&report.token_expires_at),
        ),
    ];
    for (name, help, value) in rows {
        let Some(value) = value else { continue };
        write_help_type(out, name, help, "gauge");
        let _ = writeln!(out, "{name} {value}");
        out.push('\n');
    }
    write_help_type(
        out,
        "sipnab_fleet_report_waiting",
        "1 while the fleet center cannot take the member's spool, else 0",
        "gauge",
    );
    let _ = writeln!(
        out,
        "sipnab_fleet_report_waiting {}",
        u8::from(report.state == "waiting")
    );
    out.push('\n');
}

/// The algorithms `--tls-profile approved` does not offer that sipnab's own
/// TLS connections used. Nothing when there is none.
fn write_tls_unapproved(out: &mut String, uses: &[TlsUnapprovedUse]) {
    if uses.is_empty() {
        return;
    }
    write_help_type(
        out,
        "sipnab_tls_unapproved_last_use_timestamp_seconds",
        "When a TLS connection last used an algorithm that --tls-profile approved does not \
         offer, Unix seconds",
        "gauge",
    );
    for u in uses {
        let _ = writeln!(
            out,
            "sipnab_tls_unapproved_last_use_timestamp_seconds{{direction=\"{}\",\
             algorithm=\"{}\"}} {}",
            u.direction, u.algorithm, u.last_use
        );
    }
    out.push('\n');
}

/// The connections the HTTP listeners closed on their own account. Nothing
/// while there is none.
fn write_listener_drops(out: &mut String, drops: &[ListenerDrops]) {
    if drops.is_empty() {
        return;
    }
    write_help_type(
        out,
        "sipnab_listener_connections_dropped_total",
        "Connections an HTTP listener closed because it was full, or because the client was too \
         slow to ask or to read the answer",
        "counter",
    );
    for d in drops {
        let _ = writeln!(
            out,
            "sipnab_listener_connections_dropped_total{{listener=\"{}\",reason=\"{}\"}} {}",
            d.listener, d.reason, d.count
        );
    }
    out.push('\n');
}

/// When the certificate of each TLS listener expires. Nothing for a run
/// without one.
fn write_tls_certificates(out: &mut String, listeners: &[TlsCertificateExpiry]) {
    if listeners.is_empty() {
        return;
    }
    write_help_type(
        out,
        "sipnab_tls_certificate_expiry_seconds",
        "Seconds until the first certificate of a TLS listener expires, negative once it has",
        "gauge",
    );
    for one in listeners {
        let _ = writeln!(
            out,
            "sipnab_tls_certificate_expiry_seconds{{listener=\"{}\"}} {}",
            one.listener, one.seconds
        );
    }
    out.push('\n');
}

/// Append `# HELP <name> <help>` and `# TYPE <name> <metric_type>` lines
/// to `out`.
fn write_help_type(out: &mut String, name: &str, help: &str, metric_type: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {metric_type}");
}

/// Populate every store-derived metric, for whichever door is scraping.
///
/// One assembler, because there used to be two and they disagreed. The REST
/// `/metrics` handler lowercased the dialog-state label and the standalone
/// `--metrics` server did not, so the same deployment published
/// `state="completed"` on one port and `state="Completed"` on the other — and
/// the dashboards shipped in `contrib/` query the lowercase form, so their
/// "Active Dialogs" panel read empty against the standalone server. An empty
/// panel is indistinguishable from an idle switch, which is the worst way for
/// a metric to be wrong.
///
/// They also disagreed about what `sipnab_rtp_streams_active` counts: streams
/// that are not orphaned on one door, streams `is_active()` (a 30-second
/// window) on the other. One gauge name over two populations.
///
/// # Arguments
/// * `metrics` — built with `for_scrape()`, so the closed label sets are
///   already initialized; this only fills what the stores know.
/// * `dialogs`, `streams` — read under locks the caller holds.
///
/// # Side effects
/// None beyond mutating `metrics`. No locks taken here: the caller owns the
/// ordering, which every other surface takes dialog-first.
pub fn populate_from_stores(
    metrics: &mut PrometheusMetrics,
    dialogs: &crate::sip::dialog_store::DialogStore,
    streams: &crate::rtp::stream_store::StreamStore,
) {
    let capture_media = crate::rtp::diagnosis::CaptureMedia::of_store(streams);
    // One grouping of the streams for the scrape: a scan of the stream store
    // per dialog made one scrape cost dialogs x streams steps.
    let by_call = streams.by_call();
    for d in dialogs.iter() {
        // Lowercase, which is what the shipped dashboards query. `Display`
        // gives `Completed`; the label has always been meant to be
        // `completed`.
        *metrics
            .dialogs_total
            .entry(d.state().to_string().to_lowercase())
            .or_insert(0) += 1;

        if let Some(pdd_ms) = d.timing.pdd_ms() {
            metrics.pdd_histogram.push(pdd_ms as f64 / 1000.0);
        }

        // The metric is named `messages_total`, so it counts MESSAGES.
        *metrics
            .messages_total
            .entry(d.method.to_string())
            .or_insert(0) += d.messages.len() as u64;

        for msg in &d.messages {
            if let Some(code) = msg.status_code {
                metrics.record_response(code);
            }
        }

        let dialog_streams = by_call.of(&d.call_id);
        let media = crate::rtp::diagnosis::MediaContext::for_dialog(d, capture_media);
        metrics.record_media_diagnosis(&crate::rtp::diagnosis::diagnose_media(
            dialog_streams,
            &media,
        ));
    }

    // From the store's own accessors rather than the loop, so these cannot
    // drift from the definitions every other surface publishes.
    metrics.dialogs_active = dialogs.active_dialog_count() as u64;
    metrics.calls_active = dialogs.active_call_count() as u64;
    metrics.th_mappings = dialogs.th_mapping_counts();
    metrics.th_callid = dialogs.th_callid_summary();

    let mut established = 0u64;
    let mut orphaned = 0u64;
    // Hoisted: the scrape's MOS histogram must describe the same scores the
    // `/v1/streams` rows carry, so it reads the same evidence rather than a
    // per-stream reconstruction of it.
    let delay = crate::rtp::quality::MosDelay::from_capture(streams);
    for s in streams.iter() {
        if s.orphaned() {
            orphaned += 1;
        } else {
            established += 1;
        }
        metrics.mos_histogram.push(delay.score(s));
        metrics.jitter_histogram.push(s.jitter);
        let total = s.packet_count + s.lost_packets;
        if total > 0 {
            metrics
                .loss_histogram
                .push((s.lost_packets as f64 / total as f64) * 100.0);
        }
    }
    // "Active" means established, i.e. not orphaned -- the definition the
    // `rtp_streams_total{state="established"}` counter beside it uses. The
    // standalone server used `is_active()`, a 30-second recency window, so
    // one gauge name carried two populations.
    metrics.rtp_streams_active = established;
    metrics
        .rtp_streams_total
        .insert("established".to_string(), established);
    metrics
        .rtp_streams_total
        .insert("orphaned".to_string(), orphaned);
}

/// Format a labeled counter family (e.g., `sipnab_dialogs_total{state="completed"} 150`).
///
/// Appends nothing when `values` is empty; otherwise writes HELP/TYPE,
/// one line per key in sorted order (label values escaped), and a blank
/// separator line.
fn format_labeled_counter(
    out: &mut String,
    name: &str,
    help: &str,
    label: &str,
    values: &HashMap<String, u64>,
) {
    if values.is_empty() {
        return;
    }

    write_help_type(out, name, help, "counter");

    // Sort keys for deterministic output
    let mut keys: Vec<&String> = values.keys().collect();
    keys.sort();

    for key in keys {
        let val = values[key];
        let escaped_key = escape_label_value(key);
        let _ = writeln!(out, "{name}{{{label}=\"{escaped_key}\"}} {val}");
    }
    out.push('\n');
}

/// Escape a label value for Prometheus exposition format.
///
/// Replaces `\` with `\\`, `"` with `\"`, and `\n` with `\\n` as required
/// by the Prometheus exposition format specification.
fn escape_label_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

/// Format the three per-tool MCP families: the call counter, the latency
/// histogram and the response-byte counter.
///
/// Appends nothing when no tool call has been made — the rule
/// [`format_labeled_counter`] follows, and it matters more here: a build with
/// no MCP server at all would otherwise publish three empty families claiming
/// a surface it does not have.
///
/// The three are written together rather than through the generic helpers
/// above because each carries a `tool` label those helpers cannot express, and
/// because a reader asking "what did the agents do" wants them adjacent.
fn format_mcp_tool_metrics(out: &mut String, tools: &BTreeMap<String, McpToolTally>) {
    if tools.is_empty() {
        return;
    }

    write_help_type(
        out,
        "sipnab_mcp_tool_calls_total",
        "MCP tool calls by tool and outcome (ok, tool_error, refused). A name \
         no tool answers to still counts: an unknown tool is the probing this \
         counter exists to show",
        "counter",
    );
    for (tool, tally) in tools {
        let tool_label = escape_label_value(tool);
        for (outcome, count) in &tally.calls_by_outcome {
            let outcome_label = escape_label_value(outcome);
            let _ = writeln!(
                out,
                "sipnab_mcp_tool_calls_total{{tool=\"{tool_label}\",outcome=\"{outcome_label}\"}} {count}"
            );
        }
    }
    out.push('\n');

    // The suffixed forms are built from this rather than written out, the way
    // `format_histogram` builds its own: `metrics_docs_drift_test` scans this
    // file for `sipnab_` literals and treats each as a family an operator must
    // be told about, and `_bucket` / `_count` / `_sum` are suffixes of one
    // family rather than three of them.
    const DURATION: &str = "sipnab_mcp_tool_duration_seconds";
    write_help_type(
        out,
        DURATION,
        "How long each MCP tool takes to answer, in seconds. Timed at the same \
         point the audit line's elapsed_ms is, so a slow tool reads the same on \
         both surfaces",
        "histogram",
    );
    for (tool, tally) in tools {
        let tool_label = escape_label_value(tool);
        // Cumulative on the way out, from the per-interval counts held in the
        // tally: Prometheus `le` means "at or below", so each line carries
        // everything under it.
        let mut cumulative: u64 = 0;
        for (i, le) in MCP_TOOL_LATENCY_BUCKETS_SECONDS.iter().enumerate() {
            cumulative =
                cumulative.saturating_add(tally.latency_buckets.get(i).copied().unwrap_or(0));
            let _ = writeln!(
                out,
                "{DURATION}_bucket{{tool=\"{tool_label}\",le=\"{le}\"}} {cumulative}"
            );
        }
        let _ = writeln!(
            out,
            "{DURATION}_bucket{{tool=\"{tool_label}\",le=\"+Inf\"}} {}",
            tally.latency_count
        );
        let _ = writeln!(
            out,
            "{DURATION}_count{{tool=\"{tool_label}\"}} {}",
            tally.latency_count
        );
        let _ = writeln!(
            out,
            "{DURATION}_sum{{tool=\"{tool_label}\"}} {}",
            tally.latency_sum_seconds
        );
    }
    out.push('\n');

    write_help_type(
        out,
        "sipnab_mcp_tool_response_bytes_total",
        "Text content bytes each MCP tool has returned. The payload an agent \
         reads, not the framed wire size: the JSON-RPC envelope and its \
         escaping are not counted",
        "counter",
    );
    for (tool, tally) in tools {
        let tool_label = escape_label_value(tool);
        let _ = writeln!(
            out,
            "sipnab_mcp_tool_response_bytes_total{{tool=\"{tool_label}\"}} {}",
            tally.response_bytes
        );
    }
    out.push('\n');
}

/// Format a histogram with cumulative buckets, `_count`, and `_sum`.
///
/// Each `le` bucket counts observations `<= le` (cumulative); the `+Inf`
/// bucket always equals the total count. Bucket boundaries render via
/// Rust float `Display`, so `1.0` appears as `le="1"`. Appends the
/// section to `out` followed by a blank line.
fn format_histogram(
    out: &mut String,
    name: &str,
    help: &str,
    observations: &[f64],
    buckets: &[f64],
) {
    write_help_type(out, name, help, "histogram");

    let count = observations.len() as u64;
    let sum: f64 = observations.iter().sum();

    // Cumulative bucket counts
    for &le in buckets {
        let bucket_count = observations.iter().filter(|&&v| v <= le).count() as u64;
        let _ = writeln!(out, "{name}_bucket{{le=\"{le}\"}} {bucket_count}");
    }
    // +Inf bucket always equals total count
    let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {count}");
    let _ = writeln!(out, "{name}_count {count}");
    let _ = writeln!(out, "{name}_sum {sum}");
    out.push('\n');
}

// ── Tests ────────────────────────────────────────────────────────────

/// Tests for exposition-format output: prefixes, HELP/TYPE lines,
/// counter/gauge values, cumulative buckets, and label sorting/escaping.
#[cfg(test)]
mod tests {

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// A scrape reads each dialog's streams from one grouping of the store,
    /// not from a pass over every stream per dialog: on a capture of 100,000
    /// dialogs that pass made one scrape take about 18 s.
    #[test]
    fn a_scrape_groups_the_streams_once_not_once_per_dialog() -> Result<(), TestError> {
        let (ds, ss) = crate::test_utils::calls_with_media(6)?;
        let mut metrics = PrometheusMetrics::default();
        crate::rtp::stream_store::STREAMS_FOR_CALLS.with(|c| c.set(0));
        populate_from_stores(&mut metrics, &ds, &ss);
        assert_eq!(
            crate::rtp::stream_store::STREAMS_FOR_CALLS.with(std::cell::Cell::get),
            0,
            "populate_from_stores must not scan the stream store once per dialog"
        );
        let text = format_metrics(&metrics);
        assert!(
            text.contains("sipnab_dialogs_total{state=\"trying\"} 6"),
            "the six dialogs are still counted:\n{text}"
        );
        Ok(())
    }

    // ── HEP listener series ──────────────────────────────────────────

    /// The hidden legs by topology-hiding status reach the scrape, every
    /// status on every scrape, zeros included, with no per-call label.
    #[cfg(feature = "tls")]
    #[test]
    fn th_callid_status_counts_reach_the_scrape() -> Result<(), Box<dyn std::error::Error>> {
        let (ds, _, _) = crate::test_utils::th_hidden_call_store("right", Some("wrong"))?;
        let ss = crate::rtp::stream_store::StreamStore::new(10);
        let mut metrics = PrometheusMetrics::default();
        populate_from_stores(&mut metrics, &ds, &ss);
        let text = format_metrics(&metrics);
        for line in [
            "sipnab_th_callid_legs{status=\"decoded\"} 0",
            "sipnab_th_callid_legs{status=\"no_secret\"} 0",
            "sipnab_th_callid_legs{status=\"undecodable\"} 1",
            "sipnab_th_callid_legs{status=\"unmatched\"} 0",
            "sipnab_th_callid_legs{status=\"mapped\"} 0",
            "sipnab_th_callid_legs{status=\"conflict\"} 0",
            "sipnab_th_callid_undecoded_with_peer 1",
        ] {
            assert!(
                text.contains(line),
                "`{line}` missing from the scrape:\n{text}"
            );
        }
        Ok(())
    }

    /// The OpenSIPS `E_SIPNAB_TH_MAP` counts reach the scrape from the
    /// store, every outcome on every scrape, zeros included, so an alert on
    /// `conflict` reads 0 rather than no data.
    #[test]
    fn th_mapping_counts_reach_the_scrape() -> Result<(), Box<dyn std::error::Error>> {
        use crate::sip::th_mapping::{EventRefusal, ThMapping};
        let mut ds = crate::sip::dialog_store::DialogStore::new(100, false);
        let now = chrono::Utc::now();
        let m = |callee: &str| {
            Ok(ThMapping {
                caller_call_id: "a@example.com".into(),
                callee_call_id: callee.into(),
            })
        };
        ds.apply_th_mapping(m("DLGCH_a"), now);
        ds.apply_th_mapping(m("DLGCH_a"), now);
        ds.apply_th_mapping(m("DLGCH_b"), now);
        ds.apply_th_mapping(Err(EventRefusal::BadCallId), now);
        let ss = crate::rtp::stream_store::StreamStore::new(10);
        let mut metrics = PrometheusMetrics::default();
        populate_from_stores(&mut metrics, &ds, &ss);
        let text = format_metrics(&metrics);
        for line in [
            "sipnab_th_mapping_events_total{outcome=\"accepted\"} 1",
            "sipnab_th_mapping_events_total{outcome=\"duplicate\"} 1",
            "sipnab_th_mapping_events_total{outcome=\"conflict\"} 1",
            "sipnab_th_mapping_events_total{outcome=\"malformed\"} 1",
            "sipnab_th_mapping_events_total{outcome=\"refused_full\"} 0",
            "sipnab_th_mappings_expired_total 0",
            "sipnab_th_mappings_held 1",
            "sipnab_th_mappings_pending 1",
        ] {
            assert!(text.contains(line), "`{line}` missing from the scrape");
        }
        Ok(())
    }

    /// A meter carrying a roster with two senders, and refusals under two
    /// reasons: two for a wrong key, one for the allowlist.
    fn meter_with_hep_roster() -> Result<crate::capture::channel::CaptureMeter, TestError> {
        use crate::capture::hep_roster::{
            HepRefusal, HepRoster, RosterState, SenderTrust, hep_source_label,
        };
        let t = std::time::Instant::now();
        let mut state = RosterState::new(
            SenderTrust::Unauthenticated,
            64,
            std::time::Duration::from_secs(30),
            t,
            chrono::Utc::now(),
        );
        for (id, peer) in [(7u32, "192.0.2.7"), (9, "192.0.2.9")] {
            let peer: std::net::IpAddr = peer.parse().map_err(|e| format!("literal: {e:?}"))?;
            state.admitted(Some(id), peer, &hep_source_label(Some(id), peer), t);
        }
        let bad: std::net::IpAddr = "203.0.113.66"
            .parse()
            .map_err(|e| format!("literal: {e:?}"))?;
        state.refused(HepRefusal::AuthMismatch, bad, t);
        state.refused(HepRefusal::AuthMismatch, bad, t);
        state.refused(HepRefusal::Allowlist, bad, t);
        let (_tx, rx) = crate::capture::channel::packet_channel(8);
        let meter = rx.meter();
        assert!(meter.attach_hep_roster(HepRoster::new(state)));
        Ok(meter)
    }

    /// The capture-source table scrapes as two gauges and a counter, and a
    /// scrape loads them from the process table.
    #[test]
    fn the_capture_source_table_scrapes_its_size_limit_and_refusals() -> Result<(), TestError> {
        let m = PrometheusMetrics {
            capture_sources: crate::capture::packet::CaptureSourceCounts {
                held: 3,
                limit: 10,
                refused: 4,
            },
            ..PrometheusMetrics::default()
        };
        let out = format_metrics(&m);
        for (name, kind, value) in [
            ("sipnab_capture_sources", "gauge", 3),
            ("sipnab_capture_sources_max", "gauge", 10),
            ("sipnab_capture_sources_refused_total", "counter", 4),
        ] {
            assert!(
                out.contains(&format!("# TYPE {name} {kind}\n")),
                "{name}: {out}"
            );
            assert!(
                out.contains(&format!("\n{name} {value}\n")),
                "{name}: {out}"
            );
        }
        // Other tests may raise the process-wide limit for a moment, never
        // lower it, so the default is a floor.
        assert!(
            PrometheusMetrics::for_scrape().capture_sources.limit
                >= crate::capture::packet::DEFAULT_MAX_CAPTURE_SOURCES as u64
        );
        Ok(())
    }

    /// **A HEP listener scrapes its sender count, its received total, and a
    /// refusal series for every reason** — the `reason` label set is exactly
    /// the roster's vocabulary, derived from it rather than typed here, so a
    /// new reason reaches the scrape the day it is added. Zeros are published,
    /// so an alert on a reason reads zero rather than no-data.
    #[test]
    fn a_hep_listener_scrapes_its_counts_and_a_series_for_every_refusal_reason()
    -> Result<(), TestError> {
        let mut m = PrometheusMetrics::default();
        m.apply_meter(&meter_with_hep_roster()?);
        let out = format_metrics(&m);
        assert!(out.contains("# TYPE sipnab_hep_senders gauge"), "{out}");
        assert!(out.contains("\nsipnab_hep_senders 2\n"), "{out}");
        assert!(
            out.contains("\nsipnab_hep_datagrams_received_total 5\n"),
            "two admitted and three refused: {out}"
        );
        let prefix = "sipnab_hep_datagrams_refused_total{reason=\"";
        let mut reasons = std::collections::BTreeMap::new();
        for line in out.lines().filter(|l| l.starts_with(prefix)) {
            let rest = &line[prefix.len()..];
            if let Some((reason, value)) = rest.split_once("\"} ") {
                reasons.insert(reason.to_string(), value.to_string());
            }
        }
        let vocabulary: std::collections::BTreeSet<String> =
            crate::capture::hep_roster::HepRefusal::ALL
                .iter()
                .map(|r| r.as_str().to_string())
                .collect();
        assert_eq!(
            reasons
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            vocabulary,
            "the reason label set must be exactly the refusal vocabulary"
        );
        assert_eq!(reasons.get("auth_mismatch").map(String::as_str), Some("2"));
        assert_eq!(reasons.get("allowlist").map(String::as_str), Some("1"));
        assert_eq!(reasons.get("hmac_replay").map(String::as_str), Some("0"));
        assert!(
            !out.contains("192.0.2.7") && !out.contains("203.0.113.66"),
            "no sender address reaches the scrape: {out}"
        );
        Ok(())
    }

    /// **An exporter scrapes its packets sent and a failure series for every
    /// kind**, the `kind` label set derived from the exporter's own
    /// vocabulary; zeros published so an alert reads zero, not no-data.
    #[test]
    fn an_exporter_scrapes_its_sends_and_a_series_for_every_failure_kind() -> Result<(), TestError>
    {
        use crate::capture::hep_export::{ExportFailure, HepExportCounters};
        let counters = HepExportCounters::new("tls");
        counters.record_sent();
        counters.record_sent();
        counters.record_failure(ExportFailure::TlsHandshake);
        let (_tx, rx) = crate::capture::channel::packet_channel(8);
        let meter = rx.meter();
        assert!(meter.attach_hep_export(counters));
        let mut m = PrometheusMetrics::default();
        m.apply_meter(&meter);
        let out = format_metrics(&m);
        assert!(
            out.contains("\nsipnab_hep_export_packets_total 2\n"),
            "{out}"
        );
        let prefix = "sipnab_hep_export_failures_total{kind=\"";
        let mut kinds = std::collections::BTreeMap::new();
        for line in out.lines().filter(|l| l.starts_with(prefix)) {
            if let Some((kind, value)) = line[prefix.len()..].split_once("\"} ") {
                kinds.insert(kind.to_string(), value.to_string());
            }
        }
        let vocabulary: std::collections::BTreeSet<String> = ExportFailure::ALL
            .iter()
            .map(|k| k.as_str().to_string())
            .collect();
        assert_eq!(
            kinds
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            vocabulary
        );
        assert_eq!(kinds.get("tls_handshake").map(String::as_str), Some("1"));
        assert_eq!(kinds.get("connect").map(String::as_str), Some("0"));
        Ok(())
    }

    /// **An exporter scrapes its queue**: packets queued, replayed after an
    /// outage, reconnects, the depth now, and a dropped series for every
    /// reason -- the label set derived from the exporter's own vocabulary,
    /// zeros published so an alert reads zero, not no-data.
    #[test]
    fn an_exporter_scrapes_its_queue_and_a_drop_series_for_every_reason() {
        use crate::capture::hep_export::{DropReason, HepExportCounters};
        let counters = HepExportCounters::new("tcp");
        for _ in 0..10 {
            counters.record_queued();
        }
        for _ in 0..4 {
            counters.record_sent();
        }
        counters.record_replayed();
        counters.record_reconnect();
        counters.record_dropped(DropReason::Stopped, 3);
        let (_tx, rx) = crate::capture::channel::packet_channel(8);
        let meter = rx.meter();
        assert!(meter.attach_hep_export(counters));
        let mut m = PrometheusMetrics::default();
        m.apply_meter(&meter);
        let out = format_metrics(&m);
        for line in [
            "\nsipnab_hep_export_queued_total 10\n",
            "\nsipnab_hep_export_replayed_total 1\n",
            "\nsipnab_hep_export_reconnects_total 1\n",
            "\nsipnab_hep_export_queue_depth 3\n",
            "\n# TYPE sipnab_hep_export_queue_depth gauge\n",
        ] {
            assert!(out.contains(line), "`{}` missing: {out}", line.trim());
        }
        let prefix = "sipnab_hep_export_dropped_total{reason=\"";
        let mut reasons = std::collections::BTreeMap::new();
        for line in out.lines().filter(|l| l.starts_with(prefix)) {
            if let Some((reason, value)) = line[prefix.len()..].split_once("\"} ") {
                reasons.insert(reason.to_string(), value.to_string());
            }
        }
        let vocabulary: std::collections::BTreeSet<String> = DropReason::ALL
            .iter()
            .map(|r| r.as_str().to_string())
            .collect();
        assert_eq!(
            reasons
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            vocabulary
        );
        assert_eq!(reasons.get("stopped").map(String::as_str), Some("3"));
        assert_eq!(reasons.get("queue_full").map(String::as_str), Some("0"));
    }

    /// A run that exports nothing publishes no export series.
    #[test]
    fn a_run_with_no_exporter_scrapes_no_export_series() -> Result<(), TestError> {
        let (_tx, rx) = crate::capture::channel::packet_channel(8);
        let mut m = PrometheusMetrics::default();
        m.apply_meter(&rx.meter());
        assert!(!format_metrics(&m).contains("sipnab_hep_export_"));
        Ok(())
    }

    /// The gauge of the algorithms the coming TLS default drops: a series for
    /// each one used, no family while there is none, and no peer named.
    #[test]
    fn an_unapproved_tls_algorithm_scrapes_its_last_use() {
        const NAME: &str = "sipnab_tls_unapproved_last_use_timestamp_seconds";
        assert!(
            !format_metrics(&PrometheusMetrics::default()).contains(NAME),
            "no connection used one"
        );
        let out = format_metrics(&PrometheusMetrics {
            tls_unapproved: vec![TlsUnapprovedUse {
                direction: "inbound",
                algorithm: "X25519",
                last_use: 1_798_012_800,
            }],
            ..PrometheusMetrics::default()
        });
        assert!(
            out.contains(&format!(
                "# TYPE {NAME} gauge\n{NAME}{{direction=\"inbound\",algorithm=\"X25519\"}} \
                 1798012800\n"
            )),
            "{out}"
        );
    }

    /// The counter of the connections the listeners closed: a series for each
    /// listener and reason, and no family while there is none.
    #[test]
    fn a_connection_a_listener_closed_scrapes_its_reason() {
        const NAME: &str = "sipnab_listener_connections_dropped_total";
        assert!(
            !format_metrics(&PrometheusMetrics::default()).contains(NAME),
            "no series before a connection is dropped"
        );
        let out = format_metrics(&PrometheusMetrics {
            listener_drops: vec![ListenerDrops {
                listener: "api",
                reason: "slow",
                count: 3,
            }],
            ..PrometheusMetrics::default()
        });
        assert!(
            out.contains(&format!(
                "# TYPE {NAME} counter\n{NAME}{{listener=\"api\",reason=\"slow\"}} 3\n"
            )),
            "{out}"
        );
    }

    /// The gauge of the listeners' certificates: a series for each listener,
    /// below zero once one has expired, and no family without a listener.
    #[test]
    fn a_tls_listener_scrapes_the_seconds_its_certificate_has_left() {
        const NAME: &str = "sipnab_tls_certificate_expiry_seconds";
        assert!(
            !format_metrics(&PrometheusMetrics::default()).contains(NAME),
            "no listener"
        );
        let of = |listener: &str, seconds| TlsCertificateExpiry {
            listener: listener.to_string(),
            seconds,
        };
        let out = format_metrics(&PrometheusMetrics {
            tls_certificates: vec![of("api", 86_400), of("hep", -5)],
            ..PrometheusMetrics::default()
        });
        assert!(
            out.contains(&format!(
                "# TYPE {NAME} gauge\n{NAME}{{listener=\"api\"}} 86400\n\
                 {NAME}{{listener=\"hep\"}} -5\n"
            )),
            "{out}"
        );
    }

    /// A fleet member scrapes what waits in its spool, what failed, when the
    /// center last took a delivery and when its token expires; a run that
    /// is no member scrapes none of it (OPS-11).
    #[cfg(any(feature = "api", feature = "mcp"))]
    #[test]
    fn a_fleet_member_scrapes_its_delivery_state() {
        let quiet = format_metrics(&PrometheusMetrics::default());
        assert!(
            !quiet.contains("sipnab_fleet_report_"),
            "no member, no series: {quiet}"
        );
        let m = PrometheusMetrics {
            fleet_report: Some(crate::output::inventory::FleetReportInfo {
                center: "https://center.example.net:8444".to_string(),
                state: "waiting".to_string(),
                waiting_reason: Some("the center answered HTTP 503".to_string()),
                waiting_files: 12,
                waiting_call_batches: 2,
                oldest_waiting_at: None,
                failed_files: 1,
                last_delivered_at: Some("2026-12-19T10:00:00Z".to_string()),
                last_status: Some(503),
                token_expires_at: Some("2027-03-19T10:00:00Z".to_string()),
            }),
            ..PrometheusMetrics::default()
        };
        let out = format_metrics(&m);
        for line in [
            "sipnab_fleet_report_waiting_files 12",
            "sipnab_fleet_report_waiting_call_batches 2",
            "sipnab_fleet_report_failed_files 1",
            "sipnab_fleet_report_last_delivered_timestamp_seconds 1797674400",
            "sipnab_fleet_report_token_expires_timestamp_seconds 1805450400",
            "sipnab_fleet_report_waiting 1",
        ] {
            assert!(out.contains(&format!("\n{line}\n")), "{line}: {out}");
        }
        assert!(
            !out.contains("sipnab_fleet_report_oldest_waiting_seconds"),
            "an unknown time publishes no sample: {out}"
        );
    }

    /// A run with no HEP listener publishes no HEP series at all: a zero
    /// would claim a listener that heard nothing.
    #[test]
    fn a_run_with_no_hep_listener_scrapes_no_hep_series() -> Result<(), TestError> {
        let (_tx, rx) = crate::capture::channel::packet_channel(8);
        let mut m = PrometheusMetrics::default();
        m.apply_meter(&rx.meter());
        let out = format_metrics(&m);
        assert!(!out.contains("sipnab_hep_"), "{out}");
        Ok(())
    }

    use super::*;

    /// Build a metrics struct with every field populated.
    fn sample_metrics() -> PrometheusMetrics {
        let mut m = PrometheusMetrics::default();
        m.dialogs_total.insert("completed".to_string(), 150);
        m.dialogs_total.insert("failed".to_string(), 23);
        m.messages_total.insert("INVITE".to_string(), 200);
        m.messages_total.insert("BYE".to_string(), 180);
        m.responses_total.insert("2xx".to_string(), 300);
        m.responses_total.insert("4xx".to_string(), 50);
        m.rtp_streams_active = 12;
        m.rtp_streams_total.insert("established".to_string(), 100);
        m.rtp_streams_total.insert("orphaned".to_string(), 5);
        m.capture_packets_total = 50000;
        m.security_alerts_total.insert("reg_flood".to_string(), 3);
        m.reassembly_timeouts_total = 7;
        m.diagnosis_total.insert("one_way_audio".to_string(), 4);
        m.pdd_histogram = vec![0.3, 0.8, 1.2, 2.5, 0.4, 3.1, 0.9, 1.5, 0.6, 4.0];
        m.mos_histogram = vec![4.3, 3.8, 2.1, 4.0, 3.5, 1.5, 4.2, 3.0, 3.9, 2.8];
        m.jitter_histogram = vec![5.0, 12.0, 3.0, 25.0, 8.0, 45.0, 2.0, 15.0];
        m.loss_histogram = vec![0.0, 0.5, 1.2, 0.0, 3.5, 0.1, 0.0, 0.8];
        m
    }

    /// A tally with one call at `seconds`, `bytes` returned, under `outcome`.
    fn tool_tally(outcome: &str, seconds: f64, bytes: u64) -> McpToolTally {
        let mut t = McpToolTally::default();
        t.calls_by_outcome.insert(outcome.to_string(), 1);
        t.observe_latency(seconds);
        t.response_bytes = bytes;
        t
    }

    /// The MCP families carry both labels and the histogram's three parts.
    #[test]
    fn mcp_tool_metrics_carry_tool_and_outcome() -> Result<(), TestError> {
        let mut m = sample_metrics();
        m.mcp_tool_calls
            .insert("list_dialogs".to_string(), tool_tally("ok", 0.004, 2048));
        let out = format_metrics(&m);

        assert!(
            out.contains(r#"sipnab_mcp_tool_calls_total{tool="list_dialogs",outcome="ok"} 1"#),
            "missing the two-label counter:\n{out}"
        );
        assert!(
            out.contains(r#"sipnab_mcp_tool_response_bytes_total{tool="list_dialogs"} 2048"#),
            "missing the per-tool byte counter:\n{out}"
        );
        assert!(
            out.contains(r#"sipnab_mcp_tool_duration_seconds_count{tool="list_dialogs"} 1"#),
            "missing the histogram count:\n{out}"
        );
        assert!(
            out.contains(
                r#"sipnab_mcp_tool_duration_seconds_bucket{tool="list_dialogs",le="+Inf"} 1"#
            ),
            "missing the +Inf bucket:\n{out}"
        );
        assert!(
            out.contains("# TYPE sipnab_mcp_tool_duration_seconds histogram"),
            "the latency family must be typed as a histogram:\n{out}"
        );
        Ok(())
    }

    /// Latency buckets are cumulative on the way out: a 4 ms call appears in
    /// the 5 ms bucket and in every bucket above it, and in none below.
    #[test]
    fn mcp_latency_buckets_are_cumulative() -> Result<(), TestError> {
        let mut m = PrometheusMetrics::default();
        m.mcp_tool_calls
            .insert("t".to_string(), tool_tally("ok", 0.004, 0));
        let out = format_metrics(&m);

        assert!(
            out.contains(r#"sipnab_mcp_tool_duration_seconds_bucket{tool="t",le="0.001"} 0"#),
            "a 4 ms call must not appear in the 1 ms bucket:\n{out}"
        );
        assert!(
            out.contains(r#"sipnab_mcp_tool_duration_seconds_bucket{tool="t",le="0.005"} 1"#),
            "a 4 ms call belongs in the 5 ms bucket:\n{out}"
        );
        assert!(
            out.contains(r#"sipnab_mcp_tool_duration_seconds_bucket{tool="t",le="10"} 1"#),
            "and in every bucket above it -- `le` means at-or-below:\n{out}"
        );
        Ok(())
    }

    /// A call slower than the last boundary reaches `+Inf` and `_count`
    /// alone, which is what a Prometheus histogram means by unbounded.
    #[test]
    fn a_call_past_the_last_boundary_lands_only_in_inf() -> Result<(), TestError> {
        let last = MCP_TOOL_LATENCY_BUCKETS_SECONDS
            .last()
            .copied()
            .unwrap_or_default();
        let mut m = PrometheusMetrics::default();
        m.mcp_tool_calls
            .insert("slow".to_string(), tool_tally("ok", last + 1.0, 0));
        let out = format_metrics(&m);

        assert!(
            out.contains(&format!(
                r#"sipnab_mcp_tool_duration_seconds_bucket{{tool="slow",le="{last}"}} 0"#
            )),
            "the last finite bucket must not hold it:\n{out}"
        );
        assert!(
            out.contains(r#"sipnab_mcp_tool_duration_seconds_bucket{tool="slow",le="+Inf"} 1"#),
            "+Inf must:\n{out}"
        );
        Ok(())
    }

    /// The `method` label of `sipnab_messages_total` is the method that
    /// opened the dialog, so every response, `ACK` and `BYE` of a call counts
    /// under `INVITE`. The HELP line says so, rather than promising a count of
    /// messages by their own method.
    #[test]
    fn the_messages_family_help_names_the_dialog_opening_method() -> Result<(), TestError> {
        let mut m = sample_metrics();
        m.messages_total.insert("INVITE".to_string(), 7);
        let out = format_metrics(&m);
        assert!(
            out.contains(
                "# HELP sipnab_messages_total SIP messages in tracked dialogs, \
                 labeled by the method that opened each dialog\n"
            ),
            "{out}"
        );
        Ok(())
    }

    /// A build that has served no tool call publishes no MCP series at all,
    /// rather than three empty families claiming a surface it may not have.
    #[test]
    fn no_tool_calls_publishes_no_mcp_families() -> Result<(), TestError> {
        let out = format_metrics(&sample_metrics());
        assert!(
            !out.contains("sipnab_mcp_tool"),
            "an empty tally must publish nothing:\n{out}"
        );
        Ok(())
    }

    /// A tool name carrying a quote cannot close the label and forge a second
    /// one. The name comes from the client, so this is the same escaping
    /// question `escape_label_value` answers for every other family.
    #[test]
    fn a_tool_name_cannot_forge_a_label() -> Result<(), TestError> {
        let mut m = PrometheusMetrics::default();
        m.mcp_tool_calls.insert(
            "evil\",outcome=\"ok".to_string(),
            tool_tally("refused", 0.001, 0),
        );
        let out = format_metrics(&m);

        assert!(
            out.contains(r#"tool="evil\",outcome=\"ok",outcome="refused""#),
            "the quote must be escaped rather than closing the label:\n{out}"
        );
        Ok(())
    }

    /// Every observation counts toward `_sum` in seconds, so a dashboard
    /// dividing `_sum` by `_count` gets an average in the unit the name
    /// promises.
    #[test]
    fn the_latency_sum_is_in_seconds() -> Result<(), TestError> {
        let mut tally = McpToolTally::default();
        tally.observe_latency(0.25);
        tally.observe_latency(0.75);
        let mut m = PrometheusMetrics::default();
        m.mcp_tool_calls.insert("t".to_string(), tally);
        let out = format_metrics(&m);

        assert!(
            out.contains(r#"sipnab_mcp_tool_duration_seconds_sum{tool="t"} 1"#),
            "two calls of 250 ms and 750 ms sum to one second:\n{out}"
        );
        Ok(())
    }

    /// Every non-empty line is a comment or a `sipnab_` metric line.
    #[test]
    fn format_produces_valid_output() -> Result<(), TestError> {
        let metrics = sample_metrics();
        let output = format_metrics(&metrics);

        // Should not be empty
        assert!(!output.is_empty());

        // Every line should be valid Prometheus format
        for line in output.lines() {
            if line.is_empty() {
                continue;
            }
            assert!(
                line.starts_with('#') || line.starts_with("sipnab_"),
                "Unexpected line format: {line}"
            );
        }
        Ok(())
    }

    /// Every metric line starts with the `sipnab_` prefix.
    #[test]
    fn all_metric_names_prefixed() -> Result<(), TestError> {
        let metrics = sample_metrics();
        let output = format_metrics(&metrics);

        for line in output.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            assert!(
                line.starts_with("sipnab_"),
                "Metric line missing sipnab_ prefix: {line}"
            );
        }
        Ok(())
    }

    /// HELP/TYPE pairs exist for counter, gauge, and histogram families.
    #[test]
    fn help_and_type_lines_present() -> Result<(), TestError> {
        let metrics = sample_metrics();
        let output = format_metrics(&metrics);

        assert!(output.contains("# HELP sipnab_dialogs_total"));
        assert!(output.contains("# TYPE sipnab_dialogs_total counter"));
        assert!(output.contains("# HELP sipnab_rtp_streams_active"));
        assert!(output.contains("# TYPE sipnab_rtp_streams_active gauge"));
        assert!(output.contains("# HELP sipnab_pdd_seconds"));
        assert!(output.contains("# TYPE sipnab_pdd_seconds histogram"));
        Ok(())
    }

    /// Labeled and scalar counters carry the exact sample values.
    #[test]
    fn counter_values_correct() -> Result<(), TestError> {
        let metrics = sample_metrics();
        let output = format_metrics(&metrics);

        assert!(output.contains(r#"sipnab_dialogs_total{state="completed"} 150"#));
        assert!(output.contains(r#"sipnab_dialogs_total{state="failed"} 23"#));
        assert!(output.contains("sipnab_capture_packets_total 50000"));
        assert!(output.contains("sipnab_reassembly_timeouts_total 7"));
        Ok(())
    }

    // ── Frames sipnab could not decode ──────────────────────────────
    //
    // `sipnab_capture_packets_total` counts frames BEFORE parsing, so it
    // climbs identically whether sipnab understood them or not: a scrape of a
    // run that decoded 0% of its capture was indistinguishable from a scrape
    // of a clean one. These two series are the correction.

    /// Each reason is its own series and the label carries its NUMBER — a
    /// family that collapsed every DLT into `unsupported_link_type` would be
    /// as unactionable as the silence it replaces.
    #[test]
    fn undecodable_reasons_are_exposed_with_their_numbers() -> Result<(), TestError> {
        let mut m = PrometheusMetrics {
            capture_packets_total: 49,
            capture_undecodable_total: 49,
            ..Default::default()
        };
        m.capture_undecodable_frames
            .insert("unsupported_link_type_0".to_string(), 45);
        m.capture_undecodable_frames
            .insert("not_ip_ethertype_0x8847".to_string(), 4);
        let out = format_metrics(&m);

        assert!(
            out.contains("# TYPE sipnab_capture_undecodable_frames_total counter"),
            "missing TYPE line: {out}"
        );
        assert!(
            out.contains(
                r#"sipnab_capture_undecodable_frames_total{reason="unsupported_link_type_0"} 45"#
            ),
            "DLT series missing: {out}"
        );
        assert!(
            out.contains(
                r#"sipnab_capture_undecodable_frames_total{reason="not_ip_ethertype_0x8847"} 4"#
            ),
            "EtherType series missing: {out}"
        );
        Ok(())
    }

    /// The fraction is the one series that separates "no SIP here" from "read
    /// nothing", so it is emitted on EVERY scrape — including a clean one,
    /// where an empty labeled family is omitted entirely and an alert over it
    /// would be no-data rather than zero.
    #[test]
    fn the_undecoded_fraction_is_always_published() -> Result<(), TestError> {
        let clean = format_metrics(&PrometheusMetrics {
            capture_packets_total: 4_212,
            ..Default::default()
        });
        assert!(
            clean.contains("sipnab_capture_undecoded_fraction 0\n"),
            "a clean run must publish an explicit zero: {clean}"
        );
        assert!(
            !clean.contains("sipnab_capture_undecodable_frames_total{"),
            "a clean run has no reasons to name: {clean}"
        );

        let blind = format_metrics(&PrometheusMetrics {
            capture_packets_total: 49,
            capture_undecodable_total: 49,
            ..Default::default()
        });
        assert!(
            blind.contains("sipnab_capture_undecoded_fraction 1\n"),
            "a run that read nothing must publish 1: {blind}"
        );
        Ok(())
    }

    /// The fraction's exact arithmetic, including the no-packets case: zero
    /// captured means "nothing was observed to fail", never "everything did".
    #[test]
    fn the_undecoded_fraction_is_exact() -> Result<(), TestError> {
        let f = |captured, undecodable| {
            PrometheusMetrics {
                capture_packets_total: captured,
                capture_undecodable_total: undecodable,
                ..Default::default()
            }
            .undecoded_fraction()
        };
        assert_eq!(f(0, 0), 0.0, "no packets is not a failed read");
        assert_eq!(f(49, 49), 1.0);
        assert_eq!(f(100, 25), 0.25);
        assert_eq!(f(10_000, 0), 0.0);
        Ok(())
    }

    /// Frames whose reason the tally could not keep still appear in the
    /// family, so `sum()` over it equals the total. A breakdown that quietly
    /// failed to add up would be the same defect one layer down.
    #[test]
    #[serial_test::serial(undecodable_tally)]
    fn a_scrape_reports_reasons_the_tally_could_not_keep() -> Result<(), TestError> {
        crate::capture::reset_undecodable_frames();
        // More distinct link types than the tally holds slots for.
        let mut proc = crate::capture::PacketProcessor::new();
        let distinct = crate::capture::UNDECODABLE_REASON_SLOTS + 3;
        for i in 0..distinct {
            let data = vec![0u8; 64];
            let n = data.len();
            proc.process(&crate::capture::Packet::new(
                chrono::Utc::now(),
                data,
                n,
                n,
                None,
                600 + i as i32,
            ));
        }

        let m = PrometheusMetrics::for_scrape();
        assert_eq!(m.capture_undecodable_total, distinct as u64);
        assert_eq!(
            m.capture_undecodable_frames.get("reason_not_retained"),
            Some(&3),
            "the three frames beyond the slot cap must be named: {:?}",
            m.capture_undecodable_frames
        );
        assert_eq!(
            m.capture_undecodable_frames.values().sum::<u64>(),
            m.capture_undecodable_total,
            "the family must sum to the total"
        );
        crate::capture::reset_undecodable_frames();
        Ok(())
    }

    /// `for_scrape` must read the process tally. Building from `Default`
    /// would publish a literal 0 for a run that in fact decoded nothing —
    /// the exact defect that made `sipnab_capture_packets_total` unusable.
    #[test]
    #[serial_test::serial(undecodable_tally)]
    fn for_scrape_reads_the_process_tally() -> Result<(), TestError> {
        crate::capture::reset_undecodable_frames();
        let mut proc = crate::capture::PacketProcessor::new();
        for _ in 0..7 {
            let data = vec![0u8; 64];
            let n = data.len();
            proc.process(&crate::capture::Packet::new(
                chrono::Utc::now(),
                data,
                n,
                n,
                None,
                147,
            ));
        }
        let m = PrometheusMetrics::for_scrape();
        assert_eq!(m.capture_undecodable_total, 7);
        assert_eq!(
            m.capture_undecodable_frames
                .get("unsupported_link_type_147"),
            Some(&7),
            "the DLT number must reach the label: {:?}",
            m.capture_undecodable_frames
        );
        crate::capture::reset_undecodable_frames();
        Ok(())
    }

    /// The active-streams gauge carries its sample value.
    #[test]
    fn gauge_value_correct() -> Result<(), TestError> {
        let metrics = sample_metrics();
        let output = format_metrics(&metrics);

        assert!(output.contains("sipnab_rtp_streams_active 12"));
        Ok(())
    }

    /// PDD buckets count cumulatively up through `+Inf` == total count.
    #[test]
    fn histogram_buckets_are_cumulative() -> Result<(), TestError> {
        // 5 observations: 0.3, 0.8, 1.5, 2.5, 4.0
        let metrics = PrometheusMetrics {
            pdd_histogram: vec![0.3, 0.8, 1.5, 2.5, 4.0],
            ..Default::default()
        };
        let output = format_metrics(&metrics);

        // Buckets for PDD: 0.5, 1.0, 2.0, 3.0, 5.0, 10.0
        // le=0.5: 1 (0.3)
        assert!(output.contains(r#"sipnab_pdd_seconds_bucket{le="0.5"} 1"#));
        // le=1.0: 2 (0.3, 0.8) — cumulative!
        assert!(output.contains(r#"sipnab_pdd_seconds_bucket{le="1"} 2"#));
        // le=2.0: 3 (0.3, 0.8, 1.5)
        assert!(output.contains(r#"sipnab_pdd_seconds_bucket{le="2"} 3"#));
        // le=3.0: 4 (0.3, 0.8, 1.5, 2.5)
        assert!(output.contains(r#"sipnab_pdd_seconds_bucket{le="3"} 4"#));
        // le=5.0: 5 (all)
        assert!(output.contains(r#"sipnab_pdd_seconds_bucket{le="5"} 5"#));
        // +Inf: 5
        assert!(output.contains(r#"sipnab_pdd_seconds_bucket{le="+Inf"} 5"#));
        // count and sum
        assert!(output.contains("sipnab_pdd_seconds_count 5"));
        Ok(())
    }

    /// The `_sum` line equals the sum of all observations.
    #[test]
    fn histogram_sum_correct() -> Result<(), TestError> {
        let metrics = PrometheusMetrics {
            pdd_histogram: vec![1.0, 2.0, 3.0],
            ..Default::default()
        };
        let output = format_metrics(&metrics);

        // Sum should be 6.0
        assert!(output.contains("sipnab_pdd_seconds_sum 6"));
        Ok(())
    }

    /// Default metrics still emit scalar counters and zero-count
    /// histograms.
    #[test]
    fn empty_metrics_produce_valid_output() -> Result<(), TestError> {
        let metrics = PrometheusMetrics::default();
        let output = format_metrics(&metrics);

        // Should still produce histogram sections (with 0 counts)
        assert!(output.contains("sipnab_pdd_seconds_count 0"));
        assert!(output.contains("sipnab_mos_count 0"));
        assert!(output.contains("sipnab_capture_packets_total 0"));
        assert!(output.contains("sipnab_rtp_streams_active 0"));
        Ok(())
    }

    /// Label values render in sorted key order for deterministic output.
    #[test]
    fn labeled_counters_sorted_by_key() -> Result<(), TestError> {
        let mut metrics = PrometheusMetrics::default();
        metrics.dialogs_total.insert("zombie".to_string(), 1);
        metrics.dialogs_total.insert("active".to_string(), 2);
        metrics.dialogs_total.insert("completed".to_string(), 3);

        let output = format_metrics(&metrics);

        // Find positions of each label — they should be in sorted order
        let pos_active = output.find(r#"state="active""#).ok_or("active label")?;
        let pos_completed = output
            .find(r#"state="completed""#)
            .ok_or("completed label")?;
        let pos_zombie = output.find(r#"state="zombie""#).ok_or("zombie label")?;

        assert!(
            pos_active < pos_completed && pos_completed < pos_zombie,
            "Labels should be sorted: active({pos_active}) < completed({pos_completed}) < zombie({pos_zombie})"
        );
        Ok(())
    }

    /// The MOS histogram section is present with the sample count.
    #[test]
    fn mos_histogram_present() -> Result<(), TestError> {
        let metrics = sample_metrics();
        let output = format_metrics(&metrics);

        assert!(output.contains("# HELP sipnab_mos"));
        assert!(output.contains("# TYPE sipnab_mos histogram"));
        assert!(output.contains("sipnab_mos_count 10"));
        Ok(())
    }

    /// Jitter and loss histogram sections are present with sample counts.
    #[test]
    fn jitter_and_loss_histograms_present() -> Result<(), TestError> {
        let metrics = sample_metrics();
        let output = format_metrics(&metrics);

        assert!(output.contains("# HELP sipnab_jitter_ms"));
        assert!(output.contains("sipnab_jitter_ms_count 8"));
        assert!(output.contains("# HELP sipnab_loss_percent"));
        assert!(output.contains("sipnab_loss_percent_count 8"));
        Ok(())
    }

    /// Security-alert and diagnosis counters carry their typed labels.
    #[test]
    fn diagnosis_and_security_counters() -> Result<(), TestError> {
        let metrics = sample_metrics();
        let output = format_metrics(&metrics);

        assert!(output.contains(r#"sipnab_security_alerts_total{type="reg_flood"} 3"#));
        assert!(output.contains(r#"sipnab_diagnosis_total{type="one_way_audio"} 4"#));
        Ok(())
    }

    /// Empty labeled-counter families emit no HELP/TYPE lines at all.
    #[test]
    fn empty_counter_maps_omitted() -> Result<(), TestError> {
        let metrics = PrometheusMetrics::default();
        let output = format_metrics(&metrics);

        // Empty HashMap counters should not produce HELP/TYPE lines
        assert!(!output.contains("# HELP sipnab_dialogs_total"));
        assert!(!output.contains("# HELP sipnab_security_alerts_total"));
        Ok(())
    }

    // ── capture quality ──────────────────────────────────────────────

    /// The three capture-quality counters are emitted under three distinct
    /// names carrying three distinct values.
    ///
    /// The point of the test is the separation. Kernel drops are fixed by a
    /// bigger `-B`, interface drops are not fixable that way at all, and an
    /// invalid timestamp loses no packet — it invalidates the timing. A
    /// collapsed total would read as one problem with one remedy.
    #[test]
    fn capture_quality_counters_stay_separately_named() -> Result<(), TestError> {
        let metrics = PrometheusMetrics {
            capture_quality: CaptureQuality {
                kernel_dropped_packets: 11,
                interface_dropped_packets: 22,
                unwritten_packets: 23,
                invalid_timestamps: 33,
                undecodable_frames: 0,
                snapped_frames: 44,
                incomplete_ip_datagrams: 99,
                undecrypted_tls_records: 98,
                unanswered_nat_requests: 55,
                lapsed_turn_allocations: 66,
                lapsed_turn_allocation_streams: 77,
                ice_role_conflicts: 88,
            },
            ..Default::default()
        };
        let output = format_metrics(&metrics);

        assert!(output.contains("# TYPE sipnab_capture_kernel_dropped_packets_total counter"));
        assert!(output.contains("sipnab_capture_kernel_dropped_packets_total 11"));
        assert!(output.contains("# TYPE sipnab_capture_interface_dropped_packets_total counter"));
        assert!(output.contains("sipnab_capture_interface_dropped_packets_total 22"));
        assert!(
            output.contains("# TYPE sipnab_capture_unwritten_packets_total counter"),
            "packets lost behind libpcap are a counter of their own: {output}"
        );
        assert!(
            output.contains("sipnab_capture_unwritten_packets_total 23"),
            "with their own value: {output}"
        );
        assert!(output.contains("# TYPE sipnab_capture_invalid_timestamps_total counter"));
        assert!(output.contains("sipnab_capture_invalid_timestamps_total 33"));
        assert!(
            output.contains("# TYPE sipnab_capture_incomplete_ip_datagrams_total counter"),
            "the incomplete-datagram count is a counter of its own: {output}"
        );
        assert!(
            output.contains("sipnab_capture_incomplete_ip_datagrams_total 99"),
            "the incomplete-datagram count is exported (issue #926): {output}"
        );
        assert!(
            output.contains("sipnab_capture_undecrypted_tls_records 98"),
            "the records no key opened are exported: {output}"
        );
        Ok(())
    }

    /// `CaptureQuality::current` reads the reassembler's process-wide count,
    /// so /metrics, capture_status and the API all see the same number.
    #[test]
    #[serial_test::serial(undecodable_tally)]
    fn current_capture_quality_reads_the_incomplete_datagram_count() -> Result<(), TestError> {
        let mut r = crate::capture::reassembly::FragmentReassembler::new();
        let first = crate::capture::parse::ParsedPacket {
            frame_bytes: None,
            frame: None,
            timestamp: chrono::Utc::now(),
            src_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 20)),
            dst_addr: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10)),
            src_port: 0,
            dst_port: 0,
            transport: crate::capture::parse::TransportProto::Udp,
            payload: bytes::Bytes::from_static(&[b'A'; 64]),
            ip_id: Some(926),
            tcp_seq: None,
            tcp_flags: None,
            fragment_offset: Some(0),
            more_fragments: true,
            ip_protocol: 17,
            dscp: None,
            input_origin: crate::capture::parse::InputOrigin::Wire,
            hep: None,
        };
        assert!(r.insert(&first).is_none(), "one fragment does not complete");
        r.finish();
        let q = CaptureQuality::current();
        assert!(
            q.incomplete_ip_datagrams >= 1,
            "current() must carry the count the reassembler moved: {}",
            q.incomplete_ip_datagrams
        );
        assert_eq!(
            q.incomplete_ip_datagrams,
            crate::capture::reassembly::incomplete_ip_datagrams(),
            "one reading, one number"
        );
        Ok(())
    }

    /// A clean capture publishes all four series at zero rather than
    /// omitting them: a rule over an absent series is no-data, not "fine".
    #[test]
    fn capture_quality_is_published_even_when_clean() -> Result<(), TestError> {
        let output = format_metrics(&PrometheusMetrics::default());

        assert!(output.contains("sipnab_capture_kernel_dropped_packets_total 0"));
        assert!(output.contains("sipnab_capture_interface_dropped_packets_total 0"));
        assert!(output.contains("sipnab_capture_invalid_timestamps_total 0"));
        assert!(output.contains("# TYPE sipnab_capture_quality_degraded gauge"));
        assert!(output.contains("sipnab_capture_quality_degraded 0"));
        Ok(())
    }

    /// Any one of the three counters moving raises the degraded gauge.
    #[test]
    fn any_single_counter_raises_the_degraded_gauge() -> Result<(), TestError> {
        for quality in [
            CaptureQuality {
                kernel_dropped_packets: 1,
                ..Default::default()
            },
            CaptureQuality {
                interface_dropped_packets: 1,
                ..Default::default()
            },
            CaptureQuality {
                invalid_timestamps: 1,
                ..Default::default()
            },
        ] {
            assert!(quality.degraded(), "{quality:?} must read as degraded");
            let output = format_metrics(&PrometheusMetrics {
                capture_quality: quality,
                ..Default::default()
            });
            assert!(
                output.contains("sipnab_capture_quality_degraded 1"),
                "{quality:?} did not raise the gauge"
            );
        }
        Ok(())
    }

    /// A capture with nothing wrong observed is not degraded.
    #[test]
    fn a_clean_capture_is_not_degraded() -> Result<(), TestError> {
        assert!(!CaptureQuality::default().degraded());
        Ok(())
    }

    /// `for_scrape` loads the capture-quality block from the process
    /// counters, so a collector that builds from it cannot publish a
    /// hard-coded zero over a lossy run.
    ///
    /// The state is ESTABLISHED here rather than read. This used to compare
    /// `m.capture_quality` against a second, live `CaptureQuality::current()`,
    /// which is not a test of anything: the two reads straddle the counters,
    /// so any test that moved them in between failed this one, and a
    /// `for_scrape` that had genuinely stopped reading the process counters
    /// would still pass whenever nothing moved. Three frames driven through
    /// the real swallow site give a value only this test knows, and
    /// `Default::default()` cannot produce it.
    #[test]
    #[serial_test::serial(undecodable_tally)]
    fn for_scrape_loads_capture_quality() -> Result<(), TestError> {
        crate::capture::reset_undecodable_frames();
        let mut proc = crate::capture::PacketProcessor::new();
        for _ in 0..3 {
            let data = vec![0u8; 64];
            let n = data.len();
            proc.process(&crate::capture::Packet::new(
                chrono::Utc::now(),
                data,
                n,
                n,
                None,
                147,
            ));
        }

        let m = PrometheusMetrics::for_scrape();
        assert_eq!(
            m.capture_quality.undecodable_frames, 3,
            "for_scrape must carry the process counters into the \
             capture-quality block, not a default: {:?}",
            m.capture_quality
        );
        assert_ne!(
            m.capture_quality,
            CaptureQuality::default(),
            "a hard-coded zero block over a run that decoded nothing is the \
             whole defect this gates"
        );
        crate::capture::reset_undecodable_frames();
        Ok(())
    }

    /// Each rule's spool has a series for what waits and what was refused, and
    /// a run without a spool has none.
    #[cfg(feature = "vcon")]
    #[test]
    fn vcon_spools_are_counted_by_rule() {
        let none = format_metrics(&PrometheusMetrics::default());
        assert!(!none.contains("sipnab_vcon_"), "{none}");
        let out = format_metrics(&PrometheusMetrics {
            vcon_spools: vec![crate::app::vcon_spool::SpoolCounts {
                rule: "all-\"calls\"".to_owned(),
                waiting: 2,
                failed: 13,
            }],
            ..PrometheusMetrics::default()
        });
        for line in [
            "sipnab_vcon_spool_waiting_containers{rule=\"all-\\\"calls\\\"\"} 2",
            "sipnab_vcon_spool_failed_containers{rule=\"all-\\\"calls\\\"\"} 13",
            "# TYPE sipnab_vcon_versions_withheld_total counter",
            "# TYPE sipnab_vcon_versions_unchanged_total counter",
        ] {
            assert!(out.contains(line), "{line} is not in: {out}");
        }
    }
}
