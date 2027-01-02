// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! What a run has counted since it began: the source of every counter and
//! histogram that `/metrics` publishes about calls and streams.
//!
//! The dialog store and the stream store each hold one of these beside what
//! they track. A count is added when something happens and never taken back,
//! so it stays when the call it came from changes state or leaves memory.
//! Counting the calls in memory at each scrape instead makes a counter fall,
//! and Prometheus reads any fall as a restart: it adds the whole new value, and
//! `rate()` reports traffic that never was.
//!
//! Two kinds of event are counted at different moments:
//!
//! * A message, a state a dialog reaches and a first ringing are counted as
//!   the message arrives ([`DialogCounts`]).
//! * The quality of a stream and the media findings of a call are known only
//!   once it is over. [`sweep`] looks for the ones that ended since it last
//!   looked and counts each of them once. A stream that leaves memory first is
//!   counted as it leaves.
//!
//! A `--cores` run serves no scrape, so the merge of its workers' stores does
//! not merge these.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::RwLock;

use crate::rtp::diagnosis::MediaDiagnosis;
use crate::rtp::stream_store::StreamStore;
use crate::sip::dialog::{DialogState, SipDialog};
use crate::sip::dialog_store::DialogStore;
use crate::sip::method::SipMethod;

/// Sweeps without a packet after which a stream is over: 30 seconds at one
/// sweep every 5 seconds, the window
/// [`RtpStream::is_active_at`](crate::rtp::stream::RtpStream::is_active_at)
/// uses.
///
/// Counted in sweeps rather than read off the packets' times: a HEP sender
/// stamps packets with its own clock, and one that runs a minute late would
/// make every stream of its look over while it is running.
pub(crate) const QUIET_SWEEPS: u8 = 6;

/// Sweeps without a message after which a call with no `BYE`, and no stream
/// still running, is over: 5 minutes.
pub(crate) const ABANDONED_SWEEPS: u8 = 60;

/// The most non-standard methods counted under their own name; the messages
/// of any further one count as [`OTHER_METHOD`]. The names come from the
/// network, and a count is kept for the life of the process.
pub const MAX_CUSTOM_METHODS: usize = 64;

/// The name the messages of methods past [`MAX_CUSTOM_METHODS`] count under.
pub const OTHER_METHOD: &str = "other";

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

/// A histogram as counts per bucket, which takes the same memory however many
/// values it has observed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Histogram {
    /// The upper boundary of each bucket, rising.
    bounds: Vec<f64>,
    /// How many values fell above the boundary before and at or below this
    /// one. A value above the last boundary is in `count` alone.
    counts: Vec<u64>,
    /// How many values were observed.
    count: u64,
    /// Their sum.
    sum: f64,
}

impl Histogram {
    /// An empty histogram with these bucket boundaries.
    #[must_use]
    pub fn new(bounds: Vec<f64>) -> Self {
        Self {
            counts: vec![0; bounds.len()],
            bounds,
            count: 0,
            sum: 0.0,
        }
    }

    /// Count one value. A value that is not a number is not counted.
    pub fn observe(&mut self, value: f64) {
        if !value.is_finite() {
            return;
        }
        let bucket = self.bounds.partition_point(|le| *le < value);
        if let Some(n) = self.counts.get_mut(bucket) {
            *n += 1;
        }
        self.count += 1;
        self.sum += value;
    }

    /// Each boundary with the number of values at or below it.
    pub fn cumulative(&self) -> impl Iterator<Item = (f64, u64)> + '_ {
        self.bounds
            .iter()
            .zip(&self.counts)
            .scan(0u64, |below, (le, n)| {
                *below += n;
                Some((*le, *below))
            })
    }

    /// How many values were observed.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The sum of the values observed.
    #[must_use]
    pub fn sum(&self) -> f64 {
        self.sum
    }
}

/// The place of a method sipnab knows by name among [`METHODS`], or `None`
/// for any other.
fn method_index(method: &SipMethod) -> Option<usize> {
    Some(match method {
        SipMethod::Invite => 0,
        SipMethod::Ack => 1,
        SipMethod::Bye => 2,
        SipMethod::Cancel => 3,
        SipMethod::Register => 4,
        SipMethod::Options => 5,
        SipMethod::Prack => 6,
        SipMethod::Subscribe => 7,
        SipMethod::Notify => 8,
        SipMethod::Publish => 9,
        SipMethod::Info => 10,
        SipMethod::Refer => 11,
        SipMethod::Message => 12,
        SipMethod::Update => 13,
        SipMethod::Custom(_) => return None,
    })
}

/// The methods [`method_index`] has a place for, in that order.
const METHODS: [SipMethod; 14] = [
    SipMethod::Invite,
    SipMethod::Ack,
    SipMethod::Bye,
    SipMethod::Cancel,
    SipMethod::Register,
    SipMethod::Options,
    SipMethod::Prack,
    SipMethod::Subscribe,
    SipMethod::Notify,
    SipMethod::Publish,
    SipMethod::Info,
    SipMethod::Refer,
    SipMethod::Message,
    SipMethod::Update,
];

/// What a dialog was before a message, for [`DialogCounts::advanced`].
#[derive(Debug)]
pub(crate) struct Before {
    /// Its state.
    state: DialogState,
    /// Whether it had rung.
    rang: bool,
}

impl Before {
    /// Read `dialog` before the message is applied to it.
    pub(crate) fn of(dialog: &SipDialog) -> Self {
        Self {
            state: dialog.state().clone(),
            rang: dialog.timing.pdd_ms().is_some(),
        }
    }
}

/// What the dialog store has counted since the process started.
#[derive(Debug, Default)]
pub struct DialogCounts {
    /// Times a dialog reached each state, by the state's place in
    /// [`DialogState::ALL`].
    reached: [u64; DialogState::ALL.len()],
    /// Messages by the method that opened their dialog, for [`METHODS`].
    messages: [u64; METHODS.len()],
    /// The same for every other method.
    custom_messages: BTreeMap<String, u64>,
    /// Responses by class, `1xx` first.
    responses: [u64; 6],
    /// Seconds from the `INVITE` to the first ringing, once per dialog.
    /// `None` until the first.
    post_dial_delay: Option<Histogram>,
    /// Media findings of the calls that are over, by name.
    findings: BTreeMap<&'static str, u64>,
}

impl DialogCounts {
    /// A message opened `dialog`.
    pub(crate) fn opened(&mut self, dialog: &SipDialog, status_code: Option<u16>) {
        self.message(&dialog.method, status_code);
        self.reach(dialog.state());
        self.ring(dialog);
    }

    /// A message reached `dialog`, which was `before` until then.
    pub(crate) fn advanced(
        &mut self,
        before: &Before,
        dialog: &SipDialog,
        status_code: Option<u16>,
    ) {
        self.message(&dialog.method, status_code);
        if *dialog.state() != before.state {
            self.reach(dialog.state());
        }
        if !before.rang {
            self.ring(dialog);
        }
    }

    /// Count one message of a dialog that `method` opened.
    fn message(&mut self, method: &SipMethod, status_code: Option<u16>) {
        match method_index(method) {
            Some(i) => self.messages[i] += 1,
            None => self.custom_message(method.as_str()),
        }
        if let Some(n) = status_code
            .and_then(|code| usize::from(code / 100).checked_sub(1))
            .and_then(|class| self.responses.get_mut(class))
        {
            *n += 1;
        }
    }

    /// Count one message under a method sipnab has no name for.
    fn custom_message(&mut self, method: &str) {
        if let Some(n) = self.custom_messages.get_mut(method) {
            *n += 1;
            return;
        }
        let name = if self.custom_messages.len() < MAX_CUSTOM_METHODS {
            method
        } else {
            OTHER_METHOD
        };
        *self.custom_messages.entry(name.to_string()).or_insert(0) += 1;
    }

    /// Count that a dialog reached `state`.
    fn reach(&mut self, state: &DialogState) {
        if let Some(i) = DialogState::ALL.iter().position(|s| s == state) {
            self.reached[i] += 1;
        }
    }

    /// Count the post-dial delay of `dialog`, if it has rung.
    fn ring(&mut self, dialog: &SipDialog) {
        if let Some(ms) = dialog.timing.pdd_ms() {
            self.post_dial_delay
                .get_or_insert_with(|| Histogram::new(configured_buckets().pdd_seconds))
                .observe(ms as f64 / 1000.0);
        }
    }

    /// Count what `diagnosis` found in a call that is over.
    pub(crate) fn findings_of(&mut self, diagnosis: &MediaDiagnosis) {
        for finding in findings(diagnosis) {
            *self.findings.entry(finding).or_insert(0) += 1;
        }
    }

    /// Times a dialog reached each state.
    pub fn reached(&self) -> impl Iterator<Item = (&'static DialogState, u64)> + '_ {
        DialogState::ALL.iter().zip(self.reached)
    }

    /// Messages by the method that opened their dialog, for the methods that
    /// have any.
    pub fn messages(&self) -> impl Iterator<Item = (&str, u64)> + '_ {
        METHODS
            .iter()
            .map(SipMethod::as_str)
            .zip(self.messages)
            .filter(|(_, n)| *n > 0)
            .chain(self.custom_messages.iter().map(|(m, n)| (m.as_str(), *n)))
    }

    /// Responses by class, `1xx` first.
    #[must_use]
    pub fn responses(&self) -> [u64; 6] {
        self.responses
    }

    /// The post-dial delays, or `None` when no call has rung.
    #[must_use]
    pub fn post_dial_delay(&self) -> Option<&Histogram> {
        self.post_dial_delay.as_ref()
    }

    /// Media findings of the calls that are over, by name.
    pub fn findings(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
        self.findings.iter().map(|(name, n)| (*name, *n))
    }
}

/// The names `sipnab_diagnosis_total{type}` counts `diagnosis` under. A call
/// with two findings counts under both.
fn findings(diagnosis: &MediaDiagnosis) -> impl Iterator<Item = &'static str> {
    // Destructured rather than field-tested so that adding a flag to
    // `MediaDiagnosis` without deciding whether it is counted here fails
    // to compile, instead of quietly never appearing in the metric.
    let MediaDiagnosis {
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
        // Counted through `amplitude` rather than as a flag: absent means the
        // run kept no audio, and a series that treated "not measured" as "not
        // found" would publish a healthy fleet made entirely of calls nobody
        // decoded.
        amplitude,
    } = diagnosis;
    let (dead_air, clipping) = amplitude
        .as_ref()
        .map_or((false, false), |a| (a.dead_air, a.clipping));
    [
        (*one_way_audio, "one_way_audio"),
        (*nat_mismatch, "nat_mismatch"),
        (*no_media, "no_media"),
        // Counted, not merely hinted: a fleet advertising private media
        // addresses is a misconfiguration with a shape, and one call
        // showing it is far less interesting than the rate.
        (*private_media_address, "private_media_address"),
        (dead_air, "dead_air"),
        (clipping, "clipping"),
        // The escalation, as its own series rather than as a second metric
        // name: `private_media_address` says an unroutable `c=` line was
        // offered where it cannot work, and this subset says STUN is on record
        // proving nothing rewrote it. The ratio between the two is how much of
        // the fleet's warning is confirmed.
        (
            stun_sdp_mismatch.is_some(),
            "private_media_address_confirmed",
        ),
    ]
    .into_iter()
    .filter_map(|(raised, name)| raised.then_some(name))
}

/// What a stream measured, for [`StreamCounts::ended`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct StreamQuality {
    /// Its MOS.
    pub(crate) mos: f64,
    /// Its jitter, in milliseconds.
    pub(crate) jitter_ms: f64,
    /// The share of its packets that were lost, in percent; `None` when it
    /// has none to take a share of.
    pub(crate) loss_percent: Option<f64>,
}

/// What the stream store has counted since the process started.
#[derive(Debug, Default)]
pub struct StreamCounts {
    /// Streams a call claimed, each once.
    pub(crate) claimed: u64,
    /// Streams that were over before any call claimed them.
    pub(crate) unclaimed: u64,
    /// The quality of the streams that are over: MOS, jitter and loss.
    /// `None` until the first.
    quality: Option<[Histogram; 3]>,
}

impl StreamCounts {
    /// Count the quality of a stream that is over.
    pub(crate) fn ended(&mut self, stream: StreamQuality) {
        let [mos, jitter, loss] = self.quality.get_or_insert_with(|| {
            let HistogramBuckets {
                mos,
                jitter_ms,
                loss_percent,
                ..
            } = configured_buckets();
            [mos, jitter_ms, loss_percent].map(Histogram::new)
        });
        mos.observe(stream.mos);
        jitter.observe(stream.jitter_ms);
        if let Some(percent) = stream.loss_percent {
            loss.observe(percent);
        }
    }

    /// Streams a call claimed since the process started.
    #[must_use]
    pub fn claimed(&self) -> u64 {
        self.claimed
    }

    /// Streams that were over before any call claimed them.
    #[must_use]
    pub fn unclaimed(&self) -> u64 {
        self.unclaimed
    }

    /// MOS, jitter (ms) and loss (%) of the streams that are over, or `None`
    /// when none is.
    #[must_use]
    pub fn quality(&self) -> Option<&[Histogram; 3]> {
        self.quality.as_ref()
    }
}

/// What the sweeps know of one dialog or stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Watched {
    /// How far it had come at the last sweep: a stream's packets, a dialog's
    /// change number.
    seen: u64,
    /// Sweeps in a row that found it no further.
    quiet: u8,
    /// Whether it was counted as over.
    pub(crate) ended: bool,
    /// Whether a stream was counted as claimed by a call.
    pub(crate) claimed: bool,
}

impl Watched {
    /// Look at it at `look`, `at` being how far it has come. Returns how many
    /// sweeps it has been quiet for; at the end of the input, as many as can
    /// be counted.
    pub(crate) fn look(&mut self, look: Look, at: u64) -> u8 {
        if look == Look::End {
            return u8::MAX;
        }
        if self.seen == at {
            self.quiet = self.quiet.saturating_add(1);
        } else {
            self.seen = at;
            self.quiet = 0;
        }
        self.quiet
    }
}

/// Why the stores are looked at for calls and streams that are over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// The sweep that comes every 5 seconds: what has been quiet long enough
    /// is over.
    Sweep,
    /// The input has ended or is being replaced: everything is over.
    End,
}

/// Count the calls and streams that are over and were not counted yet.
///
/// The calls first: their findings are read from their streams.
pub fn count_ended(dialogs: &mut DialogStore, streams: &mut StreamStore, look: Look) {
    dialogs.count_ended(streams, look);
    streams.count_ended(look);
}

/// Whether anything in this process answers a scrape.
static SCRAPED: AtomicBool = AtomicBool::new(false);

/// Say that this process answers scrapes, before the capture begins. Without
/// it [`sweep`] does nothing, so a run without `/metrics` does not pay for it.
pub fn serve_scrapes() {
    SCRAPED.store(true, Ordering::Relaxed);
}

/// [`count_ended`] over the shared stores, in a process that answers scrapes.
///
/// # Side effects
///
/// Takes both write locks, dialogs first as everywhere.
pub fn sweep(dialogs: &RwLock<DialogStore>, streams: &RwLock<StreamStore>, look: Look) {
    if SCRAPED.load(Ordering::Relaxed) {
        count_ended(&mut dialogs.write(), &mut streams.write(), look);
    }
}

/// Tests for the histogram, the method names and the watch on quiet calls.
#[cfg(test)]
mod tests {
    use super::*;

    /// A value equal to a boundary is in that boundary's bucket, one past the
    /// last boundary is in the count alone, and one that is not a number is
    /// nowhere.
    #[test]
    fn a_histogram_puts_each_value_in_its_bucket() {
        let mut h = Histogram::new(vec![1.0, 2.0]);
        for v in [0.5, 1.0, 1.5, 9.0, f64::NAN] {
            h.observe(v);
        }
        assert_eq!(
            h.cumulative().collect::<Vec<_>>(),
            [(1.0, 2), (2.0, 3)],
            "1.0 is at its boundary, and 9.0 is past the last one"
        );
        assert_eq!(h.count(), 4, "9.0 counts, and NaN does not");
        assert!(
            (h.sum() - 12.0).abs() < f64::EPSILON,
            "0.5 + 1.0 + 1.5 + 9.0, and not {}",
            h.sum()
        );
    }

    /// Each method sipnab knows has the place of its own name.
    #[test]
    fn each_known_method_has_its_own_place() {
        for (i, method) in METHODS.iter().enumerate() {
            assert_eq!(method_index(method), Some(i), "{}", method.as_str());
        }
    }

    /// Method names from the network take a bounded number of series.
    #[test]
    fn methods_past_the_limit_count_together() {
        let mut counts = DialogCounts::default();
        for i in 0..MAX_CUSTOM_METHODS + 10 {
            counts.message(&SipMethod::parse(&format!("XMETHOD{i}")), None);
        }
        let rows: Vec<_> = counts.messages().collect();
        assert_eq!(
            rows.len(),
            MAX_CUSTOM_METHODS + 1,
            "the named ones and one for the rest: {rows:?}"
        );
        assert!(rows.contains(&(OTHER_METHOD, 10)), "{rows:?}");
    }

    /// Something that moves between two sweeps starts its quiet time again.
    #[test]
    fn a_movement_starts_the_quiet_time_again() {
        let mut w = Watched::default();
        assert_eq!(w.look(Look::Sweep, 5), 0, "the first sweep sees it move");
        assert_eq!(w.look(Look::Sweep, 5), 1, "one sweep without a movement");
        assert_eq!(w.look(Look::Sweep, 6), 0, "it moved again");
        assert_eq!(w.look(Look::End, 6), u8::MAX, "the end is past any limit");
    }
}
