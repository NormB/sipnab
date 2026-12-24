// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Rollups: what a fleet member counts of its ended calls, each interval.
//!
//! Every `[fleet] rollup_secs` a member ([`super::fleet_member`]) sends one
//! rollup to its center: for each bucket of next hop, `To` domain, response
//! class and codec, how many calls ended, how many were answered, how long
//! they lasted, their setup times and MOS as histograms, their
//! retransmissions and RTP loss, and the findings they raised by rule id.
//! The center files the rollups ([`super::fleet_history`]) and answers
//! `GET /v1/fleet/traffic` and `GET /v1/fleet/alerts` from them.
//!
//! # Mergeable
//!
//! Every field of a bucket is a count, a sum or a histogram over fixed
//! bins, so two buckets merge by adding ([`Counts::add`]): the totals of a
//! window are the same whichever way its rollups are grouped, and a
//! percentile of the merged histogram is the percentile of every call in
//! it, to the width of a bin.
//!
//! # What is here
//!
//! The rules, each a function of its arguments: what one call adds
//! ([`CallSample`]), the member's interval ([`Roller`]), the line the center
//! reads ([`rollup_line`]), the checks the center makes ([`Rollup::check`]),
//! the traffic answer ([`Traffic`]) and the alert rules ([`alerts`]).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// The value of `kind` in a rollup.
pub const KIND_ROLLUP: &str = "rollup";

/// The default seconds of one rollup interval.
pub const DEFAULT_ROLLUP_SECS: u64 = 60;

/// The longest `[fleet] rollup_secs`.
pub const MAX_ROLLUP_SECS: u64 = 3600;

/// The most buckets one rollup holds besides [`OTHER`]: the calls of every
/// further bucket are counted in [`OTHER`].
pub const MAX_BUCKETS: usize = 100;

/// The bucket value that holds the calls past [`MAX_BUCKETS`], in every
/// dimension.
pub const OTHER: &str = "(other)";

/// The value of a dimension a call does not carry.
pub const NONE: &str = "(none)";

/// The most bytes of one dimension's value: a longer one is cut.
pub const MAX_VALUE_BYTES: usize = 128;

/// The most finding ids one bucket holds.
pub const MAX_FINDINGS: usize = 32;

/// The upper bounds of the setup-time bins, in milliseconds. A setup time
/// falls in the first bin whose bound it does not pass; one past the last
/// bound falls in the overflow bin, [`SETUP_BINS`] minus one.
pub const SETUP_BOUNDS_MS: [u64; 12] = [
    100, 200, 300, 500, 750, 1000, 1500, 2000, 3000, 5000, 10_000, 30_000,
];

/// The setup-time bins: one per bound and the overflow bin.
pub const SETUP_BINS: usize = SETUP_BOUNDS_MS.len() + 1;

/// The MOS bins: 1.0 to 5.0 by tenths, bin `i` holding MOS `1.0 + i / 10`.
pub const MOS_BINS: usize = 41;

/// The fewest calls a member's recent window needs before its ASR or MOS
/// is compared with its baseline.
pub const MIN_RECENT_CALLS: u64 = 20;

/// The fewest calls a member's baseline needs before it is compared with.
pub const MIN_BASELINE_CALLS: u64 = 100;

/// How far a member's recent ASR may fall below its baseline's, as a
/// fraction of calls, before `asr_drop` fires.
pub const ASR_DROP: f64 = 0.10;

/// How far a member's recent median MOS may fall below its baseline's
/// before `mos_drop` fires.
pub const MOS_DROP: f64 = 0.3;

/// How many times its baseline's rate of capture drops a member's recent
/// rate must reach before `drops_rising` fires.
pub const DROPS_FACTOR: f64 = 2.0;

/// The fewest capture drops in a member's recent window before
/// `drops_rising` fires.
pub const MIN_RECENT_DROPS: u64 = 100;

/// The dimensions a rollup bucket is keyed by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BucketKey {
    /// The address the call's `INVITE` was sent to.
    pub next_hop: String,
    /// The host of the call's `To` URI.
    pub to_domain: String,
    /// The class of the final response: `2xx` to `6xx`, or `(none)`.
    pub response_class: String,
    /// The codec of the call's first RTP stream, or `(none)`.
    pub codec: String,
}

impl BucketKey {
    /// The key every call past [`MAX_BUCKETS`] is counted under.
    #[must_use]
    pub fn other() -> Self {
        Self {
            next_hop: OTHER.to_string(),
            to_domain: OTHER.to_string(),
            response_class: OTHER.to_string(),
            codec: OTHER.to_string(),
        }
    }

    /// The four values, in the order of [`Dim`]'s bucket dimensions.
    fn values(&self) -> [&str; 4] {
        [
            &self.next_hop,
            &self.to_domain,
            &self.response_class,
            &self.codec,
        ]
    }
}

/// What the calls of one bucket add up to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    /// Calls that ended.
    pub calls: u64,
    /// Calls answered `2xx`.
    pub answered: u64,
    /// Calls the network completed: answered, or ended by the user (busy,
    /// no answer, declined, canceled).
    pub ner_ok: u64,
    /// The answered calls' time from the answer to the last message, in
    /// milliseconds, summed.
    pub answered_ms: u64,
    /// The answered calls' setup times (`INVITE` to `2xx`), by bin of
    /// [`SETUP_BOUNDS_MS`], as `[bin, count]` pairs; bins with no call are
    /// absent.
    #[serde(default, with = "bins")]
    pub setup_ms: BTreeMap<u8, u64>,
    /// The calls' lowest stream MOS, by bin of [`MOS_BINS`], as
    /// `[bin, count]` pairs; a call with no scored stream is in none.
    #[serde(default, with = "bins")]
    pub mos: BTreeMap<u8, u64>,
    /// SIP retransmissions.
    pub retransmits: u64,
    /// RTP packets received.
    pub packets: u64,
    /// RTP packets lost.
    pub lost: u64,
    /// Calls by finding id.
    #[serde(default)]
    pub findings: BTreeMap<String, u64>,
}

impl Counts {
    /// Add `other` to these counts.
    pub fn add(&mut self, other: &Self) {
        self.calls = self.calls.saturating_add(other.calls);
        self.answered = self.answered.saturating_add(other.answered);
        self.ner_ok = self.ner_ok.saturating_add(other.ner_ok);
        self.answered_ms = self.answered_ms.saturating_add(other.answered_ms);
        add_bins(&mut self.setup_ms, &other.setup_ms);
        add_bins(&mut self.mos, &other.mos);
        self.retransmits = self.retransmits.saturating_add(other.retransmits);
        self.packets = self.packets.saturating_add(other.packets);
        self.lost = self.lost.saturating_add(other.lost);
        for (id, n) in &other.findings {
            let held = self.findings.entry(id.clone()).or_insert(0);
            *held = held.saturating_add(*n);
        }
    }

    /// Add one call.
    pub fn add_call(&mut self, call: &CallSample) {
        self.calls = self.calls.saturating_add(1);
        if call.answered {
            self.answered = self.answered.saturating_add(1);
            self.answered_ms = self.answered_ms.saturating_add(call.answered_ms);
        }
        if call.ner_ok {
            self.ner_ok = self.ner_ok.saturating_add(1);
        }
        if let Some(ms) = call.setup_ms {
            bump(&mut self.setup_ms, setup_bin(ms));
        }
        if let Some(mos) = call.mos {
            bump(&mut self.mos, mos_bin(mos));
        }
        self.retransmits = self.retransmits.saturating_add(call.retransmits);
        self.packets = self.packets.saturating_add(call.packets);
        self.lost = self.lost.saturating_add(call.lost);
        for id in &call.findings {
            let held = self.findings.entry((*id).to_string()).or_insert(0);
            *held = held.saturating_add(1);
        }
    }

    /// Why these counts cannot be what a member counted, if they cannot.
    ///
    /// # Errors
    ///
    /// More answered or completed calls than calls, an answered call that
    /// is not completed, more setup times than answered calls or MOS values
    /// than calls, a bin past its histogram, or a finding id that is not 1
    /// to 64 letters, digits, `.`, `_` or `-`, or more than
    /// [`MAX_FINDINGS`] of them.
    pub fn check(&self) -> Result<(), String> {
        if self.answered > self.ner_ok || self.ner_ok > self.calls {
            return Err(format!(
                "answered {} <= ner_ok {} <= calls {} does not hold",
                self.answered, self.ner_ok, self.calls
            ));
        }
        check_bins("setup_ms", &self.setup_ms, SETUP_BINS, self.answered)?;
        check_bins("mos", &self.mos, MOS_BINS, self.calls)?;
        if self.findings.len() > MAX_FINDINGS {
            return Err(format!("more than {MAX_FINDINGS} finding ids"));
        }
        if let Some(id) = self
            .findings
            .keys()
            .find(|id| !super::fleet_center::is_valid_id(id))
        {
            return Err(format!(
                "finding id {:?} is not 1 to 64 letters, digits, '.', '_' or '-'",
                cut(id)
            ));
        }
        Ok(())
    }

    /// The counts as an answer shows them: the counts, and the rates and
    /// percentiles they give. A rate of no call is `null`.
    #[must_use]
    pub fn view(&self) -> serde_json::Value {
        let ratio = |n: u64, d: u64| (d > 0).then(|| round3(n as f64 / d as f64));
        let total = self.packets.saturating_add(self.lost);
        serde_json::json!({
            "calls": self.calls,
            "answered": self.answered,
            "asr": ratio(self.answered, self.calls),
            "ner": ratio(self.ner_ok, self.calls),
            "acd_secs": ratio(self.answered_ms, self.answered.saturating_mul(1000)),
            "setup_ms": {
                "p50": setup_quantile(&self.setup_ms, 0.50),
                "p95": setup_quantile(&self.setup_ms, 0.95),
                "over_max": self.setup_ms.get(&overflow_bin()).copied().unwrap_or(0),
            },
            "mos": {
                "p50": mos_quantile(&self.mos, 0.50),
                "p05": mos_quantile(&self.mos, 0.05),
                "scored": self.mos.values().sum::<u64>(),
            },
            "retransmits": self.retransmits,
            "loss_pct": ratio(self.lost.saturating_mul(100), total),
            "findings": self.findings,
        })
    }

    /// The share of calls answered, when there was a call.
    #[must_use]
    pub fn asr(&self) -> Option<f64> {
        (self.calls > 0).then(|| self.answered as f64 / self.calls as f64)
    }
}

/// A histogram on the wire: `[bin, count]` pairs in bin order. A bin given
/// twice is refused, so the counts a member sent are the counts read.
mod bins {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serializer};

    /// `bins` as pairs.
    pub fn serialize<S: Serializer>(bins: &BTreeMap<u8, u64>, out: S) -> Result<S::Ok, S::Error> {
        out.collect_seq(bins.iter())
    }

    /// Pairs as bins.
    pub fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<BTreeMap<u8, u64>, D::Error> {
        let pairs = Vec::<(u8, u64)>::deserialize(input)?;
        let mut bins = BTreeMap::new();
        for (bin, n) in pairs {
            if bins.insert(bin, n).is_some() {
                return Err(serde::de::Error::custom(format!(
                    "bin {bin} is given twice"
                )));
            }
        }
        Ok(bins)
    }
}

/// `value` rounded to three decimals.
fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

/// Add the bins of `other` to `held`.
fn add_bins(held: &mut BTreeMap<u8, u64>, other: &BTreeMap<u8, u64>) {
    for (bin, n) in other {
        let at = held.entry(*bin).or_insert(0);
        *at = at.saturating_add(*n);
    }
}

/// Count one more in `bin`.
fn bump(bins: &mut BTreeMap<u8, u64>, bin: u8) {
    let at = bins.entry(bin).or_insert(0);
    *at = at.saturating_add(1);
}

/// Check the histogram `name`: every bin below `bins`, at most `most` in
/// all.
fn check_bins(name: &str, held: &BTreeMap<u8, u64>, bins: usize, most: u64) -> Result<(), String> {
    if let Some(bin) = held.keys().find(|bin| usize::from(**bin) >= bins) {
        return Err(format!("{name} bin {bin} is past the last, {}", bins - 1));
    }
    let sum = held
        .values()
        .try_fold(0u64, |sum, n| sum.checked_add(*n))
        .ok_or_else(|| format!("{name} counts overflow"))?;
    if sum > most {
        return Err(format!("{name} counts {sum} calls of {most}"));
    }
    Ok(())
}

/// The setup-time bin of `ms`.
#[must_use]
pub fn setup_bin(ms: u64) -> u8 {
    let bin = SETUP_BOUNDS_MS.partition_point(|bound| *bound < ms);
    u8::try_from(bin).unwrap_or(u8::MAX)
}

/// The overflow bin of the setup times.
fn overflow_bin() -> u8 {
    u8::try_from(SETUP_BINS - 1).unwrap_or(u8::MAX)
}

/// The MOS bin of `mos`, rounded to the nearest tenth within 1.0 to 5.0.
#[must_use]
pub fn mos_bin(mos: f64) -> u8 {
    let tenths = ((mos.clamp(1.0, 5.0) - 1.0) * 10.0).round();
    // Within 0 to 40 after the clamp.
    tenths as u8
}

/// The bin that holds the `q` quantile of `bins`: the first bin at which
/// the running count reaches `q` of the whole. `None` with no count.
fn quantile_bin(bins: &BTreeMap<u8, u64>, q: f64) -> Option<u8> {
    let total: u64 = bins.values().sum();
    if total == 0 {
        return None;
    }
    let rank = ((total as f64) * q).ceil().max(1.0) as u64;
    let mut seen = 0u64;
    bins.iter().find_map(|(bin, n)| {
        seen = seen.saturating_add(*n);
        (seen >= rank).then_some(*bin)
    })
}

/// The `q` quantile of setup times: the upper bound of its bin, in
/// milliseconds; `None` with no setup time, or when it falls past the last
/// bound.
fn setup_quantile(bins: &BTreeMap<u8, u64>, q: f64) -> Option<u64> {
    quantile_bin(bins, q).and_then(|bin| SETUP_BOUNDS_MS.get(usize::from(bin)).copied())
}

/// The `q` quantile of MOS values: its bin's MOS.
fn mos_quantile(bins: &BTreeMap<u8, u64>, q: f64) -> Option<f64> {
    quantile_bin(bins, q).map(|bin| round3(1.0 + f64::from(bin) / 10.0))
}

/// At most [`MAX_VALUE_BYTES`] of `value`, each control character (an
/// escape a SIP sender put in the `To` URI) replaced by U+FFFD first, cut
/// at a character boundary. The center refuses a value holding one.
fn cut(value: &str) -> String {
    let value: std::borrow::Cow<'_, str> = if value.contains(char::is_control) {
        crate::output::query::clean(value).into()
    } else {
        value.into()
    };
    let mut end = value.len().min(MAX_VALUE_BYTES);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

/// What one ended call adds to a rollup.
#[derive(Debug, Clone, PartialEq)]
pub struct CallSample {
    /// The bucket it falls in.
    pub key: BucketKey,
    /// Whether it was answered `2xx`.
    pub answered: bool,
    /// Whether the network completed it ([`Counts::ner_ok`]).
    pub ner_ok: bool,
    /// Its time from the answer to its last message, in milliseconds.
    pub answered_ms: u64,
    /// Its setup time, `INVITE` to `2xx`, when it was answered.
    pub setup_ms: Option<u64>,
    /// The lowest MOS of its streams that carried a packet.
    pub mos: Option<f64>,
    /// Its SIP retransmissions.
    pub retransmits: u64,
    /// RTP packets its streams received.
    pub packets: u64,
    /// RTP packets its streams lost.
    pub lost: u64,
    /// The finding ids it raised ([`super::fleet_calls::CallFacts::findings`]).
    pub findings: Vec<&'static str>,
}

/// The class of a final response `code`: `2xx` to `6xx`, or [`NONE`].
#[must_use]
pub fn response_class(code: Option<u16>) -> String {
    match code {
        Some(code @ 100..=699) => format!("{}xx", code / 100),
        _ => NONE.to_string(),
    }
}

/// Whether a call that ended in `state` with the final response `code`
/// counts toward the network effectiveness ratio: answered, or ended by
/// the user (`480`, `486`, `487`, `600`, `603`, or canceled).
#[must_use]
pub fn ner_ok(state: &crate::sip::dialog::DialogState, code: Option<u16>) -> bool {
    *state == crate::sip::dialog::DialogState::Canceled
        || matches!(code, Some(200..=299 | 480 | 486 | 487 | 600 | 603))
}

impl CallSample {
    /// What `dialog`, an ended call, adds: its streams are `claimed`, its
    /// diagnosis `diagnosis`, and `delay` scores its streams as the REST
    /// API does.
    #[must_use]
    pub fn of(
        dialog: &crate::sip::dialog::SipDialog,
        claimed: &[&crate::rtp::stream::RtpStream],
        diagnosis: &crate::rtp::diagnosis::MediaDiagnosis,
        delay: &crate::rtp::quality::MosDelay<'_>,
    ) -> Self {
        let code = dialog.final_status_code();
        let state = dialog.state();
        let answered = matches!(code, Some(200..=299));
        let failed = *state == crate::sip::dialog::DialogState::Failed;
        let answered_ms = dialog
            .timing
            .answered_at
            .filter(|_| answered)
            .and_then(|at| u64::try_from((dialog.latest_message_at - at).num_milliseconds()).ok())
            .unwrap_or(0);
        let setup_ms = dialog
            .timing
            .setup_ms()
            .filter(|_| answered)
            .and_then(|ms| u64::try_from(ms).ok());
        let mos = claimed
            .iter()
            .filter(|s| s.packet_count > 0)
            .map(|s| delay.score(s))
            .fold(None, |low: Option<f64>, mos| {
                Some(low.map_or(mos, |low| low.min(mos)))
            });
        let codec = crate::sip::dialog::dialog_group_value_raw("rtp.codec", dialog, claimed)
            .unwrap_or_else(|| NONE.to_string());
        Self {
            key: BucketKey {
                next_hop: dialog.dst_addr.to_string(),
                to_domain: cut(dialog.to_host.as_deref().unwrap_or(NONE)),
                response_class: response_class(code),
                codec: cut(&codec),
            },
            answered,
            ner_ok: ner_ok(state, code),
            answered_ms,
            setup_ms,
            mos,
            retransmits: u64::from(dialog.timing.total_retransmits()),
            packets: claimed.iter().map(|s| s.packet_count).sum(),
            lost: claimed.iter().map(|s| s.lost_packets).sum(),
            findings: super::fleet_calls::CallFacts::of(failed, diagnosis)
                .findings()
                .collect(),
        }
    }
}

/// One bucket of a rollup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bucket {
    /// Its key.
    #[serde(flatten)]
    pub key: BucketKey,
    /// Its counts.
    #[serde(flatten)]
    pub counts: Counts,
}

/// One member's rollup of one interval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rollup {
    /// The interval's start on the member's clock, a whole multiple of
    /// `secs` since 1970.
    pub start: DateTime<Utc>,
    /// The interval's length.
    pub secs: u64,
    /// Packets the capture dropped in the interval: the kernel's receive
    /// drops and misses on the capture interfaces, and the capture queue's
    /// blocks.
    pub capture_drops: u64,
    /// The buckets, in key order; the [`OTHER`] bucket among them.
    pub buckets: Vec<Bucket>,
}

impl Rollup {
    /// The counts of every bucket together.
    #[must_use]
    pub fn total(&self) -> Counts {
        let mut total = Counts::default();
        for bucket in &self.buckets {
            total.add(&bucket.counts);
        }
        total
    }

    /// Why this rollup cannot be what a member sent, if it cannot.
    ///
    /// # Errors
    ///
    /// `secs` outside 1 to [`MAX_ROLLUP_SECS`], more than [`MAX_BUCKETS`]
    /// buckets besides [`OTHER`], a key given twice, a value empty, over
    /// [`MAX_VALUE_BYTES`] or holding a control character, or counts
    /// [`Counts::check`] refuses. The message names the bucket.
    pub fn check(&self) -> Result<(), String> {
        if !(1..=MAX_ROLLUP_SECS).contains(&self.secs) {
            return Err(format!(
                "secs {} is outside 1 to {MAX_ROLLUP_SECS}",
                self.secs
            ));
        }
        let other = BucketKey::other();
        let named = self.buckets.iter().filter(|b| b.key != other).count();
        if named > MAX_BUCKETS {
            return Err(format!(
                "{named} buckets; a rollup holds at most {MAX_BUCKETS} and {OTHER}"
            ));
        }
        let mut keys = BTreeSet::new();
        for (index, bucket) in self.buckets.iter().enumerate() {
            let n = index + 1;
            if !keys.insert(&bucket.key) {
                return Err(format!("bucket {n}: its key is given twice"));
            }
            if let Some(value) = bucket
                .key
                .values()
                .into_iter()
                .find(|v| v.is_empty() || v.len() > MAX_VALUE_BYTES)
            {
                return Err(format!(
                    "bucket {n}: a value of {} bytes; each is 1 to {MAX_VALUE_BYTES}",
                    value.len()
                ));
            }
            // A reader's terminal or agent is shown these values; a member
            // sends U+FFFD in their place ([`cut`]).
            if bucket
                .key
                .values()
                .into_iter()
                .any(|v| v.contains(char::is_control))
            {
                return Err(format!("bucket {n}: a value holds a control character"));
            }
            bucket
                .counts
                .check()
                .map_err(|e| format!("bucket {n}: {e}"))?;
        }
        Ok(())
    }
}

/// The interval of `secs` seconds that holds `at`: its start, a whole
/// multiple of `secs` since 1970, so every member's intervals line up.
#[must_use]
pub fn interval_start(at: DateTime<Utc>, secs: u64) -> DateTime<Utc> {
    let secs = i64::try_from(secs.max(1)).unwrap_or(i64::MAX);
    let start = at.timestamp().div_euclid(secs) * secs;
    DateTime::from_timestamp(start, 0).unwrap_or(at)
}

/// A member's rollup of the interval that is open, and the calls it has
/// counted.
#[derive(Debug)]
pub struct Roller {
    /// `[fleet] rollup_secs`.
    secs: u64,
    /// The open interval's start.
    start: DateTime<Utc>,
    /// The open interval's buckets.
    buckets: BTreeMap<BucketKey, Counts>,
    /// The calls counted, and since when each ended call has stood as it is.
    seen: super::fleet_calls::Pushed,
    /// The capture's drop counter when the open interval started.
    drops_at_start: u64,
    /// The capture's drop counter at the newest look.
    drops_now: u64,
}

impl Roller {
    /// A rollup of `secs`-second intervals, the first holding `now`, with
    /// the capture's drop counter at `drops`.
    #[must_use]
    pub fn new(secs: u64, now: DateTime<Utc>, drops: u64) -> Self {
        Self {
            secs,
            start: interval_start(now, secs),
            buckets: BTreeMap::new(),
            seen: super::fleet_calls::Pushed::default(),
            drops_at_start: drops,
            drops_now: drops,
        }
    }

    /// Count `call`, whose Call-ID is `call_id`, in the open interval, once:
    /// a call counted before is not counted again, whatever it became.
    /// Returns whether it was counted.
    pub fn count(&mut self, call_id: &str, updated_at: DateTime<Utc>, call: &CallSample) -> bool {
        if self.seen.at(call_id).is_some() {
            return false;
        }
        self.seen.mark(call_id, updated_at);
        let key = if self.buckets.len() < MAX_BUCKETS || self.buckets.contains_key(&call.key) {
            call.key.clone()
        } else {
            BucketKey::other()
        };
        self.buckets.entry(key).or_default().add_call(call);
        true
    }

    /// Look at the dialogs once: every ended `INVITE` dialog that has
    /// stood as it is for `settle` in this member's sight is counted
    /// ([`Self::count`]). Returns how many were counted.
    pub fn look(
        &mut self,
        dialogs: &crate::sip::dialog_store::DialogStore,
        streams: &crate::rtp::stream_store::StreamStore,
        now: DateTime<Utc>,
        settle: chrono::TimeDelta,
    ) -> usize {
        self.seen
            .prune(|call_id| dialogs.get_call(call_id).is_some());
        let delay = crate::rtp::quality::MosDelay::from_capture(streams);
        let mut counted = 0;
        for dialog in dialogs.iter() {
            let call_id = dialog.call_id.as_str();
            let ended = dialog.state().is_final();
            if !ended
                || dialog.method != crate::sip::method::SipMethod::Invite
                || self.seen.at(call_id).is_some()
            {
                continue;
            }
            let since = self.seen.see(call_id, dialog.updated_at, now);
            if !super::fleet_calls::call_due_seen(true, dialog.updated_at, since, now, settle, None)
            {
                continue;
            }
            let (claimed, diagnosis) =
                crate::output::api::diagnose_dialog(dialog, call_id, streams);
            let sample = CallSample::of(dialog, &claimed, &diagnosis, &delay);
            counted += usize::from(self.count(call_id, dialog.updated_at, &sample));
        }
        counted
    }

    /// Note the capture's drop counter at `drops`.
    pub fn note_drops(&mut self, drops: u64) {
        self.drops_now = drops;
    }

    /// Whether the open interval has ended at `now`.
    #[must_use]
    pub fn is_due(&self, now: DateTime<Utc>) -> bool {
        now >= self.end()
    }

    /// When the open interval ends.
    #[must_use]
    pub fn end(&self) -> DateTime<Utc> {
        let secs = i64::try_from(self.secs).unwrap_or(i64::MAX);
        self.start + chrono::TimeDelta::try_seconds(secs).unwrap_or(chrono::TimeDelta::MAX)
    }

    /// Close the open interval and open the one that holds `now`. Returns
    /// the closed interval's rollup, or `None` when it counted no call and
    /// no drop: a quiet member sends no rollup, and its heartbeat says it
    /// is there.
    pub fn close(&mut self, now: DateTime<Utc>) -> Option<Rollup> {
        let buckets = std::mem::take(&mut self.buckets);
        // A counter that went back (an interface that was reset) counts
        // nothing for this interval.
        let capture_drops = self.drops_now.saturating_sub(self.drops_at_start);
        let rollup = Rollup {
            start: self.start,
            secs: self.secs,
            capture_drops,
            buckets: buckets
                .into_iter()
                .map(|(key, counts)| Bucket { key, counts })
                .collect(),
        };
        self.start = interval_start(now, self.secs);
        self.drops_at_start = self.drops_now;
        (!rollup.buckets.is_empty() || capture_drops > 0).then_some(rollup)
    }

    /// How many calls the roller remembers.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.seen.len()
    }
}

/// The capture's drop counter: what the capture interfaces' kernels
/// dropped and missed, and the capture queue's blocks, summed.
#[must_use]
pub fn drops_total(
    meter: Option<&crate::capture::channel::CaptureMeter>,
    interfaces: &[String],
) -> u64 {
    let kernel: u64 = interfaces
        .iter()
        .map(|name| {
            let stats = crate::output::runtime::interface_stats(name);
            stats
                .rx_dropped
                .unwrap_or(0)
                .saturating_add(stats.rx_missed_errors.unwrap_or(0))
        })
        .fold(0, u64::saturating_add);
    kernel.saturating_add(
        meter
            .map(crate::capture::channel::CaptureMeter::backpressure_blocks)
            .unwrap_or(0),
    )
}

/// One rollup as the line the center reads, newline included.
#[must_use]
pub fn rollup_line(stream: &str, seq: u64, sent_at: DateTime<Utc>, rollup: &Rollup) -> String {
    let line = serde_json::json!({
        "schema_version": super::fleet_center::RECORD_SCHEMA_VERSION,
        "kind": KIND_ROLLUP,
        "stream": stream,
        "seq": seq,
        "sent_at": sent_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "rollup": rollup,
    });
    format!("{line}\n")
}

/// One dimension a traffic answer groups by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dim {
    /// The member.
    Member,
    /// The interval, cut to the question's `step_secs`.
    Time,
    /// [`BucketKey::next_hop`].
    NextHop,
    /// [`BucketKey::to_domain`].
    ToDomain,
    /// [`BucketKey::response_class`].
    ResponseClass,
    /// [`BucketKey::codec`].
    Codec,
}

impl Dim {
    /// Every dimension, in the order an answer names them.
    pub const ALL: [Self; 6] = [
        Self::Member,
        Self::Time,
        Self::NextHop,
        Self::ToDomain,
        Self::ResponseClass,
        Self::Codec,
    ];

    /// The dimension's name in a question and an answer.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Time => "time",
            Self::NextHop => "next_hop",
            Self::ToDomain => "to_domain",
            Self::ResponseClass => "response_class",
            Self::Codec => "codec",
        }
    }

    /// The dimension named `name`.
    ///
    /// # Errors
    ///
    /// `name` names no dimension; the message lists them.
    pub fn parse(name: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|dim| dim.name() == name)
            .ok_or_else(|| {
                let names: Vec<&str> = Self::ALL.iter().map(|d| d.name()).collect();
                format!(
                    "group_by {:?} is not a dimension; the dimensions are {}",
                    cut(name),
                    names.join(", ")
                )
            })
    }
}

/// The default `step_secs` of a traffic question grouped by time.
pub const DEFAULT_STEP_SECS: u64 = 3600;

/// The longest window a traffic question asks about.
pub const MAX_WINDOW_HOURS: i64 = 24 * 31;

/// The default groups a traffic answer returns.
pub const DEFAULT_GROUPS: usize = 100;

/// The most groups a traffic answer returns.
pub const MAX_GROUPS: usize = 1000;

/// What `GET /v1/fleet/traffic` was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficQuery {
    /// `from`: intervals that start at this time or later.
    pub from: DateTime<Utc>,
    /// `to`: intervals that start before this time.
    pub to: DateTime<Utc>,
    /// `member`: this member's rollups only.
    pub member: Option<String>,
    /// `group_by`: the dimensions, comma-separated; none for one total.
    pub group_by: Vec<Dim>,
    /// `step_secs`: the width of a `time` group.
    pub step_secs: u64,
    /// `limit`: the most groups returned, the most calls first; the rest
    /// are summed in `other`.
    pub limit: usize,
}

impl TrafficQuery {
    /// The question the query string's `pairs` ask at `now`. `to` is `now`
    /// and `from` an hour before when not given.
    ///
    /// # Errors
    ///
    /// A parameter is not one of `from`, `to`, `member`, `group_by`,
    /// `step_secs` and `limit`, is given twice, or has a value outside
    /// what it accepts; or the window is empty or longer than
    /// [`MAX_WINDOW_HOURS`]. The message names the parameter.
    pub fn parse(pairs: &[(String, String)], now: DateTime<Utc>) -> Result<Self, String> {
        let mut seen = BTreeSet::new();
        let mut from = None;
        let mut to = None;
        let mut query = Self {
            from: now,
            to: now,
            member: None,
            group_by: Vec::new(),
            step_secs: DEFAULT_STEP_SECS,
            limit: DEFAULT_GROUPS,
        };
        for (name, value) in pairs {
            if !seen.insert(name.as_str()) {
                return Err(format!("parameter {:?} is given twice", cut(name)));
            }
            match name.as_str() {
                "from" => from = Some(instant("from", value)?),
                "to" => to = Some(instant("to", value)?),
                "member" => {
                    if !super::fleet_center::is_valid_id(value) {
                        return Err(
                            "member must be 1 to 64 letters, digits, '.', '_' or '-'".to_string()
                        );
                    }
                    query.member = Some(value.clone());
                }
                "group_by" => {
                    for part in value.split(',').filter(|p| !p.is_empty()) {
                        let dim = Dim::parse(part)?;
                        if query.group_by.contains(&dim) {
                            return Err(format!("group_by names {} twice", dim.name()));
                        }
                        query.group_by.push(dim);
                    }
                }
                "step_secs" => {
                    query.step_secs = value
                        .parse()
                        .ok()
                        .filter(|s| (60..=86_400).contains(s))
                        .ok_or("step_secs must be a number from 60 to 86400")?;
                }
                "limit" => {
                    query.limit = value
                        .parse()
                        .ok()
                        .filter(|l| (1..=MAX_GROUPS).contains(l))
                        .ok_or_else(|| format!("limit must be a number from 1 to {MAX_GROUPS}"))?;
                }
                _ => {
                    return Err(format!(
                        "{:?} is not a parameter of this route; it takes from, to, member, \
                         group_by, step_secs and limit",
                        cut(name)
                    ));
                }
            }
        }
        query.to = to.unwrap_or(now);
        query.from = from.unwrap_or(query.to - chrono::TimeDelta::hours(1));
        if query.to <= query.from {
            return Err("to must be after from".to_string());
        }
        if query.to - query.from > chrono::TimeDelta::hours(MAX_WINDOW_HOURS) {
            return Err(format!(
                "the window from {} to {} is longer than {MAX_WINDOW_HOURS} hours",
                query.from, query.to
            ));
        }
        Ok(query)
    }

    /// Whether a rollup of `member` whose interval starts at `start` is in
    /// the answer.
    #[must_use]
    pub fn wants(&self, member: &str, start: DateTime<Utc>) -> bool {
        self.member.as_deref().is_none_or(|asked| asked == member)
            && start >= self.from
            && start < self.to
    }
}

/// The instant the value of the parameter `name` spells.
fn instant(name: &str, value: &str) -> Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(value)
        .map(|at| at.with_timezone(&Utc))
        .map_err(|_| format!("{name} must be an RFC 3339 time such as 2026-11-11T00:00:00Z"))
}

/// The rollups of a window, grouped.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Traffic {
    /// The counts of each group, by its values in the order of the
    /// question's `group_by`.
    pub groups: BTreeMap<Vec<String>, Counts>,
    /// Every group together.
    pub total: Counts,
    /// The rollups counted.
    pub rollups: u64,
    /// The members whose rollups were counted.
    pub members: BTreeSet<String>,
    /// The capture drops the rollups counted.
    pub capture_drops: u64,
}

impl Traffic {
    /// Add `rollup` of `member`, when `query` wants it.
    pub fn add(&mut self, query: &TrafficQuery, member: &str, rollup: &Rollup) {
        if !query.wants(member, rollup.start) {
            return;
        }
        self.rollups += 1;
        self.members.insert(member.to_string());
        self.capture_drops = self.capture_drops.saturating_add(rollup.capture_drops);
        let time = interval_start(rollup.start, query.step_secs)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        for bucket in &rollup.buckets {
            let [next_hop, to_domain, response_class, codec] = bucket.key.values();
            let values: Vec<String> = query
                .group_by
                .iter()
                .map(|dim| match dim {
                    Dim::Member => member,
                    Dim::Time => time.as_str(),
                    Dim::NextHop => next_hop,
                    Dim::ToDomain => to_domain,
                    Dim::ResponseClass => response_class,
                    Dim::Codec => codec,
                })
                .map(str::to_string)
                .collect();
            self.groups.entry(values).or_default().add(&bucket.counts);
            self.total.add(&bucket.counts);
        }
    }

    /// The answer `GET /v1/fleet/traffic` returns: each group's values and
    /// [`Counts::view`], the most calls first and at most `query.limit` of
    /// them, the groups past the cut summed in `other`, and the total.
    #[must_use]
    pub fn json(&self, query: &TrafficQuery) -> serde_json::Value {
        let mut ordered: Vec<(&Vec<String>, &Counts)> = self.groups.iter().collect();
        ordered.sort_by(|a, b| b.1.calls.cmp(&a.1.calls).then_with(|| a.0.cmp(b.0)));
        let rest = ordered.split_off(query.limit.min(ordered.len()));
        let groups: Vec<serde_json::Value> = ordered
            .into_iter()
            .map(|(values, counts)| {
                let mut row = counts.view();
                for (dim, value) in query.group_by.iter().zip(values) {
                    row[dim.name()] = serde_json::Value::String(value.clone());
                }
                row
            })
            .collect();
        let other = (!rest.is_empty()).then(|| {
            let mut summed = Counts::default();
            for (_, counts) in &rest {
                summed.add(counts);
            }
            let mut view = summed.view();
            view["groups"] = serde_json::json!(rest.len());
            view
        });
        let secs = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let dims: Vec<&str> = query.group_by.iter().map(|d| d.name()).collect();
        serde_json::json!({
            "schema_version": 1,
            "from": secs(query.from),
            "to": secs(query.to),
            "group_by": dims,
            "rollups": self.rollups,
            "members": self.members.len(),
            "capture_drops": self.capture_drops,
            "total": self.total.view(),
            "groups": groups,
            "other": other,
        })
    }
}

/// What one member's rollups of a window add up to.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Window {
    /// The counts of every bucket.
    pub counts: Counts,
    /// The capture drops.
    pub capture_drops: u64,
    /// The rollups.
    pub rollups: u64,
}

impl Window {
    /// Add `rollup`.
    pub fn add(&mut self, rollup: &Rollup) {
        self.counts.add(&rollup.total());
        self.capture_drops = self.capture_drops.saturating_add(rollup.capture_drops);
        self.rollups += 1;
    }
}

/// What the alert rules read of one member besides its rollups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberFacts {
    /// The member.
    pub member: String,
    /// Whether the center counts it silent.
    pub silent: bool,
    /// The build its newest heartbeat claims ([`build_of`]), if it claims
    /// one.
    pub version: Option<String>,
    /// Whether its records came from more than one process lately
    /// ([`sipnab_common::positions::Positions::in_conflict`]).
    pub conflict: bool,
    /// When its report token expires, as its newest heartbeat says.
    pub token_expires_at: Option<DateTime<Utc>>,
    /// How far the member's clock is ahead of the center's, in seconds;
    /// negative when it is behind.
    pub clock_offset_secs: Option<i64>,
}

/// The build an inventory claims, as the version rule compares it: the
/// version and, when the build recorded one, the first 12 characters of
/// its commit. `None` when the inventory claims no version.
///
/// One rule for the center's `version_split` and `sipnab fleet
/// inventory`'s: a development build of a release's version is a
/// different build.
#[must_use]
pub fn build_of(inventory: &serde_json::Value) -> Option<String> {
    let version = inventory["build"]["version"].as_str()?;
    let commit: String = inventory["build"]["commit"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(12)
        .collect();
    Some(if commit.is_empty() {
        version.to_string()
    } else {
        format!("{version} ({commit})")
    })
}

/// How long before a member's report token expires `token_expiring`
/// fires: the week the member itself warns in.
pub const TOKEN_EXPIRING_DAYS: i64 = 7;

/// How far a member's clock may be from the center's before `clock_skew`
/// fires, in seconds.
pub const CLOCK_SKEW_SECS: i64 = 60;

/// What the center says of itself to the alert rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CenterFacts {
    /// Why the center cannot write its store, when it cannot.
    pub degraded: Option<String>,
    /// The members forgotten within the recent window, each with when.
    pub expired: Vec<(String, DateTime<Utc>)>,
}

/// What the alert rules read.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AlertInput {
    /// When the rules are evaluated.
    pub now: DateTime<Utc>,
    /// Every member the center knows.
    pub members: Vec<MemberFacts>,
    /// The center's own state.
    pub center: CenterFacts,
    /// Each member's rollups of the recent window.
    pub recent: BTreeMap<String, Window>,
    /// Each member's rollups of the baseline window before it.
    pub baseline: BTreeMap<String, Window>,
    /// The recent window's seconds.
    pub recent_secs: u64,
    /// The baseline window's seconds.
    pub baseline_secs: u64,
}

/// One alert.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Alert {
    /// The rule that fired: `member_silent`, `identity_conflict`,
    /// `clock_skew`, `token_expiring`, `asr_drop`, `mos_drop`,
    /// `drops_rising`, `member_expired`, `version_split` or
    /// `center_degraded`.
    pub rule: &'static str,
    /// The member it is about; none for a rule about the fleet.
    pub member: Option<String>,
    /// What it found, in words.
    pub detail: String,
    /// The recent value the rule compared, when it compared one.
    pub recent: Option<f64>,
    /// The baseline value it was compared with.
    pub baseline: Option<f64>,
}

/// The alerts `input` raises, member rules in member order, then the fleet
/// rules.
///
/// - `member_silent`: the center counts the member silent.
/// - `identity_conflict`: the member's records came from more than one
///   stream in turn lately: two processes may report under its token.
/// - `clock_skew`: the member's clock is more than [`CLOCK_SKEW_SECS`]
///   from the center's.
/// - `token_expiring`: the member's report token expires within
///   [`TOKEN_EXPIRING_DAYS`] days, or expired.
/// - `asr_drop`: the member's recent ASR is more than [`ASR_DROP`] below
///   its baseline's, with at least [`MIN_RECENT_CALLS`] recent and
///   [`MIN_BASELINE_CALLS`] baseline calls.
/// - `mos_drop`: its recent median MOS is more than [`MOS_DROP`] below its
///   baseline's, with as many scored calls.
/// - `drops_rising`: its recent rate of capture drops is at least
///   [`DROPS_FACTOR`] times its baseline's, with at least
///   [`MIN_RECENT_DROPS`] recent drops.
/// - `member_expired`: the center forgot the member, not heard for
///   `--forget-after-days`, within the recent window.
/// - `version_split`: the members that are not silent claim more than one
///   build ([`build_of`]).
/// - `center_degraded`: the center cannot write its store, and refuses
///   what members send.
#[must_use]
pub fn alerts(input: &AlertInput) -> Vec<Alert> {
    let mut out = Vec::new();
    let empty = Window::default();
    let secs = |t: DateTime<Utc>| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    for facts in &input.members {
        let member = &facts.member;
        let about = |rule: &'static str, detail: String| Alert {
            rule,
            member: Some(member.clone()),
            detail,
            recent: None,
            baseline: None,
        };
        if facts.silent {
            out.push(about(
                "member_silent",
                format!("{member} has missed its heartbeats"),
            ));
        }
        if let Some(offset) = facts.clock_offset_secs
            && offset.abs() > CLOCK_SKEW_SECS
        {
            let way = if offset > 0 { "ahead of" } else { "behind" };
            out.push(about(
                "clock_skew",
                format!(
                    "{member}: its clock is {} s {way} the center's; its rollups fall in other \
                     windows",
                    offset.abs()
                ),
            ));
        }
        if let Some(expires) = facts.token_expires_at
            && expires - input.now <= chrono::TimeDelta::days(TOKEN_EXPIRING_DAYS)
        {
            let when = if expires <= input.now {
                "expired at"
            } else {
                "expires at"
            };
            out.push(about(
                "token_expiring",
                format!(
                    "{member}: its report token {when} {}; mint a new one into its \
                     report_token_file",
                    secs(expires)
                ),
            ));
        }
        if facts.conflict {
            out.push(Alert {
                rule: "identity_conflict",
                member: Some(member.clone()),
                detail: format!(
                    "{member}: its records came from more than one stream in turn; more than \
                     one process may report under its token"
                ),
                recent: None,
                baseline: None,
            });
        }
        let recent = input.recent.get(member).unwrap_or(&empty);
        let baseline = input.baseline.get(member).unwrap_or(&empty);
        out.extend(asr_drop(member, recent, baseline));
        out.extend(mos_drop(member, recent, baseline));
        out.extend(drops_rising(member, recent, baseline, input));
    }
    for (member, at) in &input.center.expired {
        out.push(Alert {
            rule: "member_expired",
            member: Some(member.clone()),
            detail: format!(
                "{member} was forgotten at {}: not heard for --forget-after-days",
                secs(*at)
            ),
            recent: None,
            baseline: None,
        });
    }
    let mut versions: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for facts in input.members.iter().filter(|facts| !facts.silent) {
        if let Some(version) = &facts.version {
            versions
                .entry(version.as_str())
                .or_default()
                .push(&facts.member);
        }
    }
    if versions.len() > 1 {
        let parts: Vec<String> = versions
            .iter()
            .map(|(version, members)| format!("{version}: {}", members.join(", ")))
            .collect();
        out.push(Alert {
            rule: "version_split",
            member: None,
            detail: format!(
                "the members run {} builds; {}",
                versions.len(),
                parts.join("; ")
            ),
            recent: None,
            baseline: None,
        });
    }
    if let Some(why) = &input.center.degraded {
        out.push(Alert {
            rule: "center_degraded",
            member: None,
            detail: format!("the center cannot write its store and refuses batches: {why}"),
            recent: None,
            baseline: None,
        });
    }
    out
}

/// `asr_drop` for `member`.
fn asr_drop(member: &str, recent: &Window, baseline: &Window) -> Option<Alert> {
    if recent.counts.calls < MIN_RECENT_CALLS || baseline.counts.calls < MIN_BASELINE_CALLS {
        return None;
    }
    let (now, before) = (recent.counts.asr()?, baseline.counts.asr()?);
    (now < before - ASR_DROP).then(|| Alert {
        rule: "asr_drop",
        member: Some(member.to_string()),
        detail: format!(
            "{member}: ASR {:.3} over {} calls, against {:.3} over {} calls before",
            now, recent.counts.calls, before, baseline.counts.calls
        ),
        recent: Some(round3(now)),
        baseline: Some(round3(before)),
    })
}

/// `mos_drop` for `member`.
fn mos_drop(member: &str, recent: &Window, baseline: &Window) -> Option<Alert> {
    let scored = |w: &Window| w.counts.mos.values().sum::<u64>();
    if scored(recent) < MIN_RECENT_CALLS || scored(baseline) < MIN_BASELINE_CALLS {
        return None;
    }
    let now = mos_quantile(&recent.counts.mos, 0.5)?;
    let before = mos_quantile(&baseline.counts.mos, 0.5)?;
    (now < before - MOS_DROP).then(|| Alert {
        rule: "mos_drop",
        member: Some(member.to_string()),
        detail: format!("{member}: median MOS {now:.1}, against {before:.1} before"),
        recent: Some(now),
        baseline: Some(before),
    })
}

/// `drops_rising` for `member`.
fn drops_rising(
    member: &str,
    recent: &Window,
    baseline: &Window,
    input: &AlertInput,
) -> Option<Alert> {
    if recent.capture_drops < MIN_RECENT_DROPS || input.recent_secs == 0 {
        return None;
    }
    let now = recent.capture_drops as f64 / input.recent_secs as f64;
    let before = if input.baseline_secs == 0 {
        0.0
    } else {
        baseline.capture_drops as f64 / input.baseline_secs as f64
    };
    (now >= before * DROPS_FACTOR).then(|| Alert {
        rule: "drops_rising",
        member: Some(member.to_string()),
        detail: format!(
            "{member}: {:.3} capture drops a second, against {:.3} before",
            now, before
        ),
        recent: Some(round3(now)),
        baseline: Some(round3(before)),
    })
}

/// The default minutes of the recent window of an alert question.
pub const DEFAULT_RECENT_MINS: u64 = 15;

/// The default hours of the baseline window of an alert question.
pub const DEFAULT_BASELINE_HOURS: u64 = 6;

/// What `GET /v1/fleet/alerts` was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertQuery {
    /// `recent_mins`: the recent window, ending now.
    pub recent_mins: u64,
    /// `baseline_hours`: the baseline window, ending where the recent one
    /// starts.
    pub baseline_hours: u64,
}

impl Default for AlertQuery {
    /// The windows a question without parameters asks, and the center's
    /// own evaluation uses.
    fn default() -> Self {
        Self {
            recent_mins: DEFAULT_RECENT_MINS,
            baseline_hours: DEFAULT_BASELINE_HOURS,
        }
    }
}

impl AlertQuery {
    /// The question the query string's `pairs` ask.
    ///
    /// # Errors
    ///
    /// A parameter is not `recent_mins` (1 to 1440) or `baseline_hours`
    /// (1 to 168), is given twice, or is out of range.
    pub fn parse(pairs: &[(String, String)]) -> Result<Self, String> {
        let mut query = Self {
            recent_mins: DEFAULT_RECENT_MINS,
            baseline_hours: DEFAULT_BASELINE_HOURS,
        };
        let mut seen = BTreeSet::new();
        for (name, value) in pairs {
            if !seen.insert(name.as_str()) {
                return Err(format!("parameter {:?} is given twice", cut(name)));
            }
            let number = |lo: u64, hi: u64| {
                value
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (lo..=hi).contains(n))
                    .ok_or_else(|| format!("{name} must be a number from {lo} to {hi}"))
            };
            match name.as_str() {
                "recent_mins" => query.recent_mins = number(1, 1440)?,
                "baseline_hours" => query.baseline_hours = number(1, 168)?,
                _ => {
                    return Err(format!(
                        "{:?} is not a parameter of this route; it takes recent_mins and \
                         baseline_hours",
                        cut(name)
                    ));
                }
            }
        }
        Ok(query)
    }

    /// The recent window's start and the baseline window's start, at
    /// `now`.
    #[must_use]
    pub fn starts(&self, now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
        let recent = now - chrono::TimeDelta::minutes(i64::try_from(self.recent_mins).unwrap_or(0));
        let baseline =
            recent - chrono::TimeDelta::hours(i64::try_from(self.baseline_hours).unwrap_or(0));
        (recent, baseline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap_or_default()
    }

    fn key(hop: &str) -> BucketKey {
        BucketKey {
            next_hop: hop.to_string(),
            to_domain: "example.net".to_string(),
            response_class: "2xx".to_string(),
            codec: "PCMU".to_string(),
        }
    }

    fn sample(hop: &str, answered: bool) -> CallSample {
        CallSample {
            key: key(hop),
            answered,
            ner_ok: answered,
            answered_ms: if answered { 60_000 } else { 0 },
            setup_ms: answered.then_some(400),
            mos: answered.then_some(4.1),
            retransmits: 1,
            packets: 100,
            lost: 2,
            findings: if answered { vec![] } else { vec!["no_media"] },
        }
    }

    fn rollup_of(samples: &[CallSample], start: DateTime<Utc>) -> Rollup {
        let mut roller = Roller::new(60, start, 0);
        for (n, s) in samples.iter().enumerate() {
            roller.count(&format!("c{n}"), start, s);
        }
        roller.close(start).unwrap_or(Rollup {
            start,
            secs: 60,
            capture_drops: 0,
            buckets: vec![],
        })
    }

    fn window(calls: u64, answered: u64, mos_bin: u8, drops: u64) -> Window {
        let mut counts = Counts {
            calls,
            answered,
            ner_ok: answered,
            ..Counts::default()
        };
        counts.mos.insert(mos_bin, calls);
        Window {
            counts,
            capture_drops: drops,
            rollups: 1,
        }
    }

    fn member(id: &str, silent: bool, version: &str) -> MemberFacts {
        MemberFacts {
            member: id.to_string(),
            silent,
            version: Some(version.to_string()),
            ..MemberFacts::default()
        }
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    // SUCCESS

    #[test]
    fn success_a_call_adds_its_counts() {
        let mut counts = Counts::default();
        counts.add_call(&sample("10.0.0.1", true));
        assert_eq!(
            (
                counts.calls,
                counts.answered,
                counts.ner_ok,
                counts.answered_ms
            ),
            (1, 1, 1, 60_000),
            "one answered call of a minute"
        );
        assert_eq!(counts.setup_ms.get(&setup_bin(400)), Some(&1), "{counts:?}");
        assert_eq!(
            counts.mos.get(&31),
            Some(&1),
            "MOS 4.1 is bin 31: {counts:?}"
        );
    }

    #[test]
    fn success_merging_two_halves_equals_counting_the_whole() {
        let calls: Vec<CallSample> = (0..10)
            .map(|n| sample(&format!("10.0.0.{}", n % 3), n % 4 != 0))
            .collect();
        let mut whole = Counts::default();
        calls.iter().for_each(|c| whole.add_call(c));
        let (a, b) = calls.split_at(4);
        let mut left = Counts::default();
        a.iter().for_each(|c| left.add_call(c));
        let mut right = Counts::default();
        b.iter().for_each(|c| right.add_call(c));
        left.add(&right);
        assert_eq!(left, whole, "merging is adding");
    }

    #[test]
    fn success_merge_is_commutative() {
        let mut a = Counts::default();
        a.add_call(&sample("x", true));
        let mut b = Counts::default();
        b.add_call(&sample("y", false));
        let mut ab = a.clone();
        ab.add(&b);
        let mut ba = b.clone();
        ba.add(&a);
        assert_eq!(ab, ba, "the order of a merge does not matter");
    }

    #[test]
    fn success_the_view_gives_asr_ner_and_acd() {
        let mut counts = Counts::default();
        for n in 0..4 {
            counts.add_call(&sample("x", n < 3));
        }
        let view = counts.view();
        assert_eq!(view["asr"], 0.75, "{view}");
        assert_eq!(view["ner"], 0.75, "{view}");
        assert_eq!(view["acd_secs"], 60.0, "{view}");
        assert_eq!(view["findings"]["no_media"], 1, "{view}");
    }

    #[test]
    fn success_percentiles_read_the_merged_histogram() {
        let mut counts = Counts::default();
        for ms in [50, 150, 250, 450, 2500] {
            let mut s = sample("x", true);
            s.setup_ms = Some(ms);
            counts.add_call(&s);
        }
        let view = counts.view();
        assert_eq!(
            view["setup_ms"]["p50"], 300,
            "the third of five is in the 300 bin: {view}"
        );
        assert_eq!(view["setup_ms"]["p95"], 3000, "{view}");
    }

    #[test]
    fn success_the_low_mos_tail_is_the_fifth_percentile() {
        let mut counts = Counts::default();
        for n in 0..20 {
            let mut s = sample("x", true);
            s.mos = Some(if n == 0 { 2.0 } else { 4.3 });
            counts.add_call(&s);
        }
        let view = counts.view();
        assert_eq!(
            view["mos"]["p05"], 2.0,
            "one in twenty is the 5th percentile: {view}"
        );
        assert_eq!(view["mos"]["p50"], 4.3, "{view}");
    }

    #[test]
    fn success_a_roller_buckets_by_key() {
        let rollup = rollup_of(
            &[sample("a", true), sample("b", true), sample("a", false)],
            at(0),
        );
        assert_eq!(rollup.buckets.len(), 2, "{rollup:?}");
        assert_eq!(rollup.total().calls, 3, "{rollup:?}");
    }

    #[test]
    fn success_a_call_is_counted_once() {
        let mut roller = Roller::new(60, at(0), 0);
        assert!(roller.count("c", at(0), &sample("a", true)), "first count");
        assert!(
            !roller.count("c", at(5), &sample("a", false)),
            "a changed call is not counted again"
        );
        assert_eq!(
            roller.close(at(60)).map(|r| r.total().calls),
            Some(1),
            "one call"
        );
    }

    #[test]
    fn success_intervals_line_up_on_the_clock() {
        let start = interval_start(at(0) + chrono::TimeDelta::seconds(37), 60);
        assert_eq!(start.timestamp() % 60, 0, "a whole minute: {start}");
        assert!(start <= at(37), "{start}");
    }

    #[test]
    fn success_closing_opens_the_interval_that_holds_now() {
        let mut roller = Roller::new(60, at(0), 0);
        roller.count("c", at(1), &sample("a", true));
        assert!(roller.is_due(at(60)), "due at the end");
        let closed = roller.close(at(125));
        assert_eq!(
            closed.map(|r| r.start),
            Some(interval_start(at(0), 60)),
            "the closed one"
        );
        assert_eq!(
            roller.end(),
            interval_start(at(125), 60) + chrono::TimeDelta::seconds(60),
            "the new one"
        );
    }

    #[test]
    fn success_drops_are_counted_per_interval() {
        let mut roller = Roller::new(60, at(0), 1000);
        roller.note_drops(1250);
        let first = roller.close(at(60));
        assert_eq!(
            first.map(|r| r.capture_drops),
            Some(250),
            "the first interval's drops"
        );
        roller.note_drops(1300);
        assert_eq!(
            roller.close(at(120)).map(|r| r.capture_drops),
            Some(50),
            "the next one's"
        );
    }

    #[test]
    fn success_a_rollup_line_parses_back() -> TestResult {
        let rollup = rollup_of(&[sample("a", true)], at(0));
        let line = rollup_line("s1", 7, at(3), &rollup);
        let v: serde_json::Value = serde_json::from_str(line.trim_end())?;
        assert_eq!(v["kind"], KIND_ROLLUP, "{v}");
        let back: Rollup = serde_json::from_value(v["rollup"].clone())?;
        assert_eq!(back, rollup, "the line carries the rollup whole");
        back.check()?;
        Ok(())
    }

    #[test]
    fn success_traffic_groups_by_member_and_codec() {
        let query = TrafficQuery {
            from: at(-3600),
            to: at(3600),
            member: None,
            group_by: vec![Dim::Member, Dim::Codec],
            step_secs: DEFAULT_STEP_SECS,
            limit: DEFAULT_GROUPS,
        };
        let mut traffic = Traffic::default();
        traffic.add(&query, "edge-a", &rollup_of(&[sample("a", true)], at(0)));
        traffic.add(
            &query,
            "edge-b",
            &rollup_of(&[sample("a", true), sample("b", false)], at(0)),
        );
        let json = traffic.json(&query);
        assert_eq!(json["total"]["calls"], 3, "{json}");
        assert_eq!(json["members"], 2, "{json}");
        assert_eq!(
            json["groups"][0]["member"], "edge-b",
            "most calls first: {json}"
        );
        assert_eq!(json["groups"][0]["codec"], "PCMU", "{json}");
    }

    #[test]
    fn success_traffic_groups_by_time_step() {
        let query = TrafficQuery {
            from: at(-7200),
            to: at(7200),
            member: None,
            group_by: vec![Dim::Time],
            step_secs: 3600,
            limit: DEFAULT_GROUPS,
        };
        let mut traffic = Traffic::default();
        traffic.add(
            &query,
            "m",
            &rollup_of(&[sample("a", true)], interval_start(at(0), 60)),
        );
        traffic.add(
            &query,
            "m",
            &rollup_of(&[sample("a", true)], interval_start(at(120), 60)),
        );
        traffic.add(
            &query,
            "m",
            &rollup_of(&[sample("a", true)], interval_start(at(4000), 60)),
        );
        assert_eq!(traffic.groups.len(), 2, "two hours: {:?}", traffic.groups);
        assert_eq!(traffic.total.calls, 3, "{traffic:?}");
    }

    #[test]
    fn success_traffic_totals_equal_whatever_the_grouping() {
        let rollups = [
            (
                "a",
                rollup_of(&[sample("x", true), sample("y", false)], at(0)),
            ),
            ("b", rollup_of(&[sample("z", true)], at(60))),
        ];
        let mut totals = Vec::new();
        for group_by in [vec![], vec![Dim::Member], vec![Dim::NextHop, Dim::Codec]] {
            let query = TrafficQuery {
                from: at(-60),
                to: at(600),
                member: None,
                group_by,
                step_secs: DEFAULT_STEP_SECS,
                limit: DEFAULT_GROUPS,
            };
            let mut traffic = Traffic::default();
            for (m, r) in &rollups {
                traffic.add(&query, m, r);
            }
            totals.push(traffic.total);
        }
        assert!(totals.windows(2).all(|w| w[0] == w[1]), "{totals:?}");
    }

    #[test]
    fn success_a_traffic_question_parses() -> TestResult {
        let q = TrafficQuery::parse(
            &pairs(&[
                ("from", "2026-12-01T00:00:00Z"),
                ("to", "2026-12-02T00:00:00Z"),
                ("member", "edge-a"),
                ("group_by", "member,response_class"),
                ("step_secs", "600"),
                ("limit", "5"),
            ]),
            at(0),
        )?;
        assert_eq!(q.group_by, vec![Dim::Member, Dim::ResponseClass], "{q:?}");
        assert_eq!((q.step_secs, q.limit), (600, 5), "{q:?}");
        assert_eq!(q.member.as_deref(), Some("edge-a"), "{q:?}");
        Ok(())
    }

    #[test]
    fn success_a_bare_traffic_question_is_the_last_hour() -> TestResult {
        let q = TrafficQuery::parse(&[], at(0))?;
        assert_eq!((q.from, q.to), (at(-3600), at(0)), "{q:?}");
        assert!(q.group_by.is_empty(), "{q:?}");
        Ok(())
    }

    #[test]
    fn success_asr_drop_fires_against_the_members_baseline() {
        let input = AlertInput {
            members: vec![member("edge-a", false, "1")],
            recent: BTreeMap::from([("edge-a".to_string(), window(40, 10, 30, 0))]),
            baseline: BTreeMap::from([("edge-a".to_string(), window(400, 360, 30, 0))]),
            recent_secs: 900,
            baseline_secs: 21_600,
            ..AlertInput::default()
        };
        let fired = alerts(&input);
        assert_eq!(fired.len(), 1, "{fired:?}");
        assert_eq!(fired[0].rule, "asr_drop", "{fired:?}");
        assert_eq!(fired[0].recent, Some(0.25), "{fired:?}");
    }

    #[test]
    fn success_mos_drop_fires_on_the_median() {
        let input = AlertInput {
            members: vec![member("edge-a", false, "1")],
            recent: BTreeMap::from([("edge-a".to_string(), window(40, 40, 20, 0))]),
            baseline: BTreeMap::from([("edge-a".to_string(), window(400, 400, 32, 0))]),
            recent_secs: 900,
            baseline_secs: 21_600,
            ..AlertInput::default()
        };
        let fired = alerts(&input);
        assert_eq!(
            fired.iter().map(|a| a.rule).collect::<Vec<_>>(),
            vec!["mos_drop"],
            "{fired:?}"
        );
        assert_eq!(fired[0].recent, Some(3.0), "{fired:?}");
    }

    #[test]
    fn success_drops_rising_fires_on_the_rate() {
        let input = AlertInput {
            members: vec![member("edge-a", false, "1")],
            recent: BTreeMap::from([("edge-a".to_string(), window(0, 0, 0, 900))]),
            baseline: BTreeMap::from([("edge-a".to_string(), window(0, 0, 0, 2160))]),
            recent_secs: 900,
            baseline_secs: 21_600,
            ..AlertInput::default()
        };
        let fired = alerts(&input);
        assert_eq!(
            fired.iter().map(|a| a.rule).collect::<Vec<_>>(),
            vec!["drops_rising"],
            "{fired:?}"
        );
    }

    #[test]
    fn success_silence_and_version_split_fire() {
        let input = AlertInput {
            members: vec![
                member("a", true, "0.5.298"),
                member("b", false, "0.5.299"),
                member("c", false, "0.5.300"),
            ],
            ..AlertInput::default()
        };
        let rules: Vec<&str> = alerts(&input).iter().map(|a| a.rule).collect();
        assert_eq!(
            rules,
            vec!["member_silent", "version_split"],
            "a silent member and a split between those that report: {rules:?}"
        );
    }

    /// A member that went silent on an old build (a host retired during an
    /// upgrade) splits nothing: the members that report run one build.
    #[test]
    fn edge_a_silent_member_on_another_build_is_no_version_split() {
        let input = AlertInput {
            members: vec![
                member("old", true, "0.5.298"),
                member("new", false, "0.5.299"),
            ],
            ..AlertInput::default()
        };
        let rules: Vec<&str> = alerts(&input).iter().map(|a| a.rule).collect();
        assert_eq!(
            rules,
            vec!["member_silent"],
            "only the silence fires: {rules:?}"
        );
    }

    /// A development build of a release's version is another build: the
    /// commit is part of what the rule compares.
    #[test]
    fn success_the_build_is_the_version_and_the_commit() {
        let release =
            serde_json::json!({"build": {"version": "0.5.300", "commit": "0123456789abcdef"}});
        let dev =
            serde_json::json!({"build": {"version": "0.5.300", "commit": "fedcba9876543210"}});
        let bare = serde_json::json!({"build": {"version": "0.5.300", "commit": ""}});
        assert_eq!(
            build_of(&release).as_deref(),
            Some("0.5.300 (0123456789ab)"),
            "version and 12 characters of the commit"
        );
        assert_ne!(
            build_of(&release),
            build_of(&dev),
            "two commits, two builds"
        );
        assert_eq!(
            build_of(&bare).as_deref(),
            Some("0.5.300"),
            "no commit recorded"
        );
        assert_eq!(build_of(&serde_json::json!({})), None, "no version claimed");
    }

    /// The member rules besides silence and the center's own: a clone, a
    /// skewed clock, a token near its end, a forgotten member and a store
    /// that cannot be written each fire once, and a member within every
    /// bound fires nothing.
    #[test]
    fn success_the_member_and_center_rules_fire() {
        let now = at(0);
        let input = AlertInput {
            now,
            members: vec![
                MemberFacts {
                    member: "fine".to_string(),
                    token_expires_at: Some(now + chrono::TimeDelta::days(30)),
                    clock_offset_secs: Some(-59),
                    ..MemberFacts::default()
                },
                MemberFacts {
                    member: "bad".to_string(),
                    token_expires_at: Some(now + chrono::TimeDelta::days(6)),
                    clock_offset_secs: Some(-61),
                    conflict: true,
                    ..MemberFacts::default()
                },
            ],
            center: CenterFacts {
                degraded: Some("No space left on device".to_string()),
                expired: vec![("gone".to_string(), now)],
            },
            ..AlertInput::default()
        };
        let fired: Vec<(String, Option<String>)> = alerts(&input)
            .into_iter()
            .map(|a| (a.rule.to_string(), a.member))
            .collect();
        let want: Vec<(String, Option<String>)> = [
            ("clock_skew", Some("bad")),
            ("token_expiring", Some("bad")),
            ("identity_conflict", Some("bad")),
            ("member_expired", Some("gone")),
            ("center_degraded", None),
        ]
        .iter()
        .map(|(r, m)| ((*r).to_string(), m.map(str::to_string)))
        .collect();
        assert_eq!(fired, want, "each rule once, the member within bounds none");
    }

    /// An expired token says so, and names the time.
    #[test]
    fn edge_an_expired_token_is_named_expired() {
        let now = at(0);
        let input = AlertInput {
            now,
            members: vec![MemberFacts {
                member: "late".to_string(),
                token_expires_at: Some(at(-60)),
                ..MemberFacts::default()
            }],
            ..AlertInput::default()
        };
        let fired = alerts(&input);
        assert_eq!(fired.len(), 1, "one alert: {fired:?}");
        assert!(
            fired[0].detail.contains("expired at"),
            "the detail says expired: {}",
            fired[0].detail
        );
    }

    #[test]
    fn success_an_alert_question_parses() -> TestResult {
        let q = AlertQuery::parse(&pairs(&[("recent_mins", "5"), ("baseline_hours", "24")]))?;
        assert_eq!((q.recent_mins, q.baseline_hours), (5, 24), "{q:?}");
        let (recent, baseline) = q.starts(at(0));
        assert_eq!((recent, baseline), (at(-300), at(-300 - 86_400)), "{q:?}");
        Ok(())
    }

    #[test]
    fn success_response_classes() {
        assert_eq!(
            [Some(200), Some(486), Some(503), Some(603), Some(302), None].map(response_class),
            ["2xx", "4xx", "5xx", "6xx", "3xx", NONE].map(str::to_string),
            "one class per hundred"
        );
    }

    // FAILURE

    #[test]
    fn failure_more_answered_than_calls_is_refused() {
        let counts = Counts {
            calls: 1,
            answered: 2,
            ner_ok: 2,
            ..Counts::default()
        };
        assert!(counts.check().is_err(), "answered past calls");
    }

    #[test]
    fn failure_answered_but_not_completed_is_refused() {
        let counts = Counts {
            calls: 2,
            answered: 2,
            ner_ok: 1,
            ..Counts::default()
        };
        assert!(counts.check().is_err(), "an answered call is completed");
    }

    #[test]
    fn failure_a_bin_past_the_histogram_is_refused() {
        let mut counts = Counts {
            calls: 1,
            answered: 1,
            ner_ok: 1,
            ..Counts::default()
        };
        counts.mos.insert(41, 1);
        assert!(
            counts
                .check()
                .err()
                .is_some_and(|e| e.contains("mos bin 41")),
            "{counts:?}"
        );
    }

    #[test]
    fn failure_more_setup_times_than_answered_calls_is_refused() {
        let mut counts = Counts {
            calls: 3,
            answered: 1,
            ner_ok: 1,
            ..Counts::default()
        };
        counts.setup_ms.insert(2, 2);
        assert!(
            counts.check().err().is_some_and(|e| e.contains("setup_ms")),
            "{counts:?}"
        );
    }

    #[test]
    fn failure_a_bin_given_twice_is_refused() {
        let line = r#"{"calls":2,"answered":2,"ner_ok":2,"answered_ms":0,"setup_ms":[[3,1],[3,1]],
            "retransmits":0,"packets":0,"lost":0}"#;
        let got = serde_json::from_str::<Counts>(line);
        assert!(
            got.is_err_and(|e| e.to_string().contains("twice")),
            "a bin counted twice"
        );
    }

    #[test]
    fn success_histograms_read_back_from_a_json_value() -> TestResult {
        let mut counts = Counts::default();
        counts.add_call(&sample("x", true));
        let value = serde_json::to_value(&counts)?;
        assert_eq!(value["mos"], serde_json::json!([[31, 1]]), "{value}");
        let back: Counts = serde_json::from_value(value)?;
        assert_eq!(back, counts, "a value the intake holds reads back");
        Ok(())
    }

    #[test]
    fn failure_a_bad_finding_id_is_refused() {
        let mut counts = Counts {
            calls: 1,
            ner_ok: 0,
            ..Counts::default()
        };
        counts.findings.insert("no media".to_string(), 1);
        assert!(
            counts
                .check()
                .err()
                .is_some_and(|e| e.contains("finding id")),
            "{counts:?}"
        );
    }

    #[test]
    fn failure_too_many_finding_ids_are_refused() {
        let mut counts = Counts {
            calls: 40,
            ..Counts::default()
        };
        for n in 0..=MAX_FINDINGS {
            counts.findings.insert(format!("f{n}"), 1);
        }
        assert!(counts.check().is_err(), "past {MAX_FINDINGS}");
    }

    #[test]
    fn failure_a_rollup_of_zero_seconds_is_refused() {
        let mut rollup = rollup_of(&[sample("a", true)], at(0));
        rollup.secs = 0;
        assert!(
            rollup.check().err().is_some_and(|e| e.contains("secs 0")),
            "{rollup:?}"
        );
    }

    #[test]
    fn failure_a_key_given_twice_is_refused() {
        let mut rollup = rollup_of(&[sample("a", true)], at(0));
        rollup.buckets.push(rollup.buckets[0].clone());
        assert!(
            rollup.check().err().is_some_and(|e| e.contains("twice")),
            "{rollup:?}"
        );
    }

    #[test]
    fn failure_an_empty_value_is_refused() {
        let mut rollup = rollup_of(&[sample("a", true)], at(0));
        rollup.buckets[0].key.codec.clear();
        assert!(
            rollup.check().err().is_some_and(|e| e.contains("bucket 1")),
            "{rollup:?}"
        );
    }

    #[test]
    fn failure_too_many_buckets_are_refused() {
        let mut rollup = rollup_of(&[sample("a", true)], at(0));
        let bucket = rollup.buckets[0].clone();
        rollup.buckets = (0..=MAX_BUCKETS)
            .map(|n| {
                let mut b = bucket.clone();
                b.key.next_hop = format!("h{n}");
                b
            })
            .collect();
        assert!(
            rollup.check().err().is_some_and(|e| e.contains("buckets")),
            "{} buckets",
            rollup.buckets.len()
        );
    }

    #[test]
    fn failure_an_unknown_dimension_is_refused_with_the_list() {
        let refused = TrafficQuery::parse(&pairs(&[("group_by", "caller")]), at(0));
        assert!(
            refused
                .as_ref()
                .err()
                .is_some_and(|e| e.contains("next_hop")),
            "{refused:?}"
        );
    }

    #[test]
    fn failure_a_dimension_named_twice_is_refused() {
        let refused = TrafficQuery::parse(&pairs(&[("group_by", "codec,codec")]), at(0));
        assert!(refused.is_err(), "{refused:?}");
    }

    #[test]
    fn failure_an_unknown_parameter_is_refused() {
        let refused = TrafficQuery::parse(&pairs(&[("call_id", "x")]), at(0));
        assert!(
            refused
                .as_ref()
                .err()
                .is_some_and(|e| e.contains("group_by")),
            "{refused:?}"
        );
    }

    #[test]
    fn failure_a_backward_window_is_refused() {
        let refused = TrafficQuery::parse(
            &pairs(&[
                ("from", "2026-12-02T00:00:00Z"),
                ("to", "2026-12-01T00:00:00Z"),
            ]),
            at(0),
        );
        assert!(
            refused.as_ref().err().is_some_and(|e| e.contains("after")),
            "{refused:?}"
        );
    }

    #[test]
    fn failure_a_window_past_a_month_is_refused() {
        let refused = TrafficQuery::parse(
            &pairs(&[
                ("from", "2026-01-01T00:00:00Z"),
                ("to", "2026-12-01T00:00:00Z"),
            ]),
            at(0),
        );
        assert!(refused.is_err(), "{refused:?}");
    }

    #[test]
    fn failure_a_bad_alert_parameter_is_refused() {
        for bad in [
            ("recent_mins", "0"),
            ("baseline_hours", "169"),
            ("recent_mins", "x"),
            ("window", "1"),
        ] {
            let refused = AlertQuery::parse(&pairs(&[bad]));
            assert!(refused.is_err(), "{bad:?}: {refused:?}");
        }
    }

    #[test]
    fn failure_a_traffic_parameter_given_twice_is_refused() {
        let refused = TrafficQuery::parse(&pairs(&[("limit", "1"), ("limit", "2")]), at(0));
        assert!(refused.is_err(), "{refused:?}");
    }

    // EDGE

    #[test]
    fn edge_calls_past_the_bucket_cap_go_to_other() {
        let mut roller = Roller::new(60, at(0), 0);
        for n in 0..=MAX_BUCKETS + 5 {
            roller.count(&format!("c{n}"), at(0), &sample(&format!("h{n}"), true));
        }
        let rollup = roller
            .close(at(60))
            .unwrap_or_else(|| rollup_of(&[], at(0)));
        assert_eq!(rollup.buckets.len(), MAX_BUCKETS + 1, "the cap and other");
        assert_eq!(
            rollup.total().calls,
            (MAX_BUCKETS + 6) as u64,
            "no call is lost"
        );
        assert!(
            rollup.check().is_ok(),
            "a capped rollup passes the center's checks"
        );
        let other = rollup.buckets.iter().find(|b| b.key == BucketKey::other());
        assert_eq!(other.map(|b| b.counts.calls), Some(6), "{rollup:?}");
    }

    #[test]
    fn edge_a_known_key_keeps_its_bucket_past_the_cap() {
        let mut roller = Roller::new(60, at(0), 0);
        for n in 0..MAX_BUCKETS {
            roller.count(&format!("c{n}"), at(0), &sample(&format!("h{n}"), true));
        }
        roller.count("again", at(0), &sample("h0", true));
        let rollup = roller
            .close(at(60))
            .unwrap_or_else(|| rollup_of(&[], at(0)));
        assert!(
            rollup.buckets.iter().all(|b| b.key != BucketKey::other()),
            "no other bucket"
        );
    }

    #[test]
    fn edge_a_quiet_interval_sends_nothing() {
        let mut roller = Roller::new(60, at(0), 5);
        assert!(roller.close(at(60)).is_none(), "no call and no drop");
    }

    #[test]
    fn edge_a_counter_that_went_back_counts_no_drop() {
        let mut roller = Roller::new(60, at(0), 500);
        roller.note_drops(10);
        assert!(
            roller.close(at(60)).is_none(),
            "a reset counter is not drops"
        );
    }

    #[test]
    fn edge_setup_bins_at_and_past_the_bounds() {
        assert_eq!(setup_bin(0), 0, "zero");
        assert_eq!(setup_bin(100), 0, "at the first bound");
        assert_eq!(setup_bin(101), 1, "just past it");
        assert_eq!(setup_bin(30_000), 11, "at the last bound");
        assert_eq!(usize::from(setup_bin(30_001)), SETUP_BINS - 1, "overflow");
    }

    #[test]
    fn edge_a_percentile_in_overflow_is_null_and_counted() {
        let mut counts = Counts::default();
        let mut s = sample("x", true);
        s.setup_ms = Some(45_000);
        counts.add_call(&s);
        let view = counts.view();
        assert!(view["setup_ms"]["p50"].is_null(), "{view}");
        assert_eq!(view["setup_ms"]["over_max"], 1, "{view}");
    }

    #[test]
    fn edge_mos_bins_clamp_to_the_scale() {
        assert_eq!(
            (mos_bin(0.0), mos_bin(1.0), mos_bin(5.0), mos_bin(9.9)),
            (0, 0, 40, 40),
            "clamped"
        );
        assert_eq!(mos_bin(4.149), 31, "nearest tenth");
    }

    #[test]
    fn edge_rates_of_no_call_are_null() {
        let view = Counts::default().view();
        for field in ["asr", "ner", "acd_secs", "loss_pct"] {
            assert!(view[field].is_null(), "{field}: {view}");
        }
    }

    /// A rollup value holding a C0 or C1 control character is refused at
    /// the center, and a member never sends one: it cleans the `To` host a
    /// SIP sender wrote before it cuts it.
    #[test]
    fn failure_a_control_character_in_a_value_is_refused() {
        for bad in ["a\u{1b}[2J", "a\u{9b}b", "a\u{7f}"] {
            let mut rollup = rollup_of(&[sample("a", true)], at(0));
            rollup.buckets[0].key.to_domain = bad.to_string();
            assert!(
                rollup
                    .check()
                    .err()
                    .is_some_and(|e| e.contains("bucket 1") && e.contains("control")),
                "{bad:?} is refused, naming the bucket"
            );
        }
        assert_eq!(
            cut("evil\u{1b}[2J.example"),
            "evil\u{FFFD}[2J.example",
            "the member sends U+FFFD in place of the escape"
        );
    }

    #[test]
    fn edge_a_value_is_cut_at_a_character_boundary() {
        let long = "é".repeat(MAX_VALUE_BYTES);
        let cut = cut(&long);
        assert!(
            cut.len() <= MAX_VALUE_BYTES && cut.chars().all(|c| c == 'é'),
            "{}",
            cut.len()
        );
    }

    #[test]
    fn edge_traffic_leaves_out_rollups_outside_the_window_and_member() {
        let query = TrafficQuery {
            from: at(0),
            to: at(60),
            member: Some("a".to_string()),
            group_by: vec![],
            step_secs: DEFAULT_STEP_SECS,
            limit: DEFAULT_GROUPS,
        };
        let mut traffic = Traffic::default();
        traffic.add(&query, "a", &rollup_of(&[sample("x", true)], at(0)));
        traffic.add(&query, "a", &rollup_of(&[sample("x", true)], at(60)));
        traffic.add(&query, "b", &rollup_of(&[sample("x", true)], at(0)));
        assert_eq!(
            (traffic.rollups, traffic.total.calls),
            (1, 1),
            "from included, to not, one member"
        );
    }

    #[test]
    fn edge_groups_past_the_limit_are_summed_in_other() {
        let query = TrafficQuery {
            from: at(-60),
            to: at(600),
            member: None,
            group_by: vec![Dim::NextHop],
            step_secs: DEFAULT_STEP_SECS,
            limit: 2,
        };
        let mut traffic = Traffic::default();
        let calls: Vec<CallSample> = ["a", "b", "c", "d"]
            .iter()
            .map(|h| sample(h, true))
            .collect();
        traffic.add(&query, "m", &rollup_of(&calls, at(0)));
        let json = traffic.json(&query);
        assert_eq!(json["groups"].as_array().map(Vec::len), Some(2), "{json}");
        assert_eq!(json["other"]["calls"], 2, "{json}");
        assert_eq!(json["other"]["groups"], 2, "{json}");
    }

    #[test]
    fn edge_alerts_need_enough_calls() {
        let input = AlertInput {
            members: vec![member("a", false, "1")],
            recent: BTreeMap::from([("a".to_string(), window(MIN_RECENT_CALLS - 1, 0, 0, 0))]),
            baseline: BTreeMap::from([("a".to_string(), window(1000, 1000, 40, 0))]),
            recent_secs: 900,
            baseline_secs: 21_600,
            ..AlertInput::default()
        };
        assert!(alerts(&input).is_empty(), "too few recent calls to judge");
    }

    #[test]
    fn edge_an_asr_fall_of_exactly_the_threshold_does_not_fire() {
        let input = AlertInput {
            members: vec![member("a", false, "1")],
            recent: BTreeMap::from([("a".to_string(), window(100, 50, 30, 0))]),
            baseline: BTreeMap::from([("a".to_string(), window(100, 60, 30, 0))]),
            recent_secs: 900,
            baseline_secs: 21_600,
            ..AlertInput::default()
        };
        assert!(
            alerts(&input).is_empty(),
            "a fall of 0.10 is not more than 0.10"
        );
    }

    #[test]
    fn edge_drops_with_no_baseline_fire_once_past_the_minimum() {
        let input = AlertInput {
            members: vec![member("a", false, "1")],
            recent: BTreeMap::from([("a".to_string(), window(0, 0, 0, MIN_RECENT_DROPS))]),
            baseline: BTreeMap::new(),
            recent_secs: 900,
            baseline_secs: 21_600,
            ..AlertInput::default()
        };
        assert_eq!(alerts(&input).len(), 1, "drops where there were none");
    }

    #[test]
    fn edge_one_version_across_the_fleet_is_no_split() {
        let input = AlertInput {
            members: vec![member("a", false, "1"), member("b", false, "1")],
            ..AlertInput::default()
        };
        assert!(alerts(&input).is_empty(), "one version");
    }

    /// The largest rollup a member sends: every bucket of the cap and the
    /// other bucket, each with every setup and MOS bin and every finding,
    /// and values of the longest length. Measured, and held under 160 KiB
    /// so a day of them at the default interval is bounded per member.
    #[test]
    fn edge_the_largest_rollup_line_is_measured() {
        let mut counts = Counts {
            calls: 1_000_000,
            answered: 900_000,
            ner_ok: 950_000,
            answered_ms: u64::MAX / 2,
            retransmits: 123_456,
            packets: 987_654_321,
            lost: 1_234_567,
            ..Counts::default()
        };
        for bin in 0..SETUP_BINS {
            counts.setup_ms.insert(bin as u8, 60_000);
        }
        for bin in 0..MOS_BINS {
            counts.mos.insert(bin as u8, 20_000);
        }
        for id in [
            "one_way_audio",
            "no_media",
            "nat_mismatch",
            "asymmetry",
            "late_media",
            "finding",
        ] {
            counts.findings.insert(id.to_string(), 50_000);
        }
        let long = "x".repeat(MAX_VALUE_BYTES);
        let mut buckets: Vec<Bucket> = (0..MAX_BUCKETS)
            .map(|n| Bucket {
                key: BucketKey {
                    next_hop: format!("{n:03}{}", &long[3..]),
                    to_domain: long.clone(),
                    response_class: "2xx".to_string(),
                    codec: long.clone(),
                },
                counts: counts.clone(),
            })
            .collect();
        buckets.push(Bucket {
            key: BucketKey::other(),
            counts,
        });
        let rollup = Rollup {
            start: at(0),
            secs: DEFAULT_ROLLUP_SECS,
            capture_drops: u64::MAX,
            buckets,
        };
        assert!(
            rollup.check().is_ok(),
            "the largest rollup passes the center's checks"
        );
        let line = rollup_line("0123456789abcdef0123456789abcdef", u64::MAX, at(0), &rollup);
        let per_day = line.len() as u64 * 86_400 / DEFAULT_ROLLUP_SECS;
        stderr_line!(
            "largest rollup line: {} B; per member per day: {per_day} B",
            line.len()
        );
        assert!(line.len() < 160 * 1024, "{} B", line.len());
        assert!(
            line.len() < super::super::fleet_calls::MAX_DELIVERY_BYTES,
            "one rollup fits a delivery"
        );
    }

    #[test]
    fn edge_an_empty_group_by_is_one_total() -> TestResult {
        let q = TrafficQuery::parse(&pairs(&[("group_by", "")]), at(0))?;
        assert!(q.group_by.is_empty(), "{q:?}");
        Ok(())
    }
}
