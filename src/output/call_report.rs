// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Comprehensive single-call diagnosis report.
//!
//! Generates a detailed report for a single SIP dialog including timing,
//! SIP transactions, media streams, and diagnosed issues. Available in
//! text, JSON, and Markdown formats.

use std::fmt::Write;

use crate::rtp::bands::AudioLimits;
use crate::rtp::diagnosis::MediaDiagnosis;
use crate::rtp::stream::RtpStream;
use crate::sip::diagnosis::{
    AbandonedKind, AuthLoopKind, RegistrationFailureKind, SignalingDiagnosis, diagnose_signaling,
    registration_rejection_headline,
};
use crate::sip::dialog::{DialogState, SipDialog};

/// Output format for the call report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    /// Plain text format, suitable for pasting into tickets.
    Text,
    /// Structured JSON with all fields.
    Json,
    /// Markdown with headers and tables.
    Markdown,
}

/// Generate a comprehensive single-call report.
///
/// Produces a detailed analysis of one SIP dialog including:
/// - Call identification and result
/// - Transaction timing (PDD, setup, ring, teardown)
/// - SIP transaction flow
/// - SIPREC recording metadata, when a recorder described the call
/// - Media stream quality metrics
/// - Diagnosed issues
///
/// The output format is selected by `format`.
///
/// # Arguments
///
/// * `dialog` — The dialog to report on.
/// * `streams` — RTP streams associated with the dialog.
/// * `diagnosis` — Pre-computed media diagnosis whose hints populate the
///   issues section.
/// * `format` — Text, JSON (delegates to `super::json::dialog_to_json`),
///   or Markdown.
/// * `delay` — The one-way delay the MOS figures rest on.
/// * `limits` — Where loss and jitter begin to be bad, the run's own.
///
/// # Returns
///
/// The complete report as a `String`; pure — nothing is printed.
pub fn generate_call_report(
    dialog: &SipDialog,
    streams: &[&RtpStream],
    diagnosis: &MediaDiagnosis,
    format: ReportFormat,
    delay: crate::rtp::quality::MosDelay<'_>,
    limits: AudioLimits,
) -> String {
    // The text forms quote captured headers, and are read on a terminal.
    let text = match format {
        ReportFormat::Json => {
            return super::json::dialog_to_json(dialog, streams, diagnosis, delay);
        }
        ReportFormat::Text => generate_text_report(dialog, streams, diagnosis, delay, limits),
        ReportFormat::Markdown => {
            generate_markdown_report(dialog, streams, diagnosis, delay, limits)
        }
    };
    crate::text::terminal_block(&text).into_owned()
}

// ── Media quality rendering ──────────────────────────────────────────

/// A stream's MOS figures, read from the projection REST and MCP serialize.
///
/// Taken from [`crate::output::model::StreamSummary`] rather than computed
/// here, so the report and the API cannot print different numbers for one
/// stream. A MOS with no published or declared impairment value behind it
/// is reported as unknown: the placeholder figure reads as a measurement.
struct StreamQuality {
    /// The stream as `GET /v1/streams` reports it.
    summary: crate::output::model::StreamSummary,
}

impl StreamQuality {
    /// Project `stream` on the capture's delay basis.
    fn of(stream: &RtpStream, delay: crate::rtp::quality::MosDelay<'_>) -> Self {
        Self {
            summary: crate::output::model::StreamSummary::of(stream, delay),
        }
    }

    /// The narrowband MOS, or `unknown` when it rests on no published value.
    fn mos_cell(&self) -> String {
        if self.summary.mos_grounded {
            format!("{:.2}", self.summary.mos)
        } else {
            "unknown".to_string()
        }
    }

    /// The wideband score with its listening context, the reason there is
    /// none, or `-` for a stream nobody scores wideband.
    fn wideband_cell(&self) -> String {
        match (
            self.summary.mos_wideband,
            self.summary.mos_wideband_context.as_deref(),
            self.summary.mos_wideband_unavailable.as_deref(),
        ) {
            (Some(mos), Some(context), _) => format!("{mos:.2} ({context})"),
            (_, _, Some(reason)) => format!("n/a ({reason})"),
            _ => "-".to_string(),
        }
    }

    /// The text report's `mos=` fields.
    fn text(&self) -> String {
        let mut out = if self.summary.mos_grounded {
            format!("mos={:.2} R={:.1}", self.summary.mos, self.summary.r_factor)
        } else {
            format!("mos=unknown ({})", self.summary.mos_grounding)
        };
        let wideband = self.wideband_cell();
        if wideband != "-" {
            out.push_str(&format!(" MOS_CQEW={wideband}"));
        }
        out
    }
}

// ── Signaling diagnosis rendering ──────────────────────────────────

/// What the issues section says of a call whose only issues are in its
/// signaling, listed in the section after it.
const NO_MEDIA_ISSUES: &str = "None in the media; see the signaling issues below";

/// One signaling detection, ready for either output format.
struct SignalingIssue {
    /// What happened.
    head: String,
    /// What the answer that ended the call usually means, when it has a text.
    meaning: Option<&'static str>,
    /// The messages it was read from.
    evidence: String,
}

/// What a final answer of `code` usually means: the text
/// `explain_response_code` gives, without the code and reason it opens with.
fn meaning_of(code: u16) -> Option<&'static str> {
    let text = crate::sip::explain_response_code(code)?;
    Some(text.split_once(" \u{2014} ").map_or(text, |(_, rest)| rest))
}

/// What is wrong with the media: bad loss and jitter of each stream, then the
/// hints of the diagnosis.
fn media_issues(
    streams: &[&RtpStream],
    diagnosis: &MediaDiagnosis,
    limits: AudioLimits,
) -> Vec<String> {
    streams
        .iter()
        .flat_map(|s| crate::sip::problems::audio_faults(s, limits))
        .chain(diagnosis.hints.iter().cloned())
        .collect()
}

/// The headline of the first signaling detection of `dialog`, as the report
/// writes it.
#[cfg(feature = "tui")]
pub(crate) fn first_signaling_issue(dialog: &SipDialog) -> Option<String> {
    signaling_findings(dialog)
        .into_iter()
        .next()
        .map(|issue| issue.head)
}

/// One [`SignalingIssue`] per signaling detection.
///
/// Shared rather than written twice: the text and Markdown reports differ only in
/// their bullet syntax, and two copies of the evidence formatting would be two
/// places for "which messages" to drift out of agreement — which is exactly the
/// class of defect the rest of this release was spent removing.
fn signaling_findings(dialog: &SipDialog) -> Vec<SignalingIssue> {
    let diag = diagnose_signaling(&dialog.messages);
    let mut out = Vec::new();

    if let Some(f) = &diag.final_failure {
        let mut head = format!("Final failure: {} {}", f.code, f.reason_phrase);
        // The Reason header is why this detection carries it at all: a bare 503
        // says nothing, `Q.850;cause=34` says the trunk is full.
        if let Some(r) = &f.reason_header {
            head.push_str(&format!(" [Reason: {r}]"));
        }
        if let Some(w) = &f.warning {
            head.push_str(&format!(" [Warning: {w}]"));
        }
        out.push(SignalingIssue {
            head,
            meaning: meaning_of(f.code),
            evidence: evidence_label(dialog, &f.evidence),
        });
    }

    let others = other_findings(dialog, &diag);
    out.extend(others.into_iter().map(|(head, evidence)| SignalingIssue {
        head,
        meaning: None,
        evidence,
    }));
    out
}

/// One `(headline, evidence)` pair for each signaling detection after the
/// final failure.
fn other_findings(dialog: &SipDialog, diag: &SignalingDiagnosis) -> Vec<(String, String)> {
    let mut out = Vec::new();

    if let Some(a) = &diag.auth_loop {
        let shape = match a.kind {
            AuthLoopKind::CredentialFailure => {
                "credentials sent and rejected each time — wrong password"
            }
            AuthLoopKind::SilentDrop => {
                "no Authorization header ever sent — client not attempting the \
                 challenge, or a proxy stripping it"
            }
        };
        out.push((
            format!("Authentication loop: {} challenges, {shape}", a.challenges),
            evidence_label(dialog, &a.evidence),
        ));
    }

    if let Some(r) = &diag.retransmissions {
        out.push((
            format!(
                "No response to {}: {} transmissions over {:.1}s",
                r.method, r.count, r.span_sec
            ),
            evidence_label(dialog, &r.evidence),
        ));
    }

    if let Some(a) = &diag.ack_missing {
        out.push((
            format!(
                "INVITE answered but never acknowledged: no ACK in {:.1}s, answer sent \
                 {} time(s)",
                a.waited_sec, a.answer_transmissions
            ),
            evidence_label(dialog, &a.evidence),
        ));
    }

    if let Some(a) = &diag.abandoned {
        // The wording carries the whole distinction. "Canceled" is something
        // that happened; "no final response" is something that did not get
        // recorded, and a report that renders them alike hands the reader a
        // conclusion the capture does not support.
        let head = match a.kind {
            AbandonedKind::Canceled => {
                format!(
                    "Canceled by caller after {:.1}s, before any final response",
                    a.elapsed_sec
                )
            }
            AbandonedKind::NoFinalResponse => format!(
                "No final response after {:.1}s — OUTCOME UNKNOWN, not a failure: the \
                 capture may have ended while the call was still up",
                a.elapsed_sec
            ),
        };
        out.push((head, evidence_label(dialog, &a.evidence)));
    }

    if let Some(p) = &diag.post_dial_delay {
        out.push((
            format!(
                "Post-dial delay {:.1}s to the first {} (threshold {:.1}s) — the caller \
                 hears silence for that interval",
                p.delay_sec, p.responded_with, p.threshold_sec
            ),
            evidence_label(dialog, &p.evidence),
        ));
    }

    if let Some(r) = &diag.registration_failure {
        let head = match r.kind {
            // Rendered by the diagnosis module, not restated here. This report
            // used to carry its own copy of the sentence, and the copy said
            // "the endpoint is offline" for every status code — as did the
            // hint it was duplicating. One renderer means the two cannot
            // disagree about what a rejection meant.
            RegistrationFailureKind::Rejected => {
                registration_rejection_headline(r, &dialog.messages)
            }
            RegistrationFailureKind::ShortenedExpiry => format!(
                "Registration granted {}s against {}s requested — re-registers sooner \
                 than intended",
                r.granted_expiry_sec.unwrap_or_default(),
                r.requested_expiry_sec.unwrap_or_default()
            ),
        };
        out.push((head, evidence_label(dialog, &r.evidence)));
    }

    // An ICMP error quoting one of this dialog's requests is the strongest
    // statement a capture can make about reachability: not "nothing came back"
    // but "a router said this host is not there". Name the reporter separately
    // from the unreachable endpoint — they are different machines, and blaming
    // the router would send someone to the wrong device.
    if let Some(i) = &diag.icmp_unreachable {
        out.push((
            format!(
                "ICMP {}: {} unreachable{}, reported by {}",
                i.description,
                i.unreachable_endpoint,
                if i.errors > 1 {
                    format!(" ({} times)", i.errors)
                } else {
                    String::new()
                },
                i.reported_by
            ),
            evidence_label(dialog, &i.evidence),
        ));
    }

    // The two witnesses SRC2 exists to compare. HEP is the proxy's account of
    // what it did; the wire is what actually left the box. Every clause names
    // the source beside the value, and there is no "expected"/"actual" pair,
    // because the mirror usually arrives FIRST and a line shaped "the wire is
    // missing X" would hand the account under investigation the authority the
    // wire capture exists to withhold.
    if let Some(s) = &diag.source_disagreement {
        let mut head = format!(
            "Capture sources disagree: {} matched on both",
            plural_messages(s.agreed)
        );
        if !s.mirror_only.is_empty() {
            let _ = write!(
                head,
                ", {} only the HEP mirror reported ({})",
                plural_messages(s.mirror_only.len()),
                name_messages(&s.mirror_only)
            );
        }
        if !s.wire_only.is_empty() {
            let _ = write!(
                head,
                ", {} only the wire carried ({})",
                plural_messages(s.wire_only.len()),
                name_messages(&s.wire_only)
            );
        }
        for d in &s.sdp_differs {
            let _ = write!(
                head,
                "; {} #{} advertises {} on the mirror and {} on the wire",
                d.summary,
                d.mirror_index,
                endpoint_list(&d.mirror),
                endpoint_list(&d.wire)
            );
        }
        out.push((head, evidence_label(dialog, &s.evidence)));
    }

    out
}

/// `1 message` / `4 messages`, so a report never reads "1 messages".
fn plural_messages(n: usize) -> String {
    if n == 1 {
        "1 message".to_string()
    } else {
        format!("{n} messages")
    }
}

/// Name the messages one witness carried alone, `200 OK #2`-style.
///
/// Not capped, unlike the plain-language hint the same finding renders: a hint
/// is one line in a TUI row and an MCP payload, and this is the report a
/// reader opened to see the whole list.
fn name_messages(items: &[crate::sip::diagnosis::UnwitnessedMessage]) -> String {
    items
        .iter()
        .map(|item| format!("{} #{}", item.summary, item.index))
        .collect::<Vec<_>>()
        .join(", ")
}

/// One witness's media endpoints, or the fact that its copy carried no SDP —
/// which is itself a disagreement and must not render as an empty gap.
fn endpoint_list(endpoints: &[String]) -> String {
    if endpoints.is_empty() {
        "no SDP".to_string()
    } else {
        endpoints.join(", ")
    }
}

/// Render evidence indices as something a reader can act on.
///
/// The JSON surface emits bare indices because a machine will join them against
/// the message list. A report pasted into a ticket has no such list to hand, so
/// "messages 1, 3, 5" would send the reader back to the capture to find out what
/// those were. Each index is labeled with what the message actually is.
fn evidence_label(dialog: &SipDialog, indices: &[usize]) -> String {
    let parts: Vec<String> = indices
        .iter()
        .map(|&i| match dialog.messages.get(i) {
            Some(m) => format!("#{i} {}", m.label()),
            // An index outside the list would mean the diagnosis and the dialog
            // disagree about the message set. Say so rather than dropping it.
            None => format!("#{i} (out of range)"),
        })
        .collect();
    parts.join(", ")
}

// ── Text format ─────────────────────────────────────────────────────

/// Generate the plain-text call report: identification header, timing,
/// transaction flow, media streams (with burst/gap loss analysis), and
/// diagnosed issues.
fn generate_text_report(
    dialog: &SipDialog,
    streams: &[&RtpStream],
    diagnosis: &MediaDiagnosis,
    delay: crate::rtp::quality::MosDelay<'_>,
    limits: AudioLimits,
) -> String {
    let mut out = String::with_capacity(2048);

    // Header
    let _ = writeln!(out, "Call Report: {}", dialog.call_id);
    let _ = writeln!(out, "{}", "\u{2550}".repeat(40));

    // Identification
    let duration_sec = dialog.duration().num_seconds();
    let _ = writeln!(
        out,
        "Time:       {} -> {} ({}s)",
        dialog.earliest_message_at.format("%Y-%m-%d %H:%M:%S"),
        dialog.latest_message_at.format("%H:%M:%S"),
        duration_sec,
    );

    let from_str = match (&dialog.from_display, &dialog.from_user) {
        (Some(display), Some(user)) => format!("\"{display}\" <sip:{user}@...>"),
        (None, Some(user)) => format!("<sip:{user}@...>"),
        _ => "-".to_string(),
    };
    let _ = writeln!(out, "From:       {from_str}");

    let to_str = match (&dialog.to_display, &dialog.to_user) {
        (Some(display), Some(user)) => format!("\"{display}\" <sip:{user}@...>"),
        (None, Some(user)) => format!("<sip:{user}@...>"),
        _ => "-".to_string(),
    };
    let _ = writeln!(out, "To:         {to_str}");

    let result_str = match dialog.state() {
        DialogState::Completed => "Completed (BYE)".to_string(),
        DialogState::Canceled => "Canceled".to_string(),
        DialogState::Failed => "Failed".to_string(),
        DialogState::InCall => "In Progress".to_string(),
        other => format!("{other:?}"),
    };
    let _ = writeln!(out, "Result:     {result_str}");
    // WHY it ended, when anything on the wire said so. "Completed (BYE)" is
    // the same line for a call that cleared normally and one the far end
    // dropped because it was out of order, and only the second closes a
    // ticket. Omitted, not blanked: a `Cause: -` on every call is a column of
    // dashes that trains a reader to skip the one row that is filled in.
    if let Some(t) = crate::sip::termination::detect_termination(&dialog.messages) {
        let _ = writeln!(out, "Cause:      {}", t.summary());
    }
    if !dialog.tags.is_empty() {
        let _ = writeln!(out, "Tags:       {}", dialog.tags.join(", "));
    }
    if let Some(frame) = dialog.first_frame.as_ref() {
        // Where this call opened in the capture, as `<source>#<ordinal>@<digest>`.
        // The same pointer the JSON, REST and MCP surfaces carry: copy it to
        // `sipnab --show-frame` to pull the exact bytes, so the human report
        // can be traced to the wire like every machine-read answer. Omitted,
        // not blank, when the dialog has no frame (a live capture stamps none).
        let _ = writeln!(out, "Frame:      {frame}");
    }

    // Timing section
    let _ = writeln!(out);
    let _ = writeln!(out, "Timing:");
    let _ = writeln!(
        out,
        "  PDD:        {}",
        format_timing_ms(dialog.timing.pdd_ms())
    );
    let _ = writeln!(
        out,
        "  Setup:      {}",
        format_timing_ms(dialog.timing.setup_ms())
    );
    let _ = writeln!(
        out,
        "  Ring:       {}",
        format_timing_ms(dialog.timing.ring_ms())
    );
    let _ = writeln!(
        out,
        "  Teardown:   {}",
        format_timing_ms(dialog.timing.teardown_ms())
    );
    let _ = writeln!(out, "  Retransmits: {}", dialog.timing.total_retransmits());

    // SIP transactions section
    let _ = writeln!(out);
    let _ = writeln!(out, "SIP Transactions:");
    write_transaction_flow(&mut out, dialog);

    // SIPREC recording metadata, before the streams because it says what they
    // are: which of them a recorder was told about and whose they are. The
    // same block `--report` prints, from the same function.
    if let Some(block) = super::dialog_report::siprec_block(dialog) {
        let _ = writeln!(out);
        out.push_str(&block);
    }

    // Media streams section
    let _ = writeln!(out);
    let _ = writeln!(out, "Media Streams:");
    if streams.is_empty() {
        let _ = writeln!(out, "  None");
    } else {
        for stream in streams {
            let total = stream.packet_count + stream.lost_packets;
            let loss_pct = if total > 0 {
                (stream.lost_packets as f64 / total as f64) * 100.0
            } else {
                0.0
            };
            let codec = stream.codec.as_deref().unwrap_or("?");
            let from_to = format!("{}->{}", stream.key.src.ip(), stream.key.dst.ip());
            let quality = StreamQuality::of(stream, delay);
            let _ = writeln!(
                out,
                "  RTP {from_to} {codec} SSRC=0x{:08x} pkts={} jitter={:.0}ms loss={loss_pct:.1}% {}",
                stream.key.ssrc,
                stream.packet_count,
                stream.jitter,
                quality.text(),
            );
            // Burst/gap analysis for loss pattern characterization
            if let Some(bg) = stream.burst_gap_analysis() {
                if bg.is_bursty {
                    let _ = writeln!(
                        out,
                        "    Loss pattern: BURSTY ({} bursts, avg duration {:.0}ms) \
                         — perceptually worse than random loss",
                        bg.burst_count, bg.burst_duration_ms,
                    );
                } else {
                    let _ = writeln!(out, "    Loss pattern: random (not bursty)");
                }
            }
            for pause in &stream.not_forwarded.pauses {
                let _ = writeln!(out, "    {pause}");
            }
        }
    }

    // Issues section. "None" is a verdict on the call, so a call whose
    // signaling failed does not get it for its media alone.
    let signaling = signaling_findings(dialog);
    let _ = writeln!(out);
    let media = media_issues(streams, diagnosis, limits);
    if media.is_empty() {
        let _ = writeln!(
            out,
            "Issues Detected: {}",
            if signaling.is_empty() {
                "None"
            } else {
                NO_MEDIA_ISSUES
            }
        );
    } else {
        let _ = writeln!(out, "Issues Detected:");
        for issue in &media {
            let _ = writeln!(out, "  - {issue}");
        }
    }

    // Signaling section, separate from the media issues above because the
    // operator question differs: "was the audio bad" and "why did the call fail"
    // send you to different teams. Omitted when nothing was detected rather than
    // printing a reassuring "None" — the media section above already answers
    // whether anything was checked.
    if !signaling.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "Signaling Issues:");
        for issue in &signaling {
            let _ = writeln!(out, "  - {}", issue.head);
            if let Some(meaning) = issue.meaning {
                let _ = writeln!(out, "    meaning: {meaning}");
            }
            let _ = writeln!(out, "    evidence: {}", issue.evidence);
        }
    }

    out
}

// ── Markdown format ─────────────────────────────────────────────────

/// Generate the Markdown call report: the same sections as the text report
/// rendered as `#`/`##` headers and pipe tables.
fn generate_markdown_report(
    dialog: &SipDialog,
    streams: &[&RtpStream],
    diagnosis: &MediaDiagnosis,
    delay: crate::rtp::quality::MosDelay<'_>,
    limits: AudioLimits,
) -> String {
    let mut out = String::with_capacity(2048);

    let _ = writeln!(out, "# Call Report: {}", dialog.call_id);
    let _ = writeln!(out);

    // Identification
    let duration_sec = dialog.duration().num_seconds();
    let _ = writeln!(out, "## Summary");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "|-------|-------|");
    let _ = writeln!(
        out,
        "| Time | {} -> {} ({}s) |",
        dialog.earliest_message_at.format("%Y-%m-%d %H:%M:%S"),
        dialog.latest_message_at.format("%H:%M:%S"),
        duration_sec,
    );
    let _ = writeln!(
        out,
        "| From | {} |",
        dialog.from_user.as_deref().unwrap_or("-")
    );
    let _ = writeln!(out, "| To | {} |", dialog.to_user.as_deref().unwrap_or("-"));
    let _ = writeln!(out, "| State | {:?} |", dialog.state());
    // The same line the text report renders, through the same formatter, so
    // the two cannot disagree about whether a call named a cause. Only the
    // table escaping differs: `cause_text` is written by the far end and an
    // unescaped `|` would silently split this row into two columns.
    if let Some(t) = crate::sip::termination::detect_termination(&dialog.messages) {
        let _ = writeln!(out, "| Cause | {} |", t.summary().replace('|', "\\|"));
    }
    if !dialog.tags.is_empty() {
        let _ = writeln!(out, "| Tags | {} |", dialog.tags.join(", "));
    }
    let _ = writeln!(out);

    // Timing
    let _ = writeln!(out, "## Timing");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "|--------|-------|");
    let _ = writeln!(
        out,
        "| PDD | {} |",
        format_timing_ms(dialog.timing.pdd_ms())
    );
    let _ = writeln!(
        out,
        "| Setup | {} |",
        format_timing_ms(dialog.timing.setup_ms())
    );
    let _ = writeln!(
        out,
        "| Ring | {} |",
        format_timing_ms(dialog.timing.ring_ms())
    );
    let _ = writeln!(
        out,
        "| Teardown | {} |",
        format_timing_ms(dialog.timing.teardown_ms())
    );
    let _ = writeln!(
        out,
        "| Retransmits | {} |",
        dialog.timing.total_retransmits()
    );
    let _ = writeln!(out);

    // SIPREC recording metadata, as in the text report. Fenced, so Markdown
    // keeps one line per participant and stream.
    if let Some(block) = super::dialog_report::siprec_block(dialog) {
        let _ = writeln!(out, "## SIPREC Recording");
        let _ = writeln!(out);
        let _ = writeln!(out, "```text");
        out.push_str(&block);
        let _ = writeln!(out, "```");
        let _ = writeln!(out);
    }

    // Media streams
    let _ = writeln!(out, "## Media Streams");
    let _ = writeln!(out);
    if streams.is_empty() {
        let _ = writeln!(out, "No media streams detected.");
    } else {
        let _ = writeln!(
            out,
            "| SSRC | Codec | Source | Destination | Packets | Jitter | Loss | MOS | MOS_CQEW |"
        );
        let _ = writeln!(
            out,
            "|------|-------|--------|-------------|---------|--------|------|-----|----------|"
        );
        for stream in streams {
            let total = stream.packet_count + stream.lost_packets;
            let loss_pct = if total > 0 {
                (stream.lost_packets as f64 / total as f64) * 100.0
            } else {
                0.0
            };
            let quality = StreamQuality::of(stream, delay);
            let _ = writeln!(
                out,
                "| 0x{:08x} | {} | {} | {} | {} | {:.0}ms | {loss_pct:.1}% | {} | {} |",
                stream.key.ssrc,
                stream.codec.as_deref().unwrap_or("?"),
                stream.key.src,
                stream.key.dst,
                stream.packet_count,
                stream.jitter,
                quality.mos_cell(),
                quality.wideband_cell(),
            );
        }
        let mut pauses = streams
            .iter()
            .flat_map(|s| s.not_forwarded.pauses.iter().map(move |p| (s.key.ssrc, p)))
            .peekable();
        if pauses.peek().is_some() {
            let _ = writeln!(out);
        }
        for (ssrc, pause) in pauses {
            let _ = writeln!(out, "- 0x{ssrc:08x}: {pause}");
        }
    }
    let _ = writeln!(out);

    // Issues
    let signaling = signaling_findings(dialog);
    let _ = writeln!(out, "## Issues");
    let _ = writeln!(out);
    let media = media_issues(streams, diagnosis, limits);
    if media.is_empty() {
        let _ = writeln!(
            out,
            "{}.",
            if signaling.is_empty() {
                "No issues detected"
            } else {
                NO_MEDIA_ISSUES
            }
        );
    } else {
        for issue in &media {
            let _ = writeln!(out, "- {issue}");
        }
    }

    // Signaling, as its own section for the same reason as the text report.
    if !signaling.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "## Signaling");
        let _ = writeln!(out);
        for issue in &signaling {
            let _ = writeln!(out, "- **{}**", issue.head);
            if let Some(meaning) = issue.meaning {
                let _ = writeln!(out, "  - meaning: {meaning}");
            }
            let _ = writeln!(out, "  - evidence: {}", issue.evidence);
        }
    }

    out
}

// ── Helpers ─────────────────────────────────────────────────────────

/// Format an optional millisecond timing value as seconds (`"1.23s"`), or
/// `"-"` for `None`.
fn format_timing_ms(ms: Option<i64>) -> String {
    match ms {
        Some(ms) => format!("{:.2}s", ms as f64 / 1000.0),
        None => "-".to_string(),
    }
}

/// Write a simplified SIP transaction flow from dialog messages.
///
/// Groups messages by CSeq: each request starts a line
/// (`INVITE -> 180 (1230ms) -> 200 (5790ms)`) and responses matching the
/// current transaction are appended with the delay since the dialog's
/// first message. Appends lines to `out`.
fn write_transaction_flow(out: &mut String, dialog: &SipDialog) {
    // Group messages by CSeq to show transaction flows
    let mut current_cseq: Option<String> = None;
    let mut line = String::new();

    for msg in &dialog.messages {
        let cseq_key = msg.cseq().map(|(n, m)| format!("{n} {m}"));

        if msg.is_request {
            // Flush previous line if we're starting a new transaction
            if !line.is_empty() {
                let _ = writeln!(out, "  {line}");
                line.clear();
            }
            line = msg.label();
            current_cseq = cseq_key;
        } else if cseq_key == current_cseq {
            // Response to the current transaction
            if let Some(code) = msg.status_code {
                let delay = if let Some(first_msg) = dialog.messages.first() {
                    let delta = msg
                        .timestamp
                        .signed_duration_since(first_msg.timestamp)
                        .num_milliseconds();
                    if delta > 0 {
                        format!(" ({delta}ms)")
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                };
                // The code alone, as this compact line shows every response,
                // marked as the message's label marks it.
                let sdp = if msg.carries_sdp() { " (SDP)" } else { "" };
                let _ = write!(line, " -> {code}{sdp}{delay}");
            }
        }
    }

    // Flush last line
    if !line.is_empty() {
        let _ = writeln!(out, "  {line}");
    }
}

// ── Tests ────────────────────────────────────────────────────────────

/// Tests covering all three report formats against a synthetic
/// INVITE/180/200 dialog.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::parse::TransportProto;
    use crate::rtp::diagnosis::MediaDiagnosis;
    use crate::rtp::parser::RtpHeader;
    use crate::rtp::stream::{RtpStream, StreamKey};
    use crate::sip::dialog;
    use crate::sip::parser::parse_sip;
    use chrono::{DateTime, TimeDelta, Utc};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    /// Any error a test can return; `?` converts into it.
    type TestError = Box<dyn std::error::Error>;

    /// The loopback IPv4 address used for all synthetic messages.
    fn localhost() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
    }

    /// Fixed base timestamp (2024-06-15 12:00:00 UTC) for determinism.
    fn base_ts() -> DateTime<Utc> {
        chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_718_452_800) // 2024-06-15T12:00:00Z
    }

    use crate::test_utils::build_sip_message as build_sip;

    /// Build a dialog holding INVITE -> 180 (+1.23 s) -> 200 (+5.79 s) with
    /// timing updated at each step.
    fn make_dialog_with_messages() -> Result<SipDialog, TestError> {
        let t0 = base_ts();
        let t1 = t0 + TimeDelta::milliseconds(1230);
        let t2 = t0 + TimeDelta::milliseconds(5790);

        let raw_invite = build_sip(
            "INVITE sip:1002@carrier.example SIP/2.0",
            &[
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@carrier.example>",
                "Call-ID: call-report-test@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let invite = parse_sip(
            &raw_invite,
            t0,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        let raw_ringing = build_sip(
            "SIP/2.0 180 Ringing",
            &[
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@carrier.example>;tag=t2",
                "Call-ID: call-report-test@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let ringing = parse_sip(
            &raw_ringing,
            t1,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        let raw_ok = build_sip(
            "SIP/2.0 200 OK",
            &[
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@carrier.example>;tag=t2",
                "Call-ID: call-report-test@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let ok = parse_sip(
            &raw_ok,
            t2,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        let mut d = SipDialog::new(&invite).ok_or("should create")?;
        crate::sip::timing::update_timing(&mut d.timing, &invite, &crate::sip::SipMethod::Invite);

        dialog::update_state(&mut d, &ringing);
        crate::sip::timing::update_timing(&mut d.timing, &ringing, &crate::sip::SipMethod::Invite);
        d.messages.push(ringing.clone());
        d.updated_at = ringing.timestamp;
        d.latest_message_at = d.updated_at;

        dialog::update_state(&mut d, &ok);
        crate::sip::timing::update_timing(&mut d.timing, &ok, &crate::sip::SipMethod::Invite);
        d.messages.push(ok.clone());
        d.updated_at = ok.timestamp;
        d.latest_message_at = d.updated_at;

        Ok(d)
    }

    /// Build a fresh single-packet PCMU RTP stream with SSRC 0x12345678.
    fn make_stream() -> RtpStream {
        let key = StreamKey {
            ssrc: 0x12345678,
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 20000),
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 30000),
            session: 0,
        };
        let hdr = RtpHeader {
            version: 2,
            padding: false,
            extension: false,
            csrc_count: 0,
            marker: false,
            payload_type: 0,
            sequence: 100,
            timestamp: 0,
            ssrc: 0x12345678,
            payload_offset: 12,
        };
        RtpStream::new(key, &hdr, base_ts())
    }

    /// The figures REST serializes for `stream`, which the report must agree with.
    fn summary(stream: &RtpStream) -> crate::output::model::StreamSummary {
        crate::output::model::StreamSummary::of(stream, crate::rtp::quality::MosDelay::unknown())
    }

    fn report_for(stream: &RtpStream, format: ReportFormat) -> Result<String, TestError> {
        Ok(generate_call_report(
            &make_dialog_with_messages()?,
            &[stream],
            &MediaDiagnosis::default(),
            format,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        ))
    }

    /// A stream whose MOS rests on a published impairment value reports it,
    /// with its R-factor, in both human formats: the same number REST carries.
    #[test]
    fn a_grounded_mos_is_reported_in_text_and_markdown() -> Result<(), TestError> {
        let mut stream = make_stream();
        stream.codec = Some("PCMU".to_string());
        let s = summary(&stream);
        assert!(s.mos_grounded, "precondition: PCMU is published");
        let text = report_for(&stream, ReportFormat::Text)?;
        assert!(
            text.contains(&format!("mos={:.2} R={:.1}", s.mos, s.r_factor)),
            "{text}"
        );
        let md = report_for(&stream, ReportFormat::Markdown)?;
        assert!(md.contains("| MOS |"), "no MOS column:\n{md}");
        assert!(md.contains(&format!("| {:.2} |", s.mos)), "{md}");
        Ok(())
    }

    /// A MOS sipnab has no published basis for is reported as unknown, never
    /// as the placeholder number, which reads as a measurement.
    #[test]
    fn an_ungrounded_mos_is_reported_as_unknown() -> Result<(), TestError> {
        let mut stream = make_stream();
        stream.codec = Some("EVS".to_string());
        let s = summary(&stream);
        assert!(!s.mos_grounded, "precondition: EVS has no published Ie");
        let text = report_for(&stream, ReportFormat::Text)?;
        assert!(text.contains("mos=unknown"), "{text}");
        assert!(!text.contains(&format!("mos={:.2}", s.mos)), "{text}");
        let md = report_for(&stream, ReportFormat::Markdown)?;
        assert!(md.contains("| unknown |"), "{md}");
        Ok(())
    }

    /// An AMR-WB stream carries its wideband score beside the narrowband one.
    #[test]
    #[serial_test::serial(listening_context)]
    fn an_amr_wb_stream_reports_its_wideband_score() -> Result<(), TestError> {
        let mut stream = make_stream();
        stream.codec = Some("AMR-WB".to_string());
        stream.amr_frame_types_seen = 1u16 << 2;
        stream.packet_count = 100;
        let s = summary(&stream);
        let wb = s
            .mos_wideband
            .ok_or("precondition: 12.65 kbit/s is published")?;
        let text = report_for(&stream, ReportFormat::Text)?;
        assert!(
            text.contains(&format!("MOS_CQEW={wb:.2} (monotic)")),
            "{text}"
        );
        let md = report_for(&stream, ReportFormat::Markdown)?;
        assert!(md.contains(&format!("{wb:.2} (monotic)")), "{md}");
        Ok(())
    }

    /// The text report renders every section header plus PDD/setup lines.
    #[test]
    fn text_report_contains_all_sections() -> Result<(), TestError> {
        let dialog = make_dialog_with_messages()?;
        let stream = make_stream();
        let streams: Vec<&RtpStream> = vec![&stream];
        let diagnosis = MediaDiagnosis::default();

        let report = generate_call_report(
            &dialog,
            &streams,
            &diagnosis,
            ReportFormat::Text,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );

        assert!(report.contains("Call Report:"), "should have title");
        assert!(report.contains("Timing:"), "should have timing section");
        assert!(
            report.contains("SIP Transactions:"),
            "should have transactions section"
        );
        assert!(
            report.contains("Media Streams:"),
            "should have media section"
        );
        assert!(
            report.contains("Issues Detected:"),
            "should have issues section"
        );
        assert!(report.contains("PDD:"), "should have PDD");
        assert!(report.contains("Setup:"), "should have setup time");
        Ok(())
    }

    /// The text report carries the dialog's opening frame pointer, so a human
    /// reading it can jump to the bytes with `--show-frame` — the same pointer
    /// the JSON, REST and MCP surfaces already provide. Absent (no line, not a
    /// blank one) when the dialog has no frame, the last surface where packet
    /// provenance was missing.
    #[test]
    fn the_text_report_carries_the_frame_pointer_only_when_present() -> Result<(), TestError> {
        use crate::capture::packet::{FrameOrigin, FrameRef};
        let streams: Vec<&RtpStream> = vec![];
        let diagnosis = MediaDiagnosis::default();

        let mut dialog = make_dialog_with_messages()?;
        dialog.first_frame = None;
        let without = generate_call_report(
            &dialog,
            &streams,
            &diagnosis,
            ReportFormat::Text,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );
        assert!(
            !without.contains("Frame:"),
            "a dialog with no frame must emit no Frame line:\n{without}"
        );

        dialog.first_frame = Some(FrameRef {
            // Whole frame.
            bytes: None,
            source: std::sync::Arc::from("capture.pcap"),
            origin: FrameOrigin {
                verifiable: false,
                ordinal: 4212,
                digest: Some(0x0123_4567_89ab_cdef),
            },
            kind: crate::capture::packet::FrameSource::Wire,
        });
        let with = generate_call_report(
            &dialog,
            &streams,
            &diagnosis,
            ReportFormat::Text,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );
        assert!(
            with.contains("Frame:      capture.pcap#4212@0123456789abcdef"),
            "the report must carry the resolvable <source>#<ordinal>@<digest> \
             pointer that --show-frame accepts:\n{with}"
        );
        Ok(())
    }

    /// The JSON report parses as JSON with `schema_version` 1 and a
    /// `timing` object.
    #[test]
    fn json_report_valid() -> Result<(), TestError> {
        let dialog = make_dialog_with_messages()?;
        let streams: Vec<&RtpStream> = vec![];
        let diagnosis = MediaDiagnosis::default();

        let report = generate_call_report(
            &dialog,
            &streams,
            &diagnosis,
            ReportFormat::Json,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );

        let parsed: serde_json::Value =
            serde_json::from_str(&report).map_err(|e| format!("should be valid JSON: {e:?}"))?;
        assert_eq!(parsed["schema_version"], 1);
        assert!(parsed["timing"].is_object());
        Ok(())
    }

    /// The Markdown report renders h1/h2 headers and pipe tables.
    #[test]
    fn markdown_report_contains_headers() -> Result<(), TestError> {
        let dialog = make_dialog_with_messages()?;
        let streams: Vec<&RtpStream> = vec![];
        let diagnosis = MediaDiagnosis::default();

        let report = generate_call_report(
            &dialog,
            &streams,
            &diagnosis,
            ReportFormat::Markdown,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );

        assert!(report.contains("# Call Report:"), "should have h1");
        assert!(report.contains("## Summary"), "should have summary section");
        assert!(report.contains("## Timing"), "should have timing section");
        assert!(
            report.contains("## Media Streams"),
            "should have media section"
        );
        assert!(report.contains("## Issues"), "should have issues section");
        // Markdown tables
        assert!(report.contains("|"), "should have table pipes");
        assert!(report.contains("---"), "should have table separators");
        Ok(())
    }

    /// Diagnosis hints appear in the issues section, replacing "None".
    #[test]
    fn text_report_with_issues() -> Result<(), TestError> {
        let dialog = make_dialog_with_messages()?;
        let streams: Vec<&RtpStream> = vec![];
        let diagnosis = MediaDiagnosis {
            one_way_audio: true,
            hints: vec!["One-way audio detected".to_string()],
            ..Default::default()
        };

        let report = generate_call_report(
            &dialog,
            &streams,
            &diagnosis,
            ReportFormat::Text,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );

        assert!(
            report.contains("One-way audio detected"),
            "should contain the hint"
        );
        assert!(
            !report.contains("Issues Detected: None"),
            "should not say None when there are issues"
        );
        Ok(())
    }

    // ── Signaling diagnosis rendering ───────────────────────────────

    /// A dialog that failed on a 503 carrying a `Reason:` header.
    fn make_failed_dialog() -> Result<SipDialog, TestError> {
        let t0 = chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000);
        let raw_invite = build_sip(
            "INVITE sip:1002@carrier.example SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKfail",
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@carrier.example>",
                "Call-ID: failed-call@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let invite = parse_sip(
            &raw_invite,
            t0,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        let raw_fail = build_sip(
            "SIP/2.0 503 Service Unavailable",
            &[
                "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKfail",
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@carrier.example>;tag=t2",
                "Call-ID: failed-call@example.com",
                "CSeq: 1 INVITE",
                "Reason: Q.850;cause=34;text=\"no circuit available\"",
                "Content-Length: 0",
            ],
            b"",
        );
        let fail = parse_sip(
            &raw_fail,
            t0,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        let mut d = SipDialog::new(&invite).ok_or("should create")?;
        d.messages.push(fail);
        Ok(d)
    }

    /// A dialog cleared by a `BYE` that says why.
    fn make_cleared_dialog(bye_headers: &[&str]) -> Result<SipDialog, TestError> {
        let t0 = base_ts();
        let raw_invite = build_sip(
            "INVITE sip:1002@carrier.example SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKinv",
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@carrier.example>",
                "Call-ID: cleared-call@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let invite = parse_sip(
            &raw_invite,
            t0,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        let mut headers = vec![
            "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKbye",
            "From: \"Alice\" <sip:1001@example.com>;tag=t1",
            "To: <sip:1002@carrier.example>;tag=t2",
            "Call-ID: cleared-call@example.com",
            "CSeq: 2 BYE",
        ];
        headers.extend_from_slice(bye_headers);
        headers.push("Content-Length: 0");
        let raw_bye = build_sip("BYE sip:1002@carrier.example SIP/2.0", &headers, b"");
        let bye = parse_sip(
            &raw_bye,
            t0,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        let mut d = SipDialog::new(&invite).ok_or("should create")?;
        d.messages.push(bye);
        Ok(d)
    }

    /// The human report says why the call ended, not only that it did.
    ///
    /// `Result: Completed (BYE)` is where an operator stops reading, and it
    /// is the same line for a call that cleared normally and one the far end
    /// dropped because it was out of order.
    #[test]
    fn the_text_report_says_why_the_call_ended() -> Result<(), TestError> {
        let dialog =
            make_cleared_dialog(&["Reason: Q.850;cause=38;text=\"Network out of order\""])?;
        let stream = make_stream();
        let streams: Vec<&RtpStream> = vec![&stream];
        let report = generate_call_report(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            ReportFormat::Text,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );
        assert!(
            report.contains("Network out of order"),
            "the cause text belongs in the report:\n{report}"
        );
        assert!(
            report.contains("Q.850") && report.contains("38"),
            "the scale and the code are both needed to read the cause:\n{report}"
        );
        Ok(())
    }

    /// Markdown says the same thing as text. Two renderings of one report
    /// that disagree about whether a call named a cause is the drift this
    /// repository keeps removing.
    #[test]
    fn the_markdown_report_says_why_the_call_ended() -> Result<(), TestError> {
        let dialog =
            make_cleared_dialog(&["Reason: Q.850;cause=38;text=\"Network out of order\""])?;
        let stream = make_stream();
        let streams: Vec<&RtpStream> = vec![&stream];
        let report = generate_call_report(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            ReportFormat::Markdown,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );
        assert!(
            report.contains("Network out of order"),
            "the cause text belongs in the markdown report too:\n{report}"
        );
        Ok(())
    }

    /// A call that named no cause gains no line, in either rendering. A
    /// `Cause: -` on every call is a column of dashes that trains a reader to
    /// skip the one row that is filled in.
    #[test]
    fn a_call_with_no_stated_cause_gains_no_line() -> Result<(), TestError> {
        let dialog = make_cleared_dialog(&[])?;
        let stream = make_stream();
        let streams: Vec<&RtpStream> = vec![&stream];
        for format in [ReportFormat::Text, ReportFormat::Markdown] {
            let report = generate_call_report(
                &dialog,
                &streams,
                &MediaDiagnosis::default(),
                format,
                crate::rtp::quality::MosDelay::unknown(),
                crate::rtp::bands::QualityBands::default().audio(),
            );
            assert!(
                !report.contains("Cause"),
                "{format:?} invented a cause line:\n{report}"
            );
        }
        Ok(())
    }

    /// A `|` in the cause text cannot split the Markdown row.
    ///
    /// `cause_text` is written by the far end. An unescaped pipe would end
    /// the Value cell early and push the rest of the sentence into a column
    /// that does not exist, which renders as a broken table rather than as an
    /// obvious defect.
    #[test]
    fn a_pipe_in_the_cause_text_cannot_break_the_markdown_table() -> Result<(), TestError> {
        let dialog = make_cleared_dialog(&["Reason: Q.850;cause=16;text=\"a | b | c\""])?;
        let stream = make_stream();
        let streams: Vec<&RtpStream> = vec![&stream];
        let report = generate_call_report(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            ReportFormat::Markdown,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );
        let row = report
            .lines()
            .find(|l| l.starts_with("| Cause |"))
            .ok_or("the cause row is rendered")?;
        assert!(
            row.contains(r"a \| b \| c"),
            "the pipes must be escaped, got {row:?}"
        );
        // Two delimiters, exactly: the ones this row's own two cells need.
        let unescaped = row
            .char_indices()
            .filter(|(i, c)| *c == '|' && (*i == 0 || !row[..*i].ends_with('\\')))
            .count();
        assert_eq!(
            unescaped, 3,
            "a two-cell row has three delimiters; got {unescaped} in {row:?}"
        );
        Ok(())
    }

    /// The vendor pair renders like the standard header, and names where the
    /// number came from — what Asterisk asserts and what RFC 3326 asserts are
    /// not the same claim.
    #[test]
    fn the_text_report_names_the_header_a_vendor_cause_came_from() -> Result<(), TestError> {
        let dialog = make_cleared_dialog(&[
            "X-Asterisk-HangupCauseCode: 17",
            "X-Asterisk-HangupCause: User busy",
        ])?;
        let stream = make_stream();
        let streams: Vec<&RtpStream> = vec![&stream];
        let report = generate_call_report(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            ReportFormat::Text,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );
        assert!(report.contains("User busy"), "{report}");
        assert!(
            report.contains("X-Asterisk-HangupCauseCode"),
            "the report must say which header asserted this:\n{report}"
        );
        Ok(())
    }

    /// A stream with bad loss or jitter is an issue, with the limit it
    /// reached, in both forms; a figure under the limit is none.
    #[test]
    fn bad_audio_is_an_issue_from_the_limit_on() -> Result<(), TestError> {
        let dialog = make_dialog_with_messages()?;
        let report = |lost: u64, jitter: f64, format| {
            let mut stream = make_stream();
            stream.packet_count = 95;
            stream.lost_packets = lost;
            stream.jitter = jitter;
            generate_call_report(
                &dialog,
                &[&stream],
                &MediaDiagnosis::default(),
                format,
                crate::rtp::quality::MosDelay::unknown(),
                crate::rtp::bands::QualityBands::default().audio(),
            )
        };
        let fine = report(4, 49.9, ReportFormat::Text);
        assert!(fine.contains("Issues Detected: None\n"), "{fine}");
        let fine = report(4, 49.9, ReportFormat::Markdown);
        assert!(fine.contains("No issues detected."), "{fine}");

        for (format, bullet) in [(ReportFormat::Text, "  - "), (ReportFormat::Markdown, "- ")] {
            let bad = report(5, 50.0, format);
            for issue in [
                "Loss 5.0 %, bad from 5 %: RTP ",
                "Jitter 50.0 ms, bad from 50 ms: RTP ",
            ] {
                assert!(bad.contains(&format!("\n{bullet}{issue}")), "{bad}");
            }
            assert!(bad.contains("5 of 100 packets missing"), "{bad}");
        }
        Ok(())
    }

    /// The meaning stands without the code and reason the line above it
    /// already names, and a code nobody explains has no such line.
    #[test]
    fn the_meaning_of_an_answer_does_not_repeat_the_answer() -> Result<(), TestError> {
        for code in 300..700 {
            if let Some(meaning) = meaning_of(code) {
                assert!(!meaning.starts_with(&code.to_string()), "{code}: {meaning}");
                assert!(meaning.starts_with(char::is_uppercase), "{code}: {meaning}");
            }
        }
        assert_eq!(
            meaning_of(699),
            None,
            "a code without a text has no meaning"
        );
        Ok(())
    }

    #[test]
    fn text_report_carries_the_signaling_section_with_evidence() -> Result<(), TestError> {
        let dialog = make_failed_dialog()?;
        let stream = make_stream();
        let streams: Vec<&RtpStream> = vec![&stream];
        let report = generate_call_report(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            ReportFormat::Text,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );

        assert!(
            report.contains("Signaling Issues:"),
            "expected a signaling section:\n{report}"
        );
        assert!(
            report.contains("Issues Detected: None in the media; see the signaling issues"),
            "a failed call has an issue:\n{report}"
        );
        assert!(report.contains("Final failure: 503 Service Unavailable"));
        // The Reason header is the whole reason the detection carries it.
        assert!(
            report.contains("no circuit available"),
            "Reason header should reach the report:\n{report}"
        );
        // What the answer means, and the message it stands in by name, not by
        // a bare index.
        assert!(
            report.contains(
                "\n    meaning: The server is overloaded or under maintenance. Check Retry-After \
                 header. May also indicate no available routes to the destination.\n    \
                 evidence: #1 503 Service Unavailable"
            ),
            "{report}"
        );
        Ok(())
    }

    #[test]
    fn markdown_report_carries_the_signaling_section() -> Result<(), TestError> {
        let dialog = make_failed_dialog()?;
        let stream = make_stream();
        let streams: Vec<&RtpStream> = vec![&stream];
        let report = generate_call_report(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            ReportFormat::Markdown,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );

        assert!(
            report.contains("## Signaling"),
            "expected a Signaling header:\n{report}"
        );
        assert!(!report.contains("No issues detected"), "{report}");
        assert!(report.contains("**Final failure: 503 Service Unavailable"));
        assert!(
            report.contains("\n  - meaning: The server is overloaded"),
            "{report}"
        );
        assert!(report.contains("- evidence: #1 503 Service Unavailable"));
        Ok(())
    }

    #[test]
    fn a_healthy_dialog_gets_no_signaling_section() -> Result<(), TestError> {
        // make_dialog_with_messages ends on a 200 OK.
        let dialog = make_dialog_with_messages()?;
        let stream = make_stream();
        let streams: Vec<&RtpStream> = vec![&stream];

        for format in [ReportFormat::Text, ReportFormat::Markdown] {
            let report = generate_call_report(
                &dialog,
                &streams,
                &MediaDiagnosis::default(),
                format,
                crate::rtp::quality::MosDelay::unknown(),
                crate::rtp::bands::QualityBands::default().audio(),
            );
            assert!(
                !report.contains("Signaling Issues:") && !report.contains("## Signaling"),
                "a successful call must not get a signaling section ({format:?}):\n{report}"
            );
        }
        Ok(())
    }

    #[test]
    fn evidence_label_reports_an_out_of_range_index_rather_than_dropping_it()
    -> Result<(), TestError> {
        // A silent drop here would mean the report claims fewer messages of
        // evidence than the diagnosis found, which is the failure mode the
        // evidence principle exists to prevent.
        let dialog = make_failed_dialog()?;
        let label = evidence_label(&dialog, &[0, 99]);
        assert!(label.contains("#0 INVITE"), "got {label}");
        assert!(label.contains("#99 (out of range)"), "got {label}");
        Ok(())
    }

    /// A ringing call the capture watched for five minutes without an answer.
    /// Past Timer C, so detection 5 reports it — as *unknown*.
    fn make_unanswered_dialog() -> Result<SipDialog, TestError> {
        let t0 = chrono::DateTime::UNIX_EPOCH + chrono::TimeDelta::seconds(1_700_000_000);
        let raw_invite = build_sip(
            "INVITE sip:1002@carrier.example SIP/2.0",
            &[
                "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKring",
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@carrier.example>",
                "Call-ID: ringing-call@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let invite = parse_sip(
            &raw_invite,
            t0,
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        let raw_ring = build_sip(
            "SIP/2.0 180 Ringing",
            &[
                "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKring",
                "From: \"Alice\" <sip:1001@example.com>;tag=t1",
                "To: <sip:1002@carrier.example>;tag=t2",
                "Call-ID: ringing-call@example.com",
                "CSeq: 1 INVITE",
                "Content-Length: 0",
            ],
            b"",
        );
        let ring = parse_sip(
            &raw_ring,
            t0 + chrono::TimeDelta::seconds(300),
            localhost(),
            localhost(),
            5060,
            5060,
            TransportProto::Udp,
        )
        .map_err(|e| format!("should parse: {e:?}"))?;

        let mut d = SipDialog::new(&invite).ok_or("should create")?;
        d.messages.push(ring);
        Ok(d)
    }

    /// The report must not turn a capture that stopped early into a failure.
    /// This is the one detection the spec singles out as most likely to lie,
    /// and the lie would live in the wording rather than in the data.
    #[test]
    fn an_unanswered_call_is_reported_as_unknown_not_failed() -> Result<(), TestError> {
        let dialog = make_unanswered_dialog()?;
        let stream = make_stream();
        let streams: Vec<&RtpStream> = vec![&stream];
        let report = generate_call_report(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            ReportFormat::Text,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );
        assert!(
            report.contains("OUTCOME UNKNOWN"),
            "expected an explicit unknown, got:\n{report}"
        );
        assert!(
            !report.contains("Final failure"),
            "a call with no final response has not failed:\n{report}"
        );
        Ok(())
    }

    #[test]
    fn markdown_report_renders_the_same_unknown_finding() -> Result<(), TestError> {
        let dialog = make_unanswered_dialog()?;
        let stream = make_stream();
        let streams: Vec<&RtpStream> = vec![&stream];
        let report = generate_call_report(
            &dialog,
            &streams,
            &MediaDiagnosis::default(),
            ReportFormat::Markdown,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );
        assert!(report.contains("## Signaling"), "got:\n{report}");
        assert!(report.contains("OUTCOME UNKNOWN"), "got:\n{report}");
        Ok(())
    }

    /// A `REGISTER` challenged `401`, answered with credentials, and refused
    /// `403` — the shape the corpus keeps, and the one this report used to
    /// summarize as an offline endpoint.
    fn make_rejected_registration_dialog() -> Result<SipDialog, TestError> {
        let t0 = base_ts();
        let build = |first_line: &str, extra: &[&str], offset: i64| -> Result<_, TestError> {
            let mut headers = vec![
                "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bKreg",
                "From: <sip:1001@example.com>;tag=t1",
                "To: <sip:1001@example.com>",
                "Call-ID: rejected-registration@example.com",
                "CSeq: 1 REGISTER",
            ];
            headers.extend_from_slice(extra);
            headers.push("Content-Length: 0");
            let raw = build_sip(first_line, &headers, b"");
            Ok(parse_sip(
                &raw,
                t0 + TimeDelta::milliseconds(offset),
                localhost(),
                localhost(),
                5060,
                5060,
                TransportProto::Udp,
            )
            .map_err(|e| format!("should parse: {e:?}"))?)
        };

        let register = build(
            "REGISTER sip:example.com SIP/2.0",
            &["Contact: <sip:1001@127.0.0.1>", "Expires: 3600"],
            0,
        )?;
        let challenge = build("SIP/2.0 401 Unauthorized", &[], 10)?;
        let authed = build(
            "REGISTER sip:example.com SIP/2.0",
            &[
                "Contact: <sip:1001@127.0.0.1>",
                "Expires: 3600",
                "Authorization: Digest username=\"1001\", realm=\"example.com\", \
                 nonce=\"abc\", uri=\"sip:example.com\", response=\"deadbeef\"",
            ],
            20,
        )?;
        let refused = build("SIP/2.0 403 Forbidden", &[], 30)?;

        let mut d = SipDialog::new(&register).ok_or("should create")?;
        d.messages.push(challenge);
        d.messages.push(authed);
        d.messages.push(refused);
        Ok(d)
    }

    /// The report renders exactly what the diagnosis says, character for
    /// character.
    ///
    /// It used to render its OWN sentence, and both copies claimed the
    /// endpoint was offline for every status code there is. An assertion on
    /// the wording alone would let the two drift apart again as long as each
    /// stayed individually plausible, so this pins them to one string.
    #[test]
    fn the_report_renders_the_shared_registration_headline() -> Result<(), TestError> {
        let dialog = make_rejected_registration_dialog()?;
        let diag = crate::sip::diagnosis::diagnose_signaling(&dialog.messages);
        let failure = diag
            .registration_failure
            .ok_or("403 rejects the registration")?;
        let expected =
            crate::sip::diagnosis::registration_rejection_headline(&failure, &dialog.messages);

        for format in [ReportFormat::Text, ReportFormat::Markdown] {
            let report = generate_call_report(
                &dialog,
                &[],
                &MediaDiagnosis::default(),
                format,
                crate::rtp::quality::MosDelay::unknown(),
                crate::rtp::bands::QualityBands::default().audio(),
            );
            assert!(
                report.contains(&expected),
                "{format:?} report must carry the diagnosis headline verbatim.\n\
                 expected: {expected}\ngot:\n{report}"
            );
        }
        Ok(())
    }

    /// The claim itself, asserted on the rendered report rather than on the
    /// function that builds it: an operator reading this page must not be
    /// sent to check connectivity for a phone that answered a challenge in
    /// the same four messages.
    #[test]
    fn the_report_never_calls_a_rejected_registration_offline() -> Result<(), TestError> {
        let dialog = make_rejected_registration_dialog()?;
        let report = generate_call_report(
            &dialog,
            &[],
            &MediaDiagnosis::default(),
            ReportFormat::Text,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        );
        assert!(
            !report.to_lowercase().contains("offline"),
            "the endpoint answered the 401 in this capture:\n{report}"
        );
        assert!(
            report.contains("credentials"),
            "403 after an answered challenge is a credential rejection:\n{report}"
        );
        Ok(())
    }

    /// A dialog from [`make_dialog_with_messages`] carrying SIPREC metadata:
    /// two participants, one of them unnamed, and three streams, one of which
    /// no participant claims.
    fn recorded_dialog() -> Result<SipDialog, TestError> {
        let mut d = make_dialog_with_messages()?;
        d.siprec_metadata = Some(crate::sip::siprec::SirecMetadata {
            session_id: Some("sess-9".to_string()),
            mode: Some("complete".to_string()),
            participants: vec![
                crate::sip::siprec::SirecParticipant {
                    participant_id: Some("p1".to_string()),
                    aor: Some("sip:alice@example.invalid".to_string()),
                    name: Some("Alice".to_string()),
                },
                crate::sip::siprec::SirecParticipant {
                    participant_id: Some("p2".to_string()),
                    aor: Some("sip:bob@example.invalid".to_string()),
                    name: None,
                },
            ],
            streams: vec![
                crate::sip::siprec::SirecStream {
                    stream_id: Some("s1".to_string()),
                    label: Some("0".to_string()),
                    participant_id: Some("p1".to_string()),
                },
                crate::sip::siprec::SirecStream {
                    stream_id: Some("s2".to_string()),
                    label: Some("1".to_string()),
                    participant_id: Some("p2".to_string()),
                },
                crate::sip::siprec::SirecStream {
                    stream_id: Some("s3".to_string()),
                    label: Some("2".to_string()),
                    participant_id: None,
                },
            ],
        });
        Ok(d)
    }

    /// `--call-report` on a recorded call prints the SIPREC block, in text and
    /// in Markdown, with the same lines `--report` prints for that dialog.
    ///
    /// The JSON form of this report already carried the `siprec` object; the
    /// text and Markdown forms printed nothing about the recording, while
    /// `docs/recipes-collect.md` recipe "See who is on a recorded call" shows `--call-report` printing it.
    #[test]
    fn a_recorded_call_names_its_recording_in_the_call_report() -> Result<(), TestError> {
        let d = recorded_dialog()?;
        let expected = "SIPREC recording (call-report-test@example.com): session sess-9, complete\n\
                        \x20 participant sip:alice@example.invalid (Alice)\n\
                        \x20 participant sip:bob@example.invalid\n\
                        \x20 stream label 0 -> sip:alice@example.invalid\n\
                        \x20 stream label 1 -> sip:bob@example.invalid\n\
                        \x20 stream label 2 -> no participant claims it\n";
        for format in [ReportFormat::Text, ReportFormat::Markdown] {
            let report = generate_call_report(
                &d,
                &[],
                &MediaDiagnosis::default(),
                format,
                crate::rtp::quality::MosDelay::unknown(),
                crate::rtp::bands::QualityBands::default().audio(),
            );
            assert!(
                report.contains(expected),
                "{format:?} call report lacks the SIPREC block:\n{report}"
            );
            let table = crate::output::dialog_report::print_dialog_report(&[&d], &[]);
            assert!(
                table.contains(expected),
                "--report and --call-report must print the same block:\n{table}"
            );
        }
        Ok(())
    }

    /// A call nobody recorded gets no SIPREC heading in either format.
    #[test]
    fn an_unrecorded_call_report_has_no_siprec_heading() -> Result<(), TestError> {
        let d = make_dialog_with_messages()?;
        for format in [ReportFormat::Text, ReportFormat::Markdown] {
            let report = generate_call_report(
                &d,
                &[],
                &MediaDiagnosis::default(),
                format,
                crate::rtp::quality::MosDelay::unknown(),
                crate::rtp::bands::QualityBands::default().audio(),
            );
            assert!(
                !report.contains("SIPREC"),
                "{format:?}: a call nobody recorded is not labeled as recorded:\n{report}"
            );
        }
        Ok(())
    }
}

/// SDP-LABEL2: a message that carries SDP is labeled `(SDP)` here, by
/// `SipMessage::label`.
#[cfg(test)]
mod sdp_label_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    fn dialog() -> Result<SipDialog, TestError> {
        let (offer, answer) = crate::test_utils::sdp_offer_and_answer("report-sdp")?;
        let mut d = SipDialog::new(&offer).ok_or("a dialog from the INVITE")?;
        d.updated_at = answer.timestamp;
        d.latest_message_at = d.updated_at;
        d.messages.push(answer);
        Ok(d)
    }

    #[test]
    fn the_evidence_label_marks_messages_that_carry_sdp() -> Result<(), TestError> {
        assert_eq!(
            evidence_label(&dialog()?, &[0, 1]),
            "#0 INVITE (SDP), #1 200 OK (SDP)"
        );
        Ok(())
    }

    #[test]
    fn the_transaction_flow_marks_messages_that_carry_sdp() -> Result<(), TestError> {
        let mut out = String::new();
        write_transaction_flow(&mut out, &dialog()?);
        assert_eq!(out, "  INVITE (SDP) -> 200 (SDP) (500ms)\n");
        Ok(())
    }
}

/// The call report's Time line on a call read out of timestamp order: see
/// [`crate::test_utils::call_read_out_of_order`].
#[cfg(test)]
mod latest_message_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// The report of the out-of-order call in `format`.
    fn report(format: ReportFormat) -> Result<String, TestError> {
        let (store, _) =
            crate::test_utils::call_read_out_of_order("report@example.com", [192, 0, 2, 1].into())?;
        let d = store.get("report@example.com").ok_or("the call")?;
        Ok(generate_call_report(
            d,
            &[],
            &MediaDiagnosis::default(),
            format,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        ))
    }

    /// The text report's Time line ends at the newest message, 22:13:22,
    /// and counts the 2 whole seconds to it.
    #[test]
    fn the_text_reports_time_ends_at_the_newest_message() -> Result<(), TestError> {
        let text = report(ReportFormat::Text)?;
        assert!(
            text.contains("Time:       2023-11-14 22:13:20 -> 22:13:22 (2s)"),
            "{text}"
        );
        Ok(())
    }

    /// The Markdown report's Time row says the same.
    #[test]
    fn the_markdown_reports_time_ends_at_the_newest_message() -> Result<(), TestError> {
        let md = report(ReportFormat::Markdown)?;
        assert!(
            md.contains("| Time | 2023-11-14 22:13:20 -> 22:13:22 (2s) |"),
            "{md}"
        );
        Ok(())
    }

    /// The JSON report's `duration_sec` runs to the newest message.
    #[test]
    fn the_json_reports_duration_runs_to_the_newest_message() -> Result<(), TestError> {
        let v: serde_json::Value = serde_json::from_str(&report(ReportFormat::Json)?)?;
        assert_eq!(v["duration_sec"].as_f64(), Some(2.505), "{v}");
        Ok(())
    }
}

/// The call report on a call whose second capture began earlier: see
/// [`crate::test_utils::late_start_messages`].
#[cfg(test)]
mod earliest_message_tests {
    use super::*;

    type TestError = Box<dyn std::error::Error>;

    /// The report of the late-start call in `format`.
    fn report(format: ReportFormat) -> Result<String, TestError> {
        let mut store = crate::sip::dialog_store::DialogStore::new(100, false);
        for m in crate::test_utils::late_start_messages("start@example.com")? {
            store.process_message(m);
        }
        let d = store.get("start@example.com").ok_or("the call")?;
        Ok(generate_call_report(
            d,
            &[],
            &MediaDiagnosis::default(),
            format,
            crate::rtp::quality::MosDelay::unknown(),
            crate::rtp::bands::QualityBands::default().audio(),
        ))
    }

    /// The text report's Time line starts at the oldest message, 22:13:19,
    /// and counts the 3 whole seconds from it to the newest.
    #[test]
    fn the_text_reports_time_starts_at_the_oldest_message() -> Result<(), TestError> {
        let text = report(ReportFormat::Text)?;
        assert!(
            text.contains("Time:       2023-11-14 22:13:19 -> 22:13:22 (3s)"),
            "the line starts at the INVITE copy 0.5 s before the first read: {text}"
        );
        Ok(())
    }

    /// The Markdown report's Time row says the same.
    #[test]
    fn the_markdown_reports_time_starts_at_the_oldest_message() -> Result<(), TestError> {
        let md = report(ReportFormat::Markdown)?;
        assert!(
            md.contains("| Time | 2023-11-14 22:13:19 -> 22:13:22 (3s) |"),
            "the row starts at the oldest message: {md}"
        );
        Ok(())
    }

    /// The JSON report's `duration_sec` runs from the oldest message.
    #[test]
    fn the_json_reports_duration_runs_from_the_oldest_message() -> Result<(), TestError> {
        let v: serde_json::Value = serde_json::from_str(&report(ReportFormat::Json)?)?;
        assert_eq!(
            v["duration_sec"].as_f64(),
            Some(3.005),
            "19.5 s to 22.505 s: {v}"
        );
        Ok(())
    }
}
