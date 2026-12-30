// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Batch B2's query arms: see `docs/design/par5-cli-queries.md` for the
//! flags this file owns. Each flag adds one `if` here that calls its core
//! function and hands the answer to [`QueryContext::answer`].

use super::{QueryContext, call_not_found};
use crate::cli::EVERY_CALL;
use crate::output::query::{DEFAULT_ROWS, audio, compare, correlated, endpoint, mermaid, tree};

/// Render batch B2's queries that this command line asked for.
///
/// # Returns
///
/// `false` when one was asked for and could not be answered or written;
/// `true` otherwise, including when none was asked for.
pub(super) fn render(ctx: &QueryContext<'_>) -> bool {
    render_call_tree(ctx)
        && render_correlate(ctx)
        && render_compare_dialogs(ctx)
        && render_endpoint(ctx)
        && render_export_audio(ctx)
        && render_export_mermaid(ctx)
}

/// `--export-mermaid`: the ladder of one named call, or of every call the
/// run's filter selects, as Mermaid source on stdout or as files. The named
/// call is read whatever the filter admits. An unknown Call-ID, a filter that
/// selects no call, or a file that exists fails the run.
fn render_export_mermaid(ctx: &QueryContext<'_>) -> bool {
    let args = &ctx.cli.call_query_args;
    let Some(wanted) = args.export_mermaid.as_deref() else {
        return true;
    };
    let dialogs: Vec<_> = if wanted == EVERY_CALL {
        let selected = ctx.selection().dialogs;
        selected.into_iter().map(|(dialog, _)| dialog).collect()
    } else if let Some(dialog) = ctx.dialogs.get(wanted) {
        vec![dialog]
    } else {
        call_not_found(wanted, ctx.dialogs);
        return false;
    };
    let Some(first) = dialogs.first() else {
        stderr_line!("--export-mermaid: this run holds no call to draw");
        return false;
    };
    let Some(dir) = args.export_mermaid_dir.as_deref() else {
        let answer = mermaid::diagram(first);
        return ctx.answer("--export-mermaid", &answer, |format| {
            mermaid::render(&answer, format)
        });
    };
    // A closed persistence gate writes no file, and is not a failure, as for
    // `--export-audio`.
    if !crate::output::persistence::permits(ctx.gate) {
        stderr_line!(
            "--export-mermaid: no file written: {}",
            crate::output::persistence::WITHHELD
        );
        return true;
    }
    match mermaid::write_all(&dialogs, dir) {
        Ok(answer) => ctx.answer("--export-mermaid", &answer, |format| {
            mermaid::render_written(&answer, format)
        }),
        Err(why) => {
            stderr_line!("--export-mermaid: {why}");
            false
        }
    }
}

/// `--export-audio`: one call's decoded audio written to a WAV, the decode
/// `GET /v1/dialogs/{call_id}/audio` serves. A Call-ID neither store holds,
/// a call with nothing to decode, or a file that exists fails the run.
fn render_export_audio(ctx: &QueryContext<'_>) -> bool {
    let args = &ctx.cli.call_query_args;
    let Some(call_id) = args.export_audio.as_deref() else {
        return true;
    };
    // A closed persistence gate writes no file, and is not a failure: an
    // operator switched persistence off, which is what happened.
    if !crate::output::persistence::permits(ctx.gate) {
        stderr_line!(
            "--export-audio: no file written: {}",
            crate::output::persistence::WITHHELD
        );
        return true;
    }
    let selector = match crate::rtp::stream_select::StreamSelector::from_parts(
        args.export_audio_ssrc.as_deref(),
        args.export_audio_src.as_deref(),
        args.export_audio_dst.as_deref(),
        args.export_audio_session,
    ) {
        Ok(selector) => selector,
        Err(refusal) => {
            let why = cli_select_error(&refusal);
            stderr_line!("--export-audio: {why}");
            return false;
        }
    };
    let path = args
        .export_audio_out
        .clone()
        .unwrap_or_else(|| audio::default_path(call_id, selector.as_ref()));
    match audio::export_audio(ctx.dialogs, ctx.streams, call_id, selector.as_ref(), &path) {
        Ok(answer) => ctx.answer("--export-audio", &answer, |format| {
            audio::render(&answer, format)
        }),
        Err(why) => {
            stderr_line!("--export-audio: {why}");
            false
        }
    }
}

/// A selector refusal as the CLI writes it: a malformed part is named by
/// its flag, `--export-audio-src` for REST's and MCP's `src`.
fn cli_select_error(why: &crate::rtp::stream_select::SelectError) -> String {
    match why {
        crate::rtp::stream_select::SelectError::Invalid { param, message } => {
            format!("--export-audio-{param}: {message}")
        }
        other => other.to_string(),
    }
}

/// `--endpoint-ip` and `--endpoint-user`: everything one endpoint did, the
/// answer `GET /v1/endpoints` returns, with `--top` recent dialogs. The
/// rollup covers every dialog of the capture, as REST's does.
fn render_endpoint(ctx: &QueryContext<'_>) -> bool {
    let args = &ctx.cli.call_query_args;
    let Some(selector) = args.endpoint_ip.as_ref().or(args.endpoint_user.as_ref()) else {
        return true;
    };
    let limit = ctx
        .cli
        .aggregate_args
        .top
        .map_or(DEFAULT_ROWS, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let answer = endpoint::endpoint(
        ctx.dialogs,
        ctx.streams,
        selector,
        limit,
        ctx.capture_identity(),
    );
    let flag = if args.endpoint_ip.is_some() {
        "--endpoint-ip"
    } else {
        "--endpoint-user"
    };
    ctx.answer(flag, &answer, |format| endpoint::render(&answer, format))
}

/// `--compare-dialogs`: two named calls side by side, the answer
/// `GET /v1/dialogs/compare` returns. Both calls are read whatever the run's
/// filter admits; an unknown Call-ID on either side fails the run.
fn render_compare_dialogs(ctx: &QueryContext<'_>) -> bool {
    let Some([a_id, b_id]) = ctx.cli.call_query_args.compare_dialogs.as_deref() else {
        return true;
    };
    let Some(a) = ctx.dialogs.get(a_id) else {
        call_not_found(a_id, ctx.dialogs);
        return false;
    };
    let Some(b) = ctx.dialogs.get(b_id) else {
        call_not_found(b_id, ctx.dialogs);
        return false;
    };
    let answer = compare::comparison(a, b, ctx.capture_identity());
    ctx.answer("--compare-dialogs", &answer, |format| {
        compare::render(&answer, format)
    })
}

/// `--correlate`: the other legs of one named call, the answer
/// `GET /v1/dialogs/{call_id}/correlated` returns. Like `--call-tree`, it
/// reads the named call whatever the run's filter admits; an unknown
/// Call-ID fails the run.
fn render_correlate(ctx: &QueryContext<'_>) -> bool {
    let Some(call_id) = ctx.cli.call_query_args.correlate.as_deref() else {
        return true;
    };
    let Some(answer) =
        correlated::correlated(ctx.dialogs, call_id, ctx.row_cap, ctx.capture_identity())
    else {
        call_not_found(call_id, ctx.dialogs);
        return false;
    };
    ctx.answer("--correlate", &answer, |format| {
        correlated::render(&answer, format)
    })
}

/// `--call-tree`: the legs reachable from one named call, the answer
/// `GET /v1/dialogs/{call_id}/tree` returns. The named call is read whatever
/// the run's filter admits, as `--call-report` reads it; an unknown Call-ID
/// fails the run.
fn render_call_tree(ctx: &QueryContext<'_>) -> bool {
    let Some(call_id) = ctx.cli.call_query_args.call_tree.as_deref() else {
        return true;
    };
    let Some(answer) = tree::call_tree(ctx.dialogs, call_id, ctx.row_cap, ctx.capture_identity())
    else {
        call_not_found(call_id, ctx.dialogs);
        return false;
    };
    ctx.answer("--call-tree", &answer, |format| {
        tree::render(&answer, format)
    })
}
