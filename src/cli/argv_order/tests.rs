// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Tests of [`super::route`], [`super::misplaced_filter_word`] and
//! [`super::without_trailing_value_tip`].
//!
//! Each `route` case that hands words to a subcommand also parses them with
//! that subcommand's own parser, so a test proves the subcommand accepts
//! what it is given, not only that the words moved.

use super::{
    Route, Subcommand, misplaced_filter_word, route, route_with, without_trailing_value_tip,
};
use clap::{Arg, ArgAction, Command};
use std::ffi::OsString;

/// Any error a test can return; `?` converts into it.
type TestError = Box<dyn std::error::Error>;

/// `sipnab` followed by `words`, as a process receives it.
fn argv(words: &[&str]) -> Vec<OsString> {
    std::iter::once("sipnab")
        .chain(words.iter().copied())
        .map(OsString::from)
        .collect()
}

/// Where `words` go on this build's command line.
fn routed(words: &[&str]) -> Route {
    route(&argv(words))
}

/// The subcommand and its arguments `words` route to; an error for any
/// other route.
fn sub_args(words: &[&str]) -> Result<(Subcommand, Vec<String>), TestError> {
    match routed(words) {
        Route::Subcommand { which, args } => Ok((
            which,
            args.iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect(),
        )),
        other => Err(format!("{words:?} routed to {other:?}, not a subcommand").into()),
    }
}

/// The refusal `words` route to; an error for any other route.
fn refusal(words: &[&str]) -> Result<String, TestError> {
    match routed(words) {
        Route::Refuse(msg) => Ok(msg),
        other => Err(format!("{words:?} routed to {other:?}, not a refusal").into()),
    }
}

/// Parse `args` with `which`'s own parser, as `src/main.rs` does.
fn sub_parses(which: Subcommand, args: &[String]) -> Result<(), TestError> {
    let full = std::iter::once(format!("sipnab {}", which.name())).chain(args.iter().cloned());
    which
        .command()
        .try_get_matches_from(full)
        .map(|_| ())
        .map_err(|e| format!("sipnab {} {args:?} did not parse: {e}", which.name()).into())
}

/// A small command line with one option of each arity the scanner reads.
fn toy() -> Command {
    Command::new("toy")
        .arg(Arg::new("two").long("two").num_args(2))
        .arg(Arg::new("opt").long("opt").num_args(0..=1))
        .arg(
            Arg::new("eq")
                .long("eq")
                .num_args(0..=1)
                .require_equals(true)
                .default_missing_value("d"),
        )
        .arg(Arg::new("many").long("many").num_args(1..))
        .arg(
            Arg::new("flag")
                .short('x')
                .long("flag")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("val")
                .short('v')
                .long("val")
                .alias("value")
                .short_alias('w'),
        )
        .arg(Arg::new("filter").num_args(0..).trailing_var_arg(true))
}

/// The subcommand of [`toy`]: it takes `-x/--flag` and `-v/--val` (with
/// the aliases `--value` and `-w`) only.
fn toy_sub(_: Subcommand) -> Command {
    Command::new("toysub")
        .arg(
            Arg::new("flag")
                .short('x')
                .long("flag")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("val")
                .short('v')
                .long("val")
                .alias("value")
                .short_alias('w'),
        )
        .arg(Arg::new("rest").num_args(0..))
}

/// Where `words` go on [`toy`].
fn toy_routed(words: &[&str]) -> Route {
    route_with(&argv(words), toy, toy_sub)
}

/// The words of a filter typed unquoted.
fn words(filter: &str) -> Vec<String> {
    filter.split_whitespace().map(str::to_string).collect()
}

/// The refusal for the filter typed as `filter`, unquoted.
fn filter_refusal(filter: &str) -> Option<String> {
    misplaced_filter_word(&words(filter))
}

// ── route: success ─────────────────────────────────────────────────────

#[test]
fn g729_first_is_dispatched_with_the_words_after_it() -> Result<(), TestError> {
    let (which, args) = sub_args(&["g729", "status"])?;
    assert_eq!(which, Subcommand::G729, "g729 first is g729");
    assert_eq!(args, ["status"], "the words after g729");
    Ok(())
}

#[test]
fn fleet_first_is_dispatched_with_the_words_after_it() -> Result<(), TestError> {
    let (which, args) = sub_args(&["fleet", "keygen", "--help"])?;
    assert_eq!(which, Subcommand::Fleet, "fleet first is fleet");
    assert_eq!(args, ["keygen", "--help"], "the words after fleet");
    Ok(())
}

#[test]
fn no_config_short_before_g729_goes_to_g729() -> Result<(), TestError> {
    let (which, args) = sub_args(&["-F", "g729", "status"])?;
    assert_eq!(which, Subcommand::G729, "-F g729 status is g729");
    assert_eq!(args, ["-F", "status"], "-F is handed to g729");
    sub_parses(which, &args)
}

#[test]
fn config_short_with_its_value_before_g729_goes_to_g729() -> Result<(), TestError> {
    let (which, args) = sub_args(&["-f", "x.toml", "g729", "status"])?;
    assert_eq!(args, ["-f", "x.toml", "status"], "-f and its value move");
    sub_parses(which, &args)
}

#[test]
fn config_long_with_its_value_before_g729_goes_to_g729() -> Result<(), TestError> {
    let (which, args) = sub_args(&["--config", "x.toml", "g729", "install"])?;
    assert_eq!(args, ["--config", "x.toml", "install"], "--config moves");
    sub_parses(which, &args)
}

#[test]
fn config_long_with_an_equals_value_before_g729_goes_to_g729() -> Result<(), TestError> {
    let (which, args) = sub_args(&["--config=x.toml", "g729", "status"])?;
    assert_eq!(args, ["--config=x.toml", "status"], "one word, moved");
    sub_parses(which, &args)
}

#[test]
fn config_short_with_an_attached_value_before_g729_goes_to_g729() -> Result<(), TestError> {
    let (which, args) = sub_args(&["-fx.toml", "g729", "status"])?;
    assert_eq!(args, ["-fx.toml", "status"], "-fFILE is one word");
    sub_parses(which, &args)
}

#[test]
fn no_config_long_before_g729_goes_to_g729() -> Result<(), TestError> {
    let (which, args) = sub_args(&["--no-config", "g729", "status"])?;
    assert_eq!(args, ["--no-config", "status"], "--no-config moves");
    sub_parses(which, &args)
}

#[test]
fn g729_tables_before_g729_goes_to_g729() -> Result<(), TestError> {
    let (which, args) = sub_args(&["--g729-tables", "t.bin", "g729", "status"])?;
    assert_eq!(args, ["--g729-tables", "t.bin", "status"], "both words");
    sub_parses(which, &args)
}

#[test]
fn several_options_before_g729_keep_their_order() -> Result<(), TestError> {
    let (which, args) = sub_args(&["-F", "--g729-tables", "a", "g729", "install", "--from", "p"])?;
    assert_eq!(
        args,
        ["-F", "--g729-tables", "a", "install", "--from", "p"],
        "options first, in the order typed, then the words after g729"
    );
    sub_parses(which, &args)
}

#[test]
fn a_cluster_of_options_g729_takes_moves_as_typed() -> Result<(), TestError> {
    let (which, args) = sub_args(&["-Ffx.toml", "g729", "status"])?;
    assert_eq!(args, ["-Ffx.toml", "status"], "the cluster moves whole");
    sub_parses(which, &args)
}

#[test]
fn fleet_alone_is_dispatched_with_no_arguments() -> Result<(), TestError> {
    let (which, args) = sub_args(&["fleet"])?;
    assert_eq!(which, Subcommand::Fleet, "fleet");
    assert!(args.is_empty(), "no arguments: {args:?}");
    Ok(())
}

#[test]
fn g729_first_keeps_its_own_options_after_it() -> Result<(), TestError> {
    let (which, args) = sub_args(&["g729", "--no-config", "status"])?;
    assert_eq!(args, ["--no-config", "status"], "unchanged");
    sub_parses(which, &args)
}

#[test]
fn g729_internal_fetch_first_is_dispatched_unchanged() -> Result<(), TestError> {
    let (which, args) = sub_args(&["g729", "internal-fetch", "--as-user", "1000"])?;
    assert_eq!(which, Subcommand::G729, "g729");
    assert_eq!(args, ["internal-fetch", "--as-user", "1000"], "unchanged");
    Ok(())
}

#[test]
fn toy_options_the_subcommand_takes_by_alias_are_handed_over() {
    let route = toy_routed(&["--value", "a", "-w", "b", "-x", "fleet", "go"]);
    assert_eq!(
        route,
        Route::Subcommand {
            which: Subcommand::Fleet,
            args: ["--value", "a", "-w", "b", "-x", "go"]
                .map(OsString::from)
                .to_vec(),
        },
        "an alias of an option is that option"
    );
}

// ── route: failure (refusals) ──────────────────────────────────────────

#[test]
fn toy_an_option_the_subcommand_reads_with_another_arity_is_refused() -> Result<(), TestError> {
    // `-x` is a flag on the capture command line and takes a value in this
    // subcommand: handed over, it would swallow the subcommand's next word.
    let valued = |_: Subcommand| Command::new("valued").arg(Arg::new("flag").short('x'));
    match route_with(&argv(&["-x", "fleet", "go"]), toy, valued) {
        Route::Refuse(msg) => {
            assert!(msg.contains("`-x`"), "{msg}");
            Ok(())
        }
        other => Err(format!("not refused: {other:?}").into()),
    }
}

#[test]
fn toy_an_alias_the_subcommand_does_not_know_is_refused() -> Result<(), TestError> {
    // The words move as typed, so the subcommand must know `--value` itself.
    let bare = |_: Subcommand| Command::new("bare").arg(Arg::new("val").long("val"));
    match route_with(&argv(&["--value", "a", "fleet"]), toy, bare) {
        Route::Refuse(msg) => {
            assert!(msg.contains("`--value`"), "{msg}");
            Ok(())
        }
        other => Err(format!("not refused: {other:?}").into()),
    }
}

#[test]
fn no_config_before_fleet_is_refused_with_the_command_to_type() -> Result<(), TestError> {
    let msg = refusal(&["-F", "fleet", "keygen", "--help"])?;
    assert!(msg.contains("`fleet` is a subcommand"), "{msg}");
    assert!(msg.contains("`-F`"), "names the option: {msg}");
    assert!(
        msg.contains("run `sipnab fleet keygen --help`"),
        "the command to type: {msg}"
    );
    assert!(msg.contains("options for fleet go after it"), "{msg}");
    Ok(())
}

#[test]
fn a_capture_flag_before_g729_is_refused() -> Result<(), TestError> {
    let msg = refusal(&["-N", "g729", "status"])?;
    assert!(msg.contains("`-N`"), "{msg}");
    assert!(msg.contains("run `sipnab g729 status`"), "{msg}");
    Ok(())
}

#[test]
fn an_input_file_before_g729_is_refused() -> Result<(), TestError> {
    let msg = refusal(&["-I", "x.pcap", "g729", "status"])?;
    assert!(msg.contains("`-I`"), "{msg}");
    assert!(
        !msg.contains("x.pcap"),
        "-I's value is not suggested: {msg}"
    );
    Ok(())
}

#[test]
fn an_attached_input_file_before_g729_is_refused() -> Result<(), TestError> {
    let msg = refusal(&["-Ix.pcap", "g729", "status"])?;
    assert!(msg.contains("`-I`"), "{msg}");
    Ok(())
}

#[test]
fn quiet_before_fleet_is_refused() -> Result<(), TestError> {
    let msg = refusal(&["-q", "fleet", "inventory", "--hosts", "h.toml"])?;
    assert!(
        msg.contains("run `sipnab fleet inventory --hosts h.toml`"),
        "{msg}"
    );
    Ok(())
}

#[test]
fn a_cluster_with_a_capture_flag_before_g729_is_refused() -> Result<(), TestError> {
    let msg = refusal(&["-Nq", "g729", "status"])?;
    assert!(
        msg.contains("`-N`"),
        "names the first flag g729 does not take: {msg}"
    );
    Ok(())
}

#[test]
fn the_suggestion_keeps_the_options_the_subcommand_takes() -> Result<(), TestError> {
    let msg = refusal(&["-f", "x.toml", "-N", "g729", "status"])?;
    assert!(msg.contains("`-N`"), "{msg}");
    assert!(
        msg.contains("run `sipnab g729 -f x.toml status`"),
        "-f x.toml is a g729 option and stays: {msg}"
    );
    Ok(())
}

#[test]
fn a_long_capture_flag_before_fleet_is_refused() -> Result<(), TestError> {
    let msg = refusal(&["--no-tui", "fleet", "serve"])?;
    assert!(msg.contains("`--no-tui`"), "{msg}");
    Ok(())
}

#[test]
fn a_match_expression_before_g729_is_refused() -> Result<(), TestError> {
    let msg = refusal(&["-e", "INVITE", "g729", "status"])?;
    assert!(msg.contains("`-e`"), "{msg}");
    Ok(())
}

#[test]
fn config_before_fleet_is_refused_because_fleet_reads_no_config() -> Result<(), TestError> {
    let msg = refusal(&["-f", "x.toml", "fleet", "keygen"])?;
    assert!(msg.contains("`-f`"), "{msg}");
    assert!(msg.contains("run `sipnab fleet keygen`"), "{msg}");
    Ok(())
}

#[test]
fn a_refusal_with_nothing_after_the_subcommand_suggests_its_help() -> Result<(), TestError> {
    let msg = refusal(&["-N", "fleet"])?;
    assert!(msg.contains("run `sipnab fleet --help`"), "{msg}");
    Ok(())
}

#[test]
fn the_reported_file_run_before_fleet_is_refused() -> Result<(), TestError> {
    // The repro filed as CLI-SUBCOMMAND-ONLY-FIRST.
    let msg = refusal(&["-F", "-I", "x.pcap", "fleet", "inventory", "--hosts", "x"])?;
    assert!(msg.contains("`fleet` is a subcommand"), "{msg}");
    Ok(())
}

#[test]
fn a_word_with_a_space_is_quoted_in_the_suggestion() -> Result<(), TestError> {
    let msg = refusal(&["-N", "fleet", "inventory", "--hosts", "my hosts.toml"])?;
    assert!(msg.contains("--hosts 'my hosts.toml'`"), "{msg}");
    Ok(())
}

#[test]
fn toy_an_option_with_another_arity_in_the_subcommand_is_refused() -> Result<(), TestError> {
    // `-v` takes a value in both; `--flag` is a flag in both; `--two` is
    // not in the subcommand at all.
    match toy_routed(&["--two", "a", "b", "g729", "go"]) {
        Route::Refuse(msg) => {
            assert!(msg.contains("`--two`"), "{msg}");
            assert!(
                msg.contains("run `sipnab g729 go`"),
                "a and b were --two's: {msg}"
            );
            Ok(())
        }
        other => Err(format!("not refused: {other:?}").into()),
    }
}

#[test]
fn toy_an_equals_only_option_without_a_value_is_a_flag() -> Result<(), TestError> {
    match toy_routed(&["--eq", "fleet"]) {
        Route::Refuse(msg) => {
            assert!(msg.contains("`--eq`"), "{msg}");
            Ok(())
        }
        other => Err(format!("--eq takes no next word, so fleet is the word: {other:?}").into()),
    }
}

// ── route: edge ────────────────────────────────────────────────────────

#[test]
fn help_before_a_subcommand_stays_the_capture_help() {
    assert_eq!(routed(&["--help", "g729"]), Route::Capture, "--help");
    assert_eq!(routed(&["-h", "fleet"]), Route::Capture, "-h");
}

#[test]
fn version_before_a_subcommand_stays_the_capture_version() {
    assert_eq!(routed(&["-V", "fleet"]), Route::Capture, "-V");
    assert_eq!(routed(&["--version", "g729"]), Route::Capture, "--version");
}

#[test]
fn a_subcommand_word_after_double_dash_is_not_dispatched() {
    assert_eq!(
        routed(&["--", "g729", "status"]),
        Route::Capture,
        "after --"
    );
}

#[test]
fn a_subcommand_word_that_is_an_options_value_is_that_value() {
    assert_eq!(routed(&["-I", "g729", "status"]), Route::Capture, "-I g729");
    assert_eq!(routed(&["-e", "fleet", "-N"]), Route::Capture, "-e fleet");
    assert_eq!(
        routed(&["--config", "fleet"]),
        Route::Capture,
        "--config fleet"
    );
}

#[test]
fn a_filter_is_the_capture_command_line() {
    assert_eq!(routed(&["udp", "port", "5060"]), Route::Capture, "a filter");
    assert_eq!(
        routed(&["-N", "udp", "fleet"]),
        Route::Capture,
        "fleet after udp"
    );
}

#[test]
fn an_option_with_an_optional_value_stops_the_scan() {
    // clap takes `g729` as the value of `--capture-tunnels`.
    assert_eq!(
        routed(&["--capture-tunnels", "g729", "status"]),
        Route::Capture,
        "--capture-tunnels g729"
    );
}

#[test]
fn an_unknown_option_is_left_to_clap() {
    assert_eq!(
        routed(&["--no-such-flag", "g729"]),
        Route::Capture,
        "--no-such"
    );
    assert_eq!(routed(&["-#", "g729"]), Route::Capture, "-#");
}

#[test]
fn an_option_with_two_values_takes_both_before_the_word() -> Result<(), TestError> {
    let msg = refusal(&["--compare-captures", "a.pcap", "b.pcap", "g729", "status"])?;
    assert!(msg.contains("`--compare-captures`"), "{msg}");
    assert!(msg.contains("run `sipnab g729 status`"), "{msg}");
    Ok(())
}

#[test]
fn an_option_with_two_values_can_hold_the_word_as_a_value() {
    assert_eq!(
        routed(&["--compare-captures", "a.pcap", "g729", "status"]),
        Route::Capture,
        "g729 is the second value"
    );
}

#[test]
fn an_equals_only_option_does_not_take_the_next_word() -> Result<(), TestError> {
    let msg = refusal(&["--api-console", "g729", "status"])?;
    assert!(msg.contains("`--api-console`"), "{msg}");
    let msg = refusal(&["--api-console=on", "fleet"])?;
    assert!(msg.contains("`--api-console`"), "{msg}");
    Ok(())
}

#[test]
fn no_arguments_is_the_capture_command_line() {
    assert_eq!(routed(&[]), Route::Capture, "sipnab alone");
    assert_eq!(route(&[]), Route::Capture, "an empty argv");
}

#[cfg(unix)]
#[test]
fn a_word_that_is_not_utf8_is_left_to_clap() {
    use std::os::unix::ffi::OsStringExt as _;
    let mut v = argv(&["-N"]);
    v.push(OsString::from_vec(vec![0x66, 0xff]));
    v.push(OsString::from("g729"));
    assert_eq!(route(&v), Route::Capture, "not UTF-8");
}

#[test]
fn a_lone_dash_is_a_word() {
    assert_eq!(routed(&["-", "g729"]), Route::Capture, "- is a word");
}

#[test]
fn toy_an_option_with_any_number_of_values_stops_the_scan() {
    assert_eq!(
        toy_routed(&["--many", "a", "fleet"]),
        Route::Capture,
        "--many"
    );
    assert_eq!(toy_routed(&["--opt", "fleet"]), Route::Capture, "--opt");
}

#[test]
fn toy_a_value_attached_with_equals_is_one_word() -> Result<(), TestError> {
    match toy_routed(&["--opt=v", "fleet"]) {
        Route::Refuse(msg) => {
            assert!(msg.contains("`--opt`"), "{msg}");
            Ok(())
        }
        other => Err(format!("--opt=v is one word: {other:?}").into()),
    }
}

#[test]
fn the_capture_command_line_is_not_built_for_an_ordinary_run() {
    let built = std::cell::Cell::new(false);
    let r = route_with(
        &argv(&["-N", "-I", "x.pcap", "udp"]),
        || {
            built.set(true);
            toy()
        },
        toy_sub,
    );
    assert_eq!(r, Route::Capture, "a run with no subcommand word");
    assert!(!built.get(), "no subcommand word: nothing to build");
}

#[test]
fn the_capture_command_line_is_not_built_for_a_subcommand_first() {
    let built = std::cell::Cell::new(false);
    let r = route_with(
        &argv(&["g729", "status"]),
        || {
            built.set(true);
            toy()
        },
        toy_sub,
    );
    assert!(matches!(r, Route::Subcommand { .. }), "{r:?}");
    assert!(!built.get(), "subcommand first: nothing to build");
}

// ── Subcommand ─────────────────────────────────────────────────────────

#[test]
fn every_subcommand_is_found_by_its_name() {
    for s in Subcommand::ALL {
        assert_eq!(Subcommand::from_word(s.name()), Some(s), "{}", s.name());
    }
}

#[test]
fn a_word_that_is_not_a_subcommand_names_none() {
    for w in ["", "G729", "fleets", "udp", "-F", "g729 "] {
        assert_eq!(Subcommand::from_word(w), None, "{w:?}");
    }
}

#[test]
fn every_subcommand_command_carries_its_name() {
    for s in Subcommand::ALL {
        let name = s.command().get_name().to_string();
        assert_eq!(name, format!("sipnab {}", s.name()), "{}", s.name());
    }
}

#[test]
fn g729_takes_no_config_as_minus_capital_f() -> Result<(), TestError> {
    sub_parses(Subcommand::G729, &["-F".to_string(), "status".to_string()])
}

// ── misplaced_filter_word: success (the filter goes through) ───────────

#[test]
fn an_unquoted_port_filter_goes_through() {
    assert_eq!(filter_refusal("udp port 5060"), None, "udp port 5060");
}

#[test]
fn a_quoted_port_filter_goes_through() {
    assert_eq!(
        misplaced_filter_word(&["udp port 5060".to_string()]),
        None,
        "one word"
    );
}

#[test]
fn a_port_range_with_a_dash_goes_through() {
    assert_eq!(filter_refusal("udp portrange 5060-5080"), None, "5060-5080");
}

#[test]
fn a_negated_network_in_parentheses_goes_through() {
    assert_eq!(
        filter_refusal("not ( src net 192.0.2.0/24 )"),
        None,
        "spaced"
    );
    assert_eq!(
        filter_refusal("not (src net 192.0.2.0/24)"),
        None,
        "attached"
    );
}

#[test]
fn a_quoted_negated_network_goes_through() {
    assert_eq!(
        misplaced_filter_word(&["not (src net 192.0.2.0/24)".to_string()]),
        None,
        "quoted"
    );
}

#[test]
fn a_lone_minus_in_arithmetic_goes_through() {
    assert_eq!(filter_refusal("ip[2:2] - 20 > 100"), None, "lone -");
}

#[test]
fn a_negative_number_goes_through() {
    assert_eq!(filter_refusal("len > -1"), None, "-1");
    assert_eq!(filter_refusal("len > --1"), None, "--1");
}

#[test]
fn a_host_and_port_filter_goes_through() {
    assert_eq!(
        filter_refusal("host 192.0.2.1 and not port 22"),
        None,
        "host and port"
    );
}

#[test]
fn no_filter_goes_through() {
    assert_eq!(misplaced_filter_word(&[]), None, "empty");
}

#[test]
fn a_one_word_filter_goes_through() {
    assert_eq!(filter_refusal("udp"), None, "udp");
}

#[test]
fn an_icmp_type_name_with_a_dash_goes_through() {
    assert_eq!(
        filter_refusal("icmp[icmptype] != icmp-echo"),
        None,
        "icmp-echo"
    );
}

#[test]
fn a_host_named_like_a_subcommand_goes_through() {
    assert_eq!(filter_refusal("host fleet"), None, "host fleet");
    assert_eq!(filter_refusal("udp and host g729"), None, "host g729");
}

#[test]
fn an_ethernet_address_filter_goes_through() {
    assert_eq!(
        filter_refusal("ether host 00:00:5e:00:53:01"),
        None,
        "ether host"
    );
}

#[test]
fn a_quoted_filter_with_a_dash_word_inside_goes_through() {
    assert_eq!(
        misplaced_filter_word(&["udp and -len < 0".to_string()]),
        None,
        "quoting passes it"
    );
}

#[test]
fn a_lone_double_dash_word_goes_through() {
    assert_eq!(filter_refusal("udp --"), None, "-- has no letter");
}

#[test]
fn a_vlan_filter_goes_through() {
    assert_eq!(filter_refusal("vlan and udp port 5060"), None, "vlan");
}

// ── misplaced_filter_word: failure (refused) ───────────────────────────

/// The refusal for `filter`; an error when it goes through.
fn refused(filter: &str) -> Result<String, TestError> {
    filter_refusal(filter).ok_or_else(|| format!("{filter:?} was not refused").into())
}

#[test]
fn an_input_flag_after_the_filter_is_refused() -> Result<(), TestError> {
    let msg = refused("udp -I x.pcap")?;
    assert!(msg.contains("`-I`"), "{msg}");
    assert!(msg.contains("put options before the filter"), "{msg}");
    assert!(msg.contains("quote the filter"), "{msg}");
    Ok(())
}

#[test]
fn quiet_after_the_filter_is_refused() -> Result<(), TestError> {
    let msg = refused("udp -q")?;
    assert!(msg.contains("`-q`"), "{msg}");
    Ok(())
}

#[test]
fn a_long_flag_after_the_filter_is_refused() -> Result<(), TestError> {
    let msg = refused("udp --quiet")?;
    assert!(msg.contains("`--quiet`"), "{msg}");
    Ok(())
}

#[test]
fn no_tui_after_the_filter_is_refused() -> Result<(), TestError> {
    let msg = refused("udp -N")?;
    assert!(msg.contains("`-N`"), "{msg}");
    Ok(())
}

/// The refusal names the option, and repeats neither its value nor the words
/// before it.
#[test]
fn the_refusal_names_the_option_alone() -> Result<(), TestError> {
    let msg = refused("wrongword --quiet=otherword")?;
    assert!(msg.contains("`--quiet`"), "{msg}");
    assert!(
        !msg.contains("wrongword") && !msg.contains("otherword"),
        "{msg}"
    );
    Ok(())
}

#[test]
fn g729_as_the_filter_is_refused_with_the_command() -> Result<(), TestError> {
    let msg = refused("g729 status")?;
    assert!(msg.contains("`g729` is a subcommand"), "{msg}");
    assert!(msg.contains("run `sipnab g729 status`"), "{msg}");
    assert!(msg.contains("options for g729 go after it"), "{msg}");
    Ok(())
}

#[test]
fn fleet_as_the_filter_is_refused_before_its_help_flag() -> Result<(), TestError> {
    let msg = refused("fleet keygen --help")?;
    assert!(msg.contains("`fleet` is a subcommand"), "{msg}");
    assert!(msg.contains("run `sipnab fleet keygen --help`"), "{msg}");
    Ok(())
}

#[test]
fn fleet_alone_as_the_filter_is_refused() -> Result<(), TestError> {
    let msg = refused("fleet")?;
    assert!(msg.contains("run `sipnab fleet --help`"), "{msg}");
    Ok(())
}

#[test]
fn a_match_expression_after_the_filter_is_refused() -> Result<(), TestError> {
    let msg = refused("udp port 5060 -e INVITE")?;
    assert!(msg.contains("`-e`"), "{msg}");
    Ok(())
}

#[test]
fn a_flag_as_the_first_filter_word_is_refused() -> Result<(), TestError> {
    let msg = refused("-N")?;
    assert!(msg.contains("`-N`"), "{msg}");
    Ok(())
}

#[test]
fn an_attached_value_after_the_filter_is_refused() -> Result<(), TestError> {
    let msg = refused("udp -Ix.pcap")?;
    assert!(msg.contains("`-Ix.pcap`"), "{msg}");
    Ok(())
}

#[test]
fn a_long_no_tui_after_the_filter_is_refused() -> Result<(), TestError> {
    let msg = refused("udp --no-tui")?;
    assert!(msg.contains("`--no-tui`"), "{msg}");
    Ok(())
}

#[test]
fn an_equals_value_after_the_filter_is_refused() -> Result<(), TestError> {
    let msg = refused("udp --config=x.toml")?;
    assert!(msg.contains("`--config`"), "{msg}");
    Ok(())
}

#[test]
fn no_config_after_the_filter_is_refused() -> Result<(), TestError> {
    let msg = refused("udp -F")?;
    assert!(msg.contains("`-F`"), "{msg}");
    Ok(())
}

#[test]
fn an_unknown_flag_after_the_filter_is_refused() -> Result<(), TestError> {
    let msg = refused("host 192.0.2.1 -x")?;
    assert!(msg.contains("`-x`"), "{msg}");
    Ok(())
}

#[test]
fn a_quoted_word_that_starts_like_an_option_is_refused() -> Result<(), TestError> {
    let msg = misplaced_filter_word(&["udp".to_string(), "-I x.pcap".to_string()])
        .ok_or("not refused")?;
    assert!(msg.contains("`-I x.pcap`"), "{msg}");
    Ok(())
}

// ── misplaced_filter_word: edge ────────────────────────────────────────

#[test]
fn the_first_option_word_is_the_one_named() -> Result<(), TestError> {
    let msg = refused("udp -N -q")?;
    assert!(msg.contains("`-N`"), "{msg}");
    assert!(!msg.contains("`-q`"), "only the first: {msg}");
    Ok(())
}

#[test]
fn a_subcommand_word_after_the_first_is_not_a_subcommand_refusal() {
    assert_eq!(
        filter_refusal("udp g729"),
        None,
        "a host name could be g729"
    );
}

#[test]
fn an_upper_case_option_is_refused_like_a_lower_case_one() {
    assert!(filter_refusal("udp -i").is_some(), "-i");
    assert!(filter_refusal("udp -Z").is_some(), "-Z");
}

#[test]
fn a_dash_before_a_digit_or_sign_is_not_an_option() {
    assert_eq!(filter_refusal("len > -9"), None, "-9");
    assert_eq!(filter_refusal("udp -+"), None, "-+");
    assert_eq!(filter_refusal("udp -("), None, "-(");
}

#[test]
fn a_dash_before_a_non_ascii_letter_is_not_an_option() {
    assert_eq!(filter_refusal("udp -é"), None, "no sipnab option starts so");
}

#[test]
fn a_triple_dash_word_is_not_an_option() {
    assert_eq!(filter_refusal("udp ---x"), None, "---x");
}

#[test]
fn a_subcommand_word_in_another_case_is_filter_text() {
    assert_eq!(
        filter_refusal("G729 status"),
        None,
        "G729 is not a subcommand"
    );
}

#[test]
fn a_subcommand_refusal_quotes_a_word_with_a_space() -> Result<(), TestError> {
    let msg = misplaced_filter_word(&[
        "fleet".to_string(),
        "inventory".to_string(),
        "--hosts".to_string(),
        "my hosts.toml".to_string(),
    ])
    .ok_or("not refused")?;
    assert!(msg.contains("'my hosts.toml'"), "{msg}");
    Ok(())
}

#[test]
fn an_empty_word_is_filter_text() {
    assert_eq!(
        misplaced_filter_word(&["udp".to_string(), String::new()]),
        None,
        "an empty word"
    );
}

#[test]
fn a_lone_dash_as_the_first_word_is_filter_text() {
    assert_eq!(filter_refusal("- 1"), None, "a lone - first");
}

#[test]
fn a_one_letter_long_option_is_an_option() {
    assert!(filter_refusal("udp --x").is_some(), "--x");
}

#[test]
fn a_subcommand_first_is_named_before_an_option_after_it() -> Result<(), TestError> {
    let msg = refused("g729 -F status")?;
    assert!(msg.contains("`g729` is a subcommand"), "{msg}");
    Ok(())
}

// ── the capture command line ───────────────────────────────────────────

#[test]
fn the_parse_refuses_an_option_after_the_filter() -> Result<(), TestError> {
    match super::super::Cli::try_parse_from_args(["sipnab", "-N", "udp", "-I", "x.pcap"]) {
        Ok(_) => Err("parsed".into()),
        Err(e) => {
            let text = e.to_string();
            assert!(text.contains("`-I`"), "{text}");
            assert_eq!(e.exit_code(), 2, "a usage error");
            Ok(())
        }
    }
}

#[test]
fn the_parse_refuses_a_subcommand_after_double_dash() -> Result<(), TestError> {
    match super::super::Cli::try_parse_from_args(["sipnab", "--", "g729", "status"]) {
        Ok(_) => Err("parsed".into()),
        Err(e) => {
            let text = e.to_string();
            assert!(text.contains("run `sipnab g729 status`"), "{text}");
            Ok(())
        }
    }
}

#[test]
fn the_parse_keeps_an_unquoted_filter() -> Result<(), TestError> {
    let cli = super::super::Cli::try_parse_from_args(["sipnab", "-N", "udp", "port", "5060"])?;
    assert_eq!(cli.bpf_filter, ["udp", "port", "5060"], "words kept");
    Ok(())
}

#[test]
fn the_parse_keeps_a_port_range() -> Result<(), TestError> {
    let cli = super::super::Cli::try_parse_from_args(["sipnab", "portrange", "5060-5080"])?;
    assert_eq!(cli.bpf_filter, ["portrange", "5060-5080"], "words kept");
    Ok(())
}

// ── without_trailing_value_tip ─────────────────────────────────────────

/// clap's rendered error for `args` on the capture command line.
fn parse_error(args: &[&str]) -> Result<String, TestError> {
    match super::super::Cli::try_parse_from_args(argv(args)) {
        Ok(_) => Err(format!("{args:?} parsed").into()),
        Err(e) => Ok(e.to_string()),
    }
}

#[test]
fn an_unknown_flag_gets_no_tip_to_pass_it_after_double_dash() -> Result<(), TestError> {
    let text = parse_error(&["-f", "x.toml", "--check-config"])?;
    assert!(text.contains("--check-config"), "names the flag: {text}");
    assert!(!text.contains("as a value"), "no -- tip: {text}");
    assert!(!text.contains("-- --check-config"), "no -- tip: {text}");
    Ok(())
}

#[test]
fn an_unknown_flag_still_gets_the_did_you_mean_tip() -> Result<(), TestError> {
    let text = parse_error(&["--confi", "x.toml"])?;
    assert!(text.contains("--config"), "the near flag: {text}");
    assert!(!text.contains("as a value"), "{text}");
    Ok(())
}

#[test]
fn an_unknown_flag_error_keeps_its_kind_and_exit_code() -> Result<(), TestError> {
    match super::super::Cli::try_parse_from_args(["sipnab", "--check-config"]) {
        Ok(_) => Err("parsed".into()),
        Err(e) => {
            assert_eq!(e.kind(), clap::error::ErrorKind::UnknownArgument, "kind");
            assert_eq!(e.exit_code(), 2, "exit code");
            Ok(())
        }
    }
}

#[test]
fn the_tip_removal_leaves_other_errors_alone() {
    let cmd = toy();
    let e = cmd
        .clone()
        .error(clap::error::ErrorKind::InvalidValue, "bad");
    let before = e.to_string();
    assert_eq!(
        without_trailing_value_tip(e).to_string(),
        before,
        "an error without the tip is unchanged"
    );
}

#[test]
fn the_tip_removal_drops_the_tip_from_a_clap_error() -> Result<(), TestError> {
    // A toy command with a trailing positional produces the same tip.
    let e = match toy().try_get_matches_from(["toy", "--nope"]) {
        Ok(_) => return Err("parsed".into()),
        Err(e) => e,
    };
    assert!(
        e.to_string().contains("as a value"),
        "clap's tip is there first: {e}"
    );
    let text = without_trailing_value_tip(e).to_string();
    assert!(!text.contains("as a value"), "{text}");
    assert!(text.contains("--nope"), "{text}");
    Ok(())
}
