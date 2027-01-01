// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! sipnab — SIP & RTP capture, analysis, and security tool.
//!
//! The binary is a thin dispatcher (WS2): parse arguments, run the
//! immediate commands, load config, build a `bootstrap::RunPlan`, launch
//! the capture, and hand off to the TUI or batch runner in `sipnab::app`.

// Same production-path panic policy as the library (tests exempt via
// clippy.toml).
#![warn(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented
)]

// Faster general-purpose allocator: sipnab's offline ingestion does one heap
// allocation per captured packet, so the allocator is on the hot path.
//
// NOT under ThreadSanitizer. mimalloc is C compiled by the `cc` crate, and
// `-Zsanitizer=thread` instruments Rust only, so TSan sees neither its
// alloc/free (no shadow reset when a block is recycled) nor its internal
// cross-thread synchronization (no happens-before edges). Every block mimalloc
// hands from one thread to another therefore reads as a data race. That is not
// a hypothetical: it made `sanitizers.yml` report a race on the file-capture
// path, and the report named `read`/`Vec::append_elements_unreserved` with no
// allocator frame in either stack — so a name-based TSan suppression could not
// have matched it. Removing the uninstrumented allocator is the only fix that
// addresses the cause.
//
// `cfg(sanitize = "thread")` would say this directly but is nightly-only
// (E0658), and the release build is pinned to stable; a Cargo feature would be
// worse still, since `--all-features` runs throughout this repo and would drop
// mimalloc from ordinary test builds. Hence a plain cfg, set by RUSTFLAGS in
// the sanitizer job and declared in build.rs so a typo cannot pass silently.
#[cfg(not(sipnab_tsan))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use sipnab::app::batch::{self, BatchProcessing};
use sipnab::app::bootstrap::{self, RunMode};
use sipnab::cli::Cli;
use sipnab::signals;

/// Binary entry point: run the startup sequence end to end.
///
/// Parses CLI arguments, initializes logging, runs the immediate commands
/// (`--setup-caps`, `--strip-secrets`, `--mint-token`), installs signal and
/// panic handlers, reads the config file and declares the node name, writes
/// the run provenance record when `--run-provenance-file` asked for one, runs
/// the vCon forwarder when `--vcon-forward` names a spool, validates and
/// applies the configuration,
/// plans the run, launches the capture, and dispatches to the TUI or batch
/// runner.
///
/// # Side effects
///
/// Installs the global mimalloc allocator, writes to stdout/stderr via
/// `tracing`, irreversibly blocks privilege escalation through `exec`,
/// installs SIGINT/SIGTERM/SIGUSR1 handlers and the panic hook,
/// opens capture devices, may drop privileges and chroot, and calls
/// `std::process::exit` for the immediate commands and on fatal errors
/// (exit code 2 on argument-validation failure, and on a provenance record
/// `--run-provenance-file` could not write).
fn main() {
    // 00. Decide once, at start, whether standard output can be written:
    //     closed before the process started (recorded ahead of the runtime's
    //     start-up), or open but not for writing. Every write to standard
    //     output is refused from then on, and the run exits 6. See
    //     `sipnab::output::stdout`.
    let _ = sipnab::output::stdout::unwritable();

    // 0. The scanner-kill worker process is this binary too, started by a
    //    parent run with `--internal-kill-worker` as its FIRST argument. It is
    //    dispatched before the command line is parsed, so no combination of
    //    ordinary flags can reach it, and it never reaches anything below: it
    //    sets up its own logging and hardening and exits. See
    //    `process_isolation::worker_process`.
    if let Some(code) = sipnab::process_isolation::worker_process::run_if_requested() {
        sipnab::capture::archive::release_run_and_exit(code);
    }

    // 0b. The subcommands, `sipnab g729 install|status` (the G.729 codebook
    //     tables), `sipnab fleet ...` (many instances) and `sipnab cert
    //     create` (a certificate for the HTTPS listeners): commands of their
    //     own, dispatched before the capture command line is parsed, because
    //     they share none of its flags and the trailing capture-filter
    //     positional would otherwise read their words as a filter. The word
    //     is found after the leading options too (`sipnab -F g729 status`),
    //     by one rule for both; an option before it that the subcommand does
    //     not take is refused, exit 2, naming the command to type. See
    //     `sipnab::cli::argv_order`. Each opens no capture and exits.
    {
        use sipnab::cli::argv_order::{Route, Subcommand};
        let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
        // Before anything that could repeat an argument reads it.
        if let Some(msg) = sipnab::cli::given::refusal(&argv) {
            let e = clap::Error::raw(clap::error::ErrorKind::ValueValidation, format!("{msg}\n"));
            std::process::exit(sipnab::output::stdout::clap_exit_code(&e));
        }
        match sipnab::cli::argv_order::route(&argv) {
            Route::Capture => {}
            Route::Subcommand { which, args } => {
                let code = match which {
                    Subcommand::G729 => run_g729_command(args),
                    Subcommand::Fleet => run_fleet_command(args),
                    Subcommand::Cert => run_cert_command(args),
                    Subcommand::Completions => bootstrap::run_completions_command(args),
                };
                std::process::exit(sipnab::output::stdout::exit_code(code));
            }
            Route::Refuse(msg) => {
                use clap::CommandFactory as _;
                let e = Cli::command().error(clap::error::ErrorKind::ArgumentConflict, msg);
                std::process::exit(sipnab::output::stdout::clap_exit_code(&e));
            }
        }
    }

    // 0d. Raise the capture capabilities this process is permitted into its
    //     effective set. Before any thread starts, because capability sets
    //     belong to a thread and each new thread copies its creator's. The
    //     container image's binary carries them permitted only (`+p`), so
    //     without this its non-root user holds them and cannot use them. See
    //     `privilege::raise_capture_capabilities`. Logged once logging is up.
    let raised = sipnab::privilege::raise_capture_capabilities();

    // 1. Parse CLI arguments and set up logging.
    let cli = Cli::parse_args();
    bootstrap::init_logging(&cli);
    match raised {
        Ok(Some(set)) => tracing::debug!(
            "raised the permitted capture capabilities into the effective set ({set:#x})"
        ),
        Ok(None) => {}
        Err(e) => tracing::warn!("could not raise the permitted capture capabilities: {e}"),
    }

    // 1b-4. Everything decided by the command line, and the config file read
    //       but not yet applied.
    run_immediate_steps(&cli);
    let read = run_validation_steps(&cli);

    // 5. Apply the configuration read in step 3a, and [limits].
    let loaded = match read.and_then(|read| bootstrap::apply_config(&cli, read)) {
        Ok(loaded) => loaded,
        Err(e) => e.exit(),
    };

    // 5a. What this run loaded, as digests, for the fleet inventory
    //     (`GET /v1/inventory`, `fleet_inventory`). Taken once, here, so the
    //     answer describes the configuration this run applied. The secret
    //     files are stamped here too: before the chroot and the privilege
    //     drop, so the stat sees the files the run reads.
    #[cfg(any(feature = "api", feature = "mcp"))]
    {
        let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
        let stamps = bootstrap::secret_files(&cli, &loaded.config)
            .iter()
            .map(|f| sipnab::output::inventory::SecretFileStamp::of(&f.setting, &f.path))
            .collect();
        sipnab::output::inventory::record_run(
            sipnab::output::inventory::RunRecord::of(&loaded, &argv, chrono::Utc::now())
                .with_secret_files(stamps),
        );
    }

    // 5b-6b. The crash policy, and the commands that need only the config.
    run_config_steps(&cli, &loaded);

    // 7. Decide everything up front: source, capture config, portrange,
    //    filters, policy, run mode.
    let mut plan = match bootstrap::plan(&cli, &loaded.config) {
        Ok(plan) => plan,
        Err(e) => e.exit(),
    };
    // The capture-source table's size, before any capture can name a source.
    sipnab::capture::packet::set_max_capture_sources(plan.max_capture_sources);

    // 7b. --relay-holdings: ask the relay what it holds and exit, before any
    //     capture opens. The permit is decided from the planned source.
    if let Some(code) = bootstrap::run_relay_holdings(&cli, &loaded.config, plan.source.as_ref()) {
        sipnab::capture::archive::release_run_and_exit(code);
    }
    // 7c. --relay-sessions: the same, for the sessions snapshot.
    // 7d. --relay-stats, --relay-stats-interval, --relay-compare: a question
    //     this run cannot ask is refused here, exit 2, before a file is read.
    if let Some(code) = bootstrap::run_relay_sessions(&cli, &loaded.config, plan.source.as_ref())
        .or_else(|| bootstrap::refuse_unaskable_relay_questions(&cli, plan.source.as_ref()))
    {
        sipnab::capture::archive::release_run_and_exit(code);
    }

    say_when_headless_only_by_the_build(&cli);
    sipnab::app::recording_law::say_before_a_capture(
        &cli,
        &loaded.config,
        opens_the_tui(&plan.mode),
    );

    // 7e. The free-disk floor of the run's outputs (`--min-free-disk`):
    //     checked once now, before the capture opens, chroots or drops its
    //     privileges (each directory is opened here, so the watch still
    //     reaches it after), then every 5 s on a thread `launch_and_dispatch`
    //     starts after the launch. Below a `--min-free-disk` floor now, the
    //     run does not start: exit 4. A `--cores` run is checked only here.
    let disk_watch = start_disk_watch(&cli, &plan.vcon_rules);

    // 8. Multi-core offline reconstruction bypasses the capture thread.
    //
    //    It still needs the file set, and the set is already on the plan:
    //    `plan()` named it, so `plan.inputs` holds every file `-I` names,
    //    judged into the timestamp-ordered set before the read. Dispatching
    //    here — before `launch` — used to discard it and let `run_cores_file`
    //    re-derive the input from `cli.primary_input()`, i.e. the first `-I`
    //    *argument*. For `-I <directory>`, `-I '<glob>'` or repeated `-I` that
    //    argument is not a file, so the pcap opener was handed a directory and
    //    the run reported nothing while exiting 0.
    if matches!(plan.mode, RunMode::CoresFile) {
        let stores = run_cores_file(&cli, &loaded, &mut plan);
        // Returning from `main` runs no destructor for a static, so the
        // members `-I` extracted are released explicitly on this way out too,
        // and the exit status is the one `release_run_and_exit` would give:
        // 0, or 129 after SIGHUP. The stores are kept until the exit, as
        // below.
        batch::RunStores::release_run_and_exit(Some(stores), 0);
    }

    // 9-10. Launch the capture and hand it to the selected mode.
    let stores = launch_and_dispatch(cli, loaded, plan, disk_watch);

    // A run that ends here, rather than through an earlier
    // `release_run_and_exit`, releases what `-I` extracted and exits 0, or 129
    // when SIGHUP stopped it (OPS-5). A batch run's stores are kept until the
    // exit rather than freed just before it (see `batch::RunStores`).
    batch::RunStores::release_run_and_exit(stores, 0);
}

/// Whether this run opens the terminal UI.
fn opens_the_tui(mode: &RunMode) -> bool {
    #[cfg(feature = "tui")]
    {
        matches!(mode, RunMode::Tui)
    }
    #[cfg(not(feature = "tui"))]
    {
        let _ = mode;
        false
    }
}

/// Step 7e of [`main`]: the first free-disk check, before the launch. Below a
/// `--min-free-disk` floor the run does not start: `disk_floor::start` has
/// printed why, and the process exits 4 (row `--min-free-disk` of
/// `sipnab::early_exit`). Returns the watch the launch keeps checking.
fn start_disk_watch(cli: &Cli, rules: &[batch::VconRule]) -> Option<sipnab::disk_floor::DiskWatch> {
    match sipnab::disk_floor::start(cli, rules) {
        Ok(watch) => watch,
        Err(code) => sipnab::capture::archive::release_run_and_exit(code),
    }
}

/// Step 0b of [`main`]: `sipnab fleet ...` with `args`, the words its own
/// parser reads, and `sipnab fleet` as the command's own name in its help
/// and errors.
fn run_fleet_command(args: Vec<std::ffi::OsString>) -> i32 {
    #[cfg(feature = "api")]
    {
        // As step 2b does for the capture: no exec of a `sipnab fleet`
        // command gains privileges, and `fleet serve` can install its path
        // sandbox, which needs this flag without CAP_SYS_ADMIN.
        if let Err(e) = sipnab::privilege::block_privilege_escalation() {
            use std::io::Write as _;
            // `writeln!`, not `eprintln!`: a closed stderr must not panic.
            let _ = writeln!(
                std::io::stderr(),
                "sipnab fleet: could not block privilege escalation through exec: {e}"
            );
        }
        let args = std::iter::once(std::ffi::OsString::from("sipnab fleet")).chain(args);
        sipnab::app::fleet::main(args)
    }
    #[cfg(not(feature = "api"))]
    {
        use std::io::Write as _;
        let _ = args;
        // `writeln!`, not `eprintln!`: a closed stderr must not panic.
        let _ = writeln!(
            std::io::stderr(),
            "sipnab fleet needs a build with the api feature"
        );
        1
    }
}

/// Step 0b of [`main`]: `sipnab cert ...` with `args`, the words its own
/// parser reads, and `sipnab cert` as the command's own name in its help
/// and errors.
fn run_cert_command(args: Vec<std::ffi::OsString>) -> i32 {
    #[cfg(any(feature = "api", feature = "metrics"))]
    {
        let args = std::iter::once(std::ffi::OsString::from("sipnab cert")).chain(args);
        sipnab::app::cert::main(args)
    }
    #[cfg(not(any(feature = "api", feature = "metrics")))]
    {
        use std::io::Write as _;
        let _ = args;
        // `writeln!`, not `eprintln!`: a closed stderr must not panic.
        let _ = writeln!(
            std::io::stderr(),
            "sipnab cert needs a build with the api or the metrics feature"
        );
        1
    }
}

/// Step 0b of [`main`]: `sipnab g729 ...` with `args`, the words its own
/// parser reads, and `sipnab g729` as the command's own name in its help
/// and errors.
fn run_g729_command(args: Vec<std::ffi::OsString>) -> i32 {
    #[cfg(feature = "g729")]
    {
        let args = std::iter::once(std::ffi::OsString::from("sipnab g729")).chain(args);
        sipnab::app::g729_install::main(args)
    }
    #[cfg(not(feature = "g729"))]
    {
        use std::io::Write as _;
        let _ = args;
        // `writeln!`, not `eprintln!`: a closed stderr must not panic.
        let _ = writeln!(std::io::stderr(), "{}", sipnab::rtp::g729_tables::NOT_BUILT);
        1
    }
}

/// Steps 1a to 2b of [`main`]: the key pipe, archive passwords, the immediate
/// commands, and the exec privilege block. Each step either continues or exits the
/// process.
fn run_immediate_steps(cli: &Cli) {
    // 1a. Before the first program this run can start, which is
    //     --archive-password-command in step 1b: the pipe that carries TLS
    //     secrets is not for it to hold.
    bootstrap::withhold_keylog_fd(cli);

    // 1b. Archive passwords, from every source the operator configured,
    //     before anything below resolves `-I`: the immediate commands in step
    //     2 read inputs too. A source that cannot supply one is an argument
    //     error, the same as a malformed flag.
    if let Err(msg) = bootstrap::install_archive_passwords(cli) {
        bootstrap::PlanError::usage(msg).exit();
    }

    // 2. Immediate commands that run before config load (--setup-caps,
    //    --strip-secrets).
    if let Some(code) = bootstrap::run_startup_commands(cli) {
        sipnab::capture::archive::release_run_and_exit(code);
    }

    // 2b. Give up the ability to gain privileges through exec, for every run
    //     mode and whether or not this process is root.
    //
    //     Here, and not inside `drop_privileges`, because it has no
    //     precondition and that function has two — `--no-priv-drop`, and "not
    //     root, nothing to shed" — both of which return before the flag was
    //     reached. `sipnab --setup-caps` runs capture as an ordinary user
    //     holding cap_net_raw, which is the second of those, and this call
    //     covers it. See `privilege::block_privilege_escalation`.
    //
    //     After step 2 rather than before it: `--setup-caps` runs
    //     `sudo setcap`, and sudo is itself a setuid binary that this flag
    //     would render useless. Before step 3 so that no input has been read
    //     and no event hook can have been spawned. `--cores N -I file`
    //     dispatches without reaching `bootstrap::launch`, which is the other
    //     reason this does not live down there with the drop.
    if let Err(e) = sipnab::privilege::block_privilege_escalation() {
        // Not fatal: a kernel too old for PR_SET_NO_NEW_PRIVS is not a reason
        // to refuse to capture. Loud, though — this is the whole difference
        // between a hardened process and one that only logged that it was.
        tracing::warn!("Could not block privilege escalation through exec: {e}");
    }
}

/// Steps 3 to 4 of [`main`]: signal handlers and argument validation, the
/// config file read, the node name, the run provenance record, and the
/// commands that exit (`--mint-token`, `--vcon-forward`, `--vcon-fetch`).
/// Each step either continues or exits the process.
///
/// # Returns
///
/// The config file as read in step 3a, or why it could not be read, for step
/// 5 to apply or refuse. A read that failed stops the run there, after the
/// record is written, as it did when step 5 also read the file.
fn run_validation_steps(cli: &Cli) -> Result<sipnab::config::LoadedConfig, bootstrap::PlanError> {
    // 3. Signal handlers + argument-combination validation.
    signals::install_handlers();
    if let Err(msg) = cli.validate() {
        bootstrap::PlanError::usage(msg.to_string()).exit();
    }
    // 3a. Read the config file, applying nothing in it yet. The one setting
    //     needed before step 5 is the node name, which the record below
    //     carries: declared after the record, it lost to the host name the
    //     record fixed by reading it first, and the record and every vCon of
    //     the run named the host instead of the node.
    let read = bootstrap::read_config(cli);
    bootstrap::declare_node_name(cli, read.as_ref().ok().map(|loaded| &loaded.config));

    // 3a'. The TLS profile of every TLS client and listener this run builds:
    //      --tls-profile, else [tls] profile of the file read in 3a, else
    //      hybrid; and whether a classical key exchange will do. Here, before step 4b: --vcon-forward, --vcon-fetch and
    //      --vcon-audio-fetch build their HTTPS clients and exit before step
    //      5, and one built before the profile is installed would use
    //      hybrid under --tls-profile cnsa2. A file that could not be read
    //      gives no key; such a run stops at step 5 or in its own command.
    let (profile, allow_classical) = read.as_ref().map_or_else(
        |_| {
            let none = sipnab::config::Config::default();
            (cli.tls_profile(&none), cli.allow_classical_tls(&none))
        },
        |loaded| {
            (
                cli.tls_profile(&loaded.config),
                cli.allow_classical_tls(&loaded.config),
            )
        },
    );
    bootstrap::install_tls_rules(profile, allow_classical);

    // 3a''. The signature algorithms that count, for the reason 3a' gives:
    //       --vcon-forward, --vcon-fetch and --vcon-resign sign and verify
    //       and exit before step 5.
    bootstrap::install_signature_algorithms(read.as_ref().map_or_else(
        |_| cli.signature_algorithms(&sipnab::config::Config::default()),
        |loaded| cli.signature_algorithms(&loaded.config),
    ));

    // 3b. Record how this run was invoked, when --run-provenance-file named a
    //     file. Here and not later: everything above this point either exits,
    //     is a decision about THIS argv, or read the config file without
    //     applying it, and everything below applies the config, opens a device
    //     or mints a credential. A record written after any of that would be a
    //     record of a run already in progress.
    //
    //     Fatal on failure, deliberately. A best-effort provenance line would
    //     leave its own absence ambiguous -- "not enabled" or "the disk was
    //     full" -- and no reader could tell which. Nothing is lost by stopping
    //     here: no packet has been read.
    if let Err(msg) = sipnab::app::run_provenance::write_record(cli) {
        bootstrap::PlanError::usage(msg).exit();
    }

    // 4. --mint-token: mint a signed bearer token and exit.
    if let Some(code) = bootstrap::run_mint_token(cli) {
        sipnab::capture::archive::release_run_and_exit(code);
    }

    // 4b. --vcon-forward: deliver a vCon spool to a store, as a process of
    //     its own. It applies the config read in step 3a, for
    //     [vcon_forward], and opens no capture: it reads no packet, and clap refused every capture flag
    //     beside it.
    // The vCon commands below run and exit here, before the capture run's
    // notice. A configuration that could not be read says nothing yet: the
    // command it stops prints the error.
    if let Ok(loaded) = &read {
        sipnab::app::recording_law::say_before_a_vcon_command(cli, &loaded.config);
    }

    if let Some(code) = bootstrap::run_vcon_forward(cli, &read) {
        sipnab::capture::archive::release_run_and_exit(code);
    }

    // 4c. --vcon-fetch: read stored vCons back by uuid, as a process of its
    //     own, for the same reasons: it applies the config read in step 3a,
    //     for [vcon_fetch], and opens no capture.
    if let Some(code) = bootstrap::run_vcon_fetch(cli, &read) {
        sipnab::capture::archive::release_run_and_exit(code);
    }

    // 4d. --vcon-spool-status: print the export spool's state and exit. Reads
    //     files only; opens no capture and no connection.
    if let Some(code) = bootstrap::run_vcon_spool_status(cli) {
        sipnab::capture::archive::release_run_and_exit(code);
    }

    // 4e. --vcon-resign: re-sign a signed vCon for an archive and exit. It
    //     applies the config read in step 3a, for [vcon_input], and opens
    //     no capture and no connection.
    if let Some(code) = bootstrap::run_vcon_resign(cli, &read) {
        sipnab::capture::archive::release_run_and_exit(code);
    }

    // 4f. --vcon-audio-fetch: fetch, check and decrypt the audio a vCon
    //     names by url and exit. It applies the config read in step 3a, for
    //     [vcon_input], and opens no capture.
    if let Some(code) = bootstrap::run_vcon_audio_fetch(cli, &read) {
        sipnab::capture::archive::release_run_and_exit(code);
    }
    read
}

/// Steps 5b to 6b of [`main`]: the crash policy, then the commands that need
/// the loaded config and exit (`--panic-selftest`, `--dump-config`,
/// `--journal-show`/`--revert-actions`, `--uprobe-list`).
#[expect(
    clippy::panic,
    reason = "--panic-selftest exists to exercise the crash hook this installs; the panic is the feature"
)]
fn run_config_steps(cli: &Cli, loaded: &sipnab::config::LoadedConfig) {
    // 5b. Crash policy: from here on, a panic restores the terminal,
    //     writes a crash report per [crash], and exits or dumps core.
    sipnab::crash::install_panic_hook(sipnab::crash::CrashPolicy::from_config(
        &loaded.config.crash,
    ));
    if cli.config_args.panic_selftest {
        panic!("panic-selftest: intentional panic to verify crash handling");
    }

    // 5c. Where this run finds the G.729 codebook tables: --g729-tables,
    //     [g729] tables, or the default file. Nothing is read until a G.729
    //     stream is decoded.
    sipnab::rtp::g729_tables::configure(
        cli.g729_table_location(
            &loaded.config,
            sipnab::rtp::g729_tables::default_table_file_here(),
        ),
        loaded.config.g729.auto_install.unwrap_or(false),
    );

    // 6. --dump-config: print the effective config and exit. What a run would
    //    refuse when it plans is refused here too, by planning one, so `-D`
    //    answers "would a run accept this file".
    if cli.config_args.dump_config {
        if let Err(e) = bootstrap::refuse_what_a_run_would(cli, &loaded.config) {
            e.exit();
        }
        sipnab::capture::archive::release_run_and_exit(bootstrap::dump_config(loaded));
    }

    // 6a. --journal-show / --revert-actions: see or back out what sipnab did
    //     to other systems, and exit. Before any capture: recovery must not
    //     wait for, or depend on, a packet source.
    if let Some(code) = bootstrap::run_journal_command(cli, &loaded.config) {
        sipnab::capture::archive::release_run_and_exit(code);
    }

    // 6b. --uprobe-list: report which TLS libraries this host is running and
    //     exit, without installing anything in the kernel. Answers the question
    //     that decides whether a uprobe capture is worth starting.
    if cli.tls_args.uprobe_list {
        sipnab::capture::archive::release_run_and_exit(bootstrap::uprobe_list(cli));
    }
}

/// Step 8 of [`main`]: multi-core offline reconstruction over the file set
/// the plan named.
fn run_cores_file(
    cli: &Cli,
    loaded: &sipnab::config::LoadedConfig,
    plan: &mut bootstrap::RunPlan,
) -> batch::RunStores {
    batch::run_cores_file(
        cli,
        &loaded.config,
        &plan.capture_config,
        plan.portrange,
        plan.inputs.take(),
        plan.filter_expr.as_ref(),
        &plan.vcon_rules,
    )
}

/// Print [`Cli::no_tui_build_notice`] when it has a line for this run.
///
/// A build without the TUI prints where a build with it would have opened
/// the TUI. A run that asked for neither says why, once, to a terminal.
fn say_when_headless_only_by_the_build(cli: &Cli) {
    let on_a_terminal = std::io::IsTerminal::is_terminal(&std::io::stderr());
    if let Some(notice) = cli.no_tui_build_notice(on_a_terminal) {
        use std::io::Write as _;
        // `writeln!`, not `eprintln!`: a closed stderr must not panic.
        let _ = writeln!(std::io::stderr(), "{notice}");
    }
}

/// Steps 9 and 10 of [`main`]: launch the capture, then run the TUI or the
/// batch runner over it. Returns a batch run's stores; `None` after the TUI.
/// `disk_watch`, the free-disk watch step 7e started, is checked every 5 s
/// from the end of the launch on.
fn launch_and_dispatch(
    cli: Cli,
    loaded: sipnab::config::LoadedConfig,
    plan: bootstrap::RunPlan,
    disk_watch: Option<sipnab::disk_floor::DiskWatch>,
) -> Option<batch::RunStores> {
    // 9. Launch the capture: channel, capture thread, readiness handshake,
    //    chroot, privilege drop, runtime hardening.
    let launched = bootstrap::launch(
        &cli,
        &loaded.config,
        plan.source,
        plan.inputs,
        &plan.capture_config,
        &plan.mode,
        &plan.vcon_rules,
    );

    // 9b. The free-disk watch's thread: after the launch, so it never exists
    //     when the privilege drop runs.
    if let Some(watch) = disk_watch {
        sipnab::disk_floor::watch_during_run(watch);
    }

    // 10. Dispatch to the selected mode.
    match plan.mode {
        // The arm exists only where the variant does: a build without the
        // `tui` feature has no `RunMode::Tui`, so this match is exhaustive
        // there without an arm that runs nothing.
        #[cfg(feature = "tui")]
        RunMode::Tui => {
            sipnab::app::tui_mode::run_tui_mode(
                cli,
                loaded.config,
                sipnab::config::ConfigOrigin {
                    source: loaded.source,
                    shadowed: loaded.shadowed,
                },
                plan.capture_config,
                launched,
                plan.policy,
                #[cfg(feature = "metrics")]
                plan.metrics_bind,
            );
            None
        }
        RunMode::Batch => Some(batch::run(
            cli,
            &loaded.config,
            plan.capture_config,
            batch::CaptureFeed {
                handle: launched.handle,
                rx: launched.rx,
                kill_worker: launched.kill_worker,
            },
            BatchProcessing {
                matcher: plan.matcher,
                filter_expr: plan.filter_expr,
                vcon_rules: plan.vcon_rules,
                output_opts: plan.output_opts,
                event_exec: plan.event_exec,
                input_files: launched.input_files,
                second_read: launched.second_read,
                relay: launched.relay,
                #[cfg(feature = "tls")]
                keylog_source: launched.keylog_source,
            },
            plan.policy,
        )),
        #[expect(
            clippy::unreachable,
            reason = "step 8 in main returns for CoresFile before this function is called"
        )]
        RunMode::CoresFile => unreachable!("handled before launch"),
    }
}
