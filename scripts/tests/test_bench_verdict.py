# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

"""scripts/bench-verdict.py, and bench/regression-gate.sh --reference.

The throughput gate shares its host with three other runners and the local
gates. Measured alone, a loaded host reads as a regression: 30.7% of
baseline on 2026-10-15, 34.7% on 2026-10-28 and 54.5% on 2026-11-04, each
for a commit that an interleaved A/B on the same host measured level with
its predecessor. So the gate measures the last release's binary in the same
run, alternating with the candidate, and judges the ratio. Load slows both;
a regression slows only the candidate.
"""

import json
import os
import re
import pathlib
import subprocess
import time

import pytest
import workflow_yaml

from conftest import SCRIPTS, load

verdict = load("bench-verdict")
REPO = SCRIPTS.parent
GATE = REPO / "bench" / "regression-gate.sh"
WORKFLOW = REPO / ".github" / "workflows" / "bench.yml"

BASE = 3_520_000
FLOOR = 80


def test_a_candidate_level_with_the_reference_passes():
    v = verdict.judge([(3.4e6, 3.3e6), (3.5e6, 3.5e6), (3.3e6, 3.4e6)], BASE, FLOOR)
    assert v.status == "ok"
    assert v.exit_code == 0


def test_a_candidate_slower_than_the_floor_ratio_is_a_regression():
    v = verdict.judge([(3.4e6, 2.0e6), (3.5e6, 2.1e6), (3.3e6, 1.9e6)], BASE, FLOOR)
    assert v.status == "regression"
    assert v.exit_code == 1


def test_a_loaded_host_slows_both_and_still_passes_when_the_reference_is_usable():
    # 2026-11-04 12:57Z, load 21: both binaries near 2.9M, B/A about 1.0.
    v = verdict.judge([(2.94e6, 2.89e6), (3.04e6, 2.93e6), (2.75e6, 2.80e6)], BASE, FLOOR)
    assert v.status == "ok"


def test_a_reference_below_the_floor_refuses_to_judge():
    # Both at about 55% of baseline: the host, not the candidate.
    v = verdict.judge([(1.9e6, 1.9e6), (2.0e6, 1.8e6), (1.9e6, 2.0e6)], BASE, FLOOR, [26, 32, 13], 14)
    assert v.status == "too-loaded"
    assert v.exit_code == 3


@pytest.mark.parametrize("loads", [[3, 9, 13.9], [40, 2, 2], []])
def test_a_slow_reference_on_a_host_that_is_not_loaded_is_a_failure(loads):
    # A release at 79% of the figure would otherwise end every night unjudged.
    v = verdict.judge([(2.78e6, 2.78e6)] * 3, BASE, FLOOR, loads, 14)
    assert (v.status, v.exit_code) == ("slow-reference", 4)


def test_refusal_wins_even_when_the_ratio_looks_like_a_regression():
    # Under that much load the ratio itself is noise (0.18-0.65M on 10-28).
    v = verdict.judge([(1.0e6, 0.4e6), (1.1e6, 0.5e6), (0.9e6, 0.4e6)], BASE, FLOOR, [30] * 3, 14)
    assert v.status == "too-loaded"


def test_the_ratio_is_the_median_of_per_round_ratios():
    # One wild round does not decide it.
    v = verdict.judge([(3.0e6, 3.0e6), (3.0e6, 3.0e6), (3.0e6, 0.3e6)], BASE, FLOOR)
    assert v.ratio == pytest.approx(1.0)
    assert v.status == "ok"


def test_the_floor_ratio_itself_passes():
    v = verdict.judge([(3.0e6, 2.4e6)], BASE, FLOOR)
    assert v.status == "ok"


def test_the_reference_floor_itself_is_usable():
    v = verdict.judge([(BASE * 0.8, BASE * 0.8)], BASE, FLOOR)
    assert v.status == "ok"


def test_no_rounds_is_refused_not_passed():
    with pytest.raises(ValueError, match="no rounds were measured"):
        verdict.judge([], BASE, FLOOR)


@pytest.mark.parametrize("rounds", [
    [(0, 3.0e6)],
    [(3.0e6, 3.0e6), (3.0e6, 3.0e6), (0, 3.0e6)],  # a good median
])
@pytest.mark.parametrize("load,status", [(2, "slow-reference"), (30, "too-loaded")])
def test_a_round_with_a_zero_reference_is_refused_not_divided(rounds, load, status):
    v = verdict.judge(rounds, BASE, FLOOR, [load] * len(rounds), 14)
    assert v.status == status and v.exit_code != 0


# --- the gate itself, driven end to end with stand-in binaries -------------


def fake(tmp_path, name, seconds):
    """A 'sipnab' that takes `seconds` per run: 535000/seconds pkts/s.

    Every run other than --version appends `name` to calls.log, so a test can
    read the order the gate really ran the binaries in.
    """
    p = tmp_path / name
    log = tmp_path / "calls.log"
    p.write_text("#!/bin/sh\n"
                 f'[ "$1" = --version ] && {{ echo "fake {name}"; exit 0; }}\n'
                 f"echo {name} >> '{log}'\n"
                 f"sleep {seconds}\n")
    p.chmod(0o755)
    return p


# A baseline so low that no stand-in, however loaded the host, measures under
# a floor of it: the tests that judge a ratio cannot be refused as "too loaded".
TEST_BASELINE_PKTS = 1000


def baseline_file(tmp_path, pkts=TEST_BASELINE_PKTS, floor_pct=80, name="baseline.json"):
    p = tmp_path / name
    p.write_text(json.dumps({"cores_4_pkts_per_s": pkts, "floor_pct": floor_pct}))
    return p


def gate(tmp_path, ref, cand, floor_pct=80, rounds=3, baseline="test", load="0.00"):
    """Run the real gate. Load on the host running the tests can only make a
    stand-in slower, and it slows each run by about the same added time, which
    narrows the gap between two stand-ins (2026-11-21: about 3 ms a run at load
    8, about 0.5 s at load 24). So the ratio tests read a test baseline the
    refusal cannot trip on, and a floor that a regression's gap stays under
    for any added time up to OVERHEAD_LIMIT. `baseline=None` reads the
    committed bench/baseline.json."""
    corpus = tmp_path / "corpus.pcap"
    corpus.write_bytes(b"\0")
    env = dict(os.environ, SIPNAB_BENCH_QUIET_WAIT="0",
               SIPNAB_BENCH_ROUNDS=str(rounds),
               SIPNAB_PERF_FLOOR_PCT=str(floor_pct),
               SIPNAB_BENCH_LOADAVG=str(tmp_path / "loadavg"))
    (tmp_path / "loadavg").write_text(f"{load} 1.00 1.00 1/900 1\n")
    env.pop("SIPNAB_BENCH_BASELINE_FILE", None)
    if baseline == "test":
        env["SIPNAB_BENCH_BASELINE_FILE"] = str(baseline_file(tmp_path))
    elif baseline is not None:
        env["SIPNAB_BENCH_BASELINE_FILE"] = str(baseline)
    return subprocess.run(
        ["bash", str(GATE), "--reference", str(ref), str(cand), str(corpus)],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=300)


@pytest.fixture(scope="module")
def level_run(tmp_path_factory):
    """One passing run, read by the tests below: each run costs seconds."""
    d = tmp_path_factory.mktemp("level")
    r = gate(d, fake(d, "ref", 0.05), fake(d, "cand", 0.05), floor_pct=10)
    r.calls = (d / "calls.log").read_text().split()
    return r


def test_the_gate_passes_a_candidate_level_with_its_reference(level_run):
    r = level_run
    assert r.returncode == 0, r.stdout + r.stderr
    assert "OK" in r.stdout


# The regression stand-ins and the floor that judges them. Every run of both
# pays the same added time o on a loaded host, so the ratio the gate sees is
# (REG_REF + o) / (REG_CAND + o); it stays under the floor while
# o < (floor * REG_CAND - REG_REF) / (1 - floor) = OVERHEAD_LIMIT.
REG_REF = 0.05
REG_CAND = 2.0
REG_FLOOR_PCT = 80
OVERHEAD_LIMIT = (REG_FLOOR_PCT / 100 * REG_CAND - REG_REF) / (1 - REG_FLOOR_PCT / 100)


def test_the_regression_floor_holds_for_seconds_of_added_time_a_run():
    # 7.75 s a run: fifteen times the 0.5 s the failing hook run of
    # 2026-11-21 implied at load 24.
    assert OVERHEAD_LIMIT > 7.0, OVERHEAD_LIMIT


def test_the_gate_fails_a_candidate_slower_than_its_reference(tmp_path):
    r = gate(tmp_path, fake(tmp_path, "ref", REG_REF), fake(tmp_path, "cand", REG_CAND),
             floor_pct=REG_FLOOR_PCT, rounds=1)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "FAIL" in r.stdout


def test_a_regression_is_caught_when_every_run_pays_the_same_added_time(tmp_path):
    # The 2026-11-21 failure, made deterministic: both stand-ins take 0.5 s
    # more a run, as the loaded host's start-up cost did. With the committed
    # baseline and a 20% floor the gate printed "ratio 24.4%" and "verdict OK".
    added = 0.5
    r = gate(tmp_path, fake(tmp_path, "ref", REG_REF + added),
             fake(tmp_path, "cand", REG_CAND + added), floor_pct=REG_FLOOR_PCT, rounds=1)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "FAIL: throughput" in r.stdout, r.stdout


def test_the_gate_reads_the_baseline_file_the_environment_names(tmp_path):
    named = baseline_file(tmp_path, pkts=4000, floor_pct=50, name="named.json")
    env = dict(os.environ, SIPNAB_BENCH_QUIET_WAIT="0", SIPNAB_BENCH_ROUNDS="1",
               SIPNAB_BENCH_BASELINE_FILE=str(named))
    env.pop("SIPNAB_PERF_FLOOR_PCT", None)
    corpus = tmp_path / "corpus.pcap"
    corpus.write_bytes(b"\0")
    r = subprocess.run(["bash", str(GATE), "--reference", str(fake(tmp_path, "ref", 0.05)),
                        str(fake(tmp_path, "cand", 0.05)), str(corpus)],
                       cwd=REPO, env=env, capture_output=True, text=True, timeout=300)
    assert "baseline  4000 pkts/s" in r.stdout, r.stdout + r.stderr
    assert "(50% of baseline)" in r.stdout, r.stdout
    assert r.returncode == 0, r.stdout + r.stderr


def test_a_named_baseline_file_that_does_not_exist_is_a_usage_error(tmp_path):
    missing = tmp_path / "absent.json"
    r = gate(tmp_path, fake(tmp_path, "ref", 0.05), fake(tmp_path, "cand", 0.05),
             rounds=1, baseline=missing)
    assert r.returncode == 2, r.stdout + r.stderr
    assert f"missing {missing}" in r.stdout, r.stdout


def test_a_baseline_path_with_a_quote_is_read_as_a_path(tmp_path):
    # The path reaches python as an argument, not as text inside its code.
    d = tmp_path / "it's here"
    d.mkdir()
    named = baseline_file(d, pkts=6000, floor_pct=10)
    r = gate(tmp_path, fake(tmp_path, "ref", 0.05), fake(tmp_path, "cand", 0.05),
             floor_pct=10, rounds=1, baseline=named)
    assert "baseline  6000 pkts/s" in r.stdout, r.stdout + r.stderr
    assert r.returncode == 0, r.stdout + r.stderr


def test_an_empty_baseline_variable_reads_the_committed_baseline(tmp_path):
    r = gate(tmp_path, fake(tmp_path, "ref", 0.05), fake(tmp_path, "cand", 0.05),
             floor_pct=1, rounds=1, baseline="")
    assert f"baseline  {GATE_BASELINE} pkts/s" in r.stdout, r.stdout + r.stderr


# What the gate's packet count and the committed baseline make of a stand-in's
# sleep: the gate reports 535000 / seconds as pkts/s (bench/regression-gate.sh
# PACKETS) and reads the baseline from bench/baseline.json.
GATE_PACKETS = 535_000
GATE_BASELINE = json.loads((REPO / "bench" / "baseline.json").read_text())["cores_4_pkts_per_s"]
REFUSAL_SECONDS = GATE_PACKETS / (0.8 * GATE_BASELINE)
REF_SLOW = 0.4


def test_the_stand_in_arithmetic_reads_the_gates_own_packet_count():
    assert f"PACKETS={GATE_PACKETS}\n" in GATE.read_text()


def test_the_gate_refuses_to_judge_when_the_reference_is_slow(tmp_path):
    # The refusal reads the reference alone. With an 80% floor the reference
    # is refused when it measures under 0.8 x the baseline, that is when one
    # run of the 535,000-packet corpus takes longer than
    # REFUSAL_SECONDS = 535000 / (0.8 x baseline): 0.19 s at the baseline of
    # 3,520,000 pkts/s. The reference stand-in takes 0.4 s a run, 2.1 times
    # that, and load on the test host only makes it slower. The candidate is
    # fast (0.05 s): nothing about it can cause the refusal, and a gate that
    # judged the ratio here would report a pass, not exit status 3.
    assert REF_SLOW > 2 * REFUSAL_SECONDS, (REF_SLOW, REFUSAL_SECONDS)
    r = gate(tmp_path, fake(tmp_path, "ref", REF_SLOW), fake(tmp_path, "cand", 0.05),
             floor_pct=80, rounds=1, baseline=None, load="99999.00")
    assert r.returncode == 3, r.stdout + r.stderr
    assert "host too loaded to judge" in r.stdout
    assert "FAIL: throughput" not in r.stdout


def test_the_gate_fails_for_a_slow_reference_on_a_free_host(tmp_path):
    r = gate(tmp_path, fake(tmp_path, "ref", REF_SLOW), fake(tmp_path, "cand", 0.05),
             floor_pct=80, rounds=1, baseline=None, load="0.10")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "FAIL: the reference binary itself" in r.stdout and "FAIL: throughput" not in r.stdout


def test_the_gate_records_load_beside_every_round(level_run):
    rounds = [l for l in level_run.stdout.splitlines() if l.startswith("round ")]
    assert len(rounds) == 3, level_run.stdout
    for line in rounds:
        assert "load " in line and "ref " in line and "cand " in line, line


def test_a_figure_is_finer_than_the_printed_speed(level_run):
    """In steps of 0.01M, a loss of 3% on SIP alone would not show."""
    figures = [int(n) for line in level_run.stdout.splitlines() if line.startswith("round ")
               for n in re.findall(r"(?:ref|cand)  ?([0-9]+)", line)]
    assert len(figures) == 6 and any(n % 10_000 for n in figures), level_run.stdout


def test_the_gate_alternates_which_binary_runs_first(level_run):
    # Collapse the six runs (warmup + five) of each measurement into one.
    order = [c for i, c in enumerate(level_run.calls)
             if i == 0 or c != level_run.calls[i - 1]]
    assert order == ["ref", "cand", "ref", "cand"], level_run.calls
    assert len(level_run.calls) == 3 * 2 * 6, level_run.calls
    firsts = [l.split("first ")[1].split()[0]
              for l in level_run.stdout.splitlines() if l.startswith("round ")]
    assert firsts == ["ref", "cand", "ref"], level_run.stdout


def test_the_nightly_passes_a_reference_binary():
    text = WORKFLOW.read_text()
    assert "bench/regression-gate.sh --reference" in text
    assert "bash bench/fetch-reference.sh" in text
    fetch = (REPO / "bench/fetch-reference.sh").read_text()
    assert "sha256sum -c" in fetch, "the reference artifact must be checksum-verified"


# ── A machine the baseline says nothing about: --ratio-only ────────────────


def ratio_only(tmp_path, ref_s, cand_s, fixed_s=None, rounds=1):
    corpus = tmp_path / "corpus.pcap"
    corpus.write_bytes(b"\0")
    env = dict(os.environ, SIPNAB_BENCH_QUIET_WAIT="0", SIPNAB_BENCH_ROUNDS=str(rounds), SIPNAB_PERF_FLOOR_PCT="50",
               SIPNAB_BENCH_BASELINE_FILE=str(baseline_file(tmp_path, pkts=10**9)))
    fixed = [] if fixed_s is None else ["--fixed-point", str(fake(tmp_path, "fixed", fixed_s))]
    r = subprocess.run(["bash", str(GATE), "--ratio-only", *fixed, "--reference", str(fake(tmp_path, "ref", ref_s)),
                        str(fake(tmp_path, "cand", cand_s)), str(corpus)],
                       cwd=REPO, env=env, capture_output=True, text=True, timeout=300)
    return r, [line for line in r.stdout.splitlines() if line.startswith("round ")]


def test_a_level_candidate_passes_far_below_the_baseline(tmp_path):
    r, rounds = ratio_only(tmp_path, 0.05, 0.05)
    assert r.returncode == 0, r.stdout + r.stderr
    assert len(rounds) == 1 and "of baseline" not in r.stdout, r.stdout


def test_a_slow_candidate_is_measured_twice_and_fails(tmp_path):
    r, rounds = ratio_only(tmp_path, 0.05, 1.0)
    assert r.returncode == 1, r.stdout + r.stderr
    assert len(rounds) == 2 and "measured once more" in r.stdout, r.stdout


def test_a_loss_since_the_fixed_point_fails_a_candidate_level_with_the_last_release(tmp_path):
    r, rounds = ratio_only(tmp_path, 1.0, 1.0, fixed_s=0.05)
    assert r.returncode == 1 and len(rounds) == 2, r.stdout + r.stderr
    assert "against the fixed point:" in r.stdout and all("  fixed " in line for line in rounds)


def test_a_candidate_level_with_both_passes(tmp_path):
    r, rounds = ratio_only(tmp_path, 0.05, 0.05, fixed_s=0.05)
    assert r.returncode == 0 and len(rounds) == 1 and r.stdout.count("verdict   OK") == 2, r.stdout + r.stderr


def both_corpora(tmp_path, ref, cand, sip="sip.pcap", **env):
    """The gate as the release pull request runs it, on two stand-in corpora."""
    for name in ("mixed.pcap", "sip.pcap"):
        (tmp_path / name).write_bytes(b"\0")
    env = dict(os.environ, SIPNAB_BENCH_QUIET_WAIT="0", SIPNAB_BENCH_ROUNDS="1", SIPNAB_PERF_FLOOR_PCT="50", **env)
    return subprocess.run(["bash", str(GATE), "--ratio-only", "--fixed-point", str(ref), "--reference", str(ref), str(cand),
                           str(tmp_path / "mixed.pcap"), str(tmp_path / sip)],
                          cwd=REPO, env=env, capture_output=True, text=True, timeout=300)


def on_corpus(binary, corpus, command):
    binary.write_text(binary.read_text() + f'case "$*" in *{corpus}*) {command} ;; esac\n')
    return binary


@pytest.mark.parametrize("slow_on,end", [(None, 0), ("mixed.pcap", 1), ("sip.pcap", 0)])
def test_a_loss_fails_on_the_first_corpus_and_warns_on_sip_alone(tmp_path, slow_on, end):
    ref, cand = fake(tmp_path, "ref", 0.02), fake(tmp_path, "cand", 0.02)
    if slow_on:
        on_corpus(cand, slow_on, "sleep 0.8")
    r = both_corpora(tmp_path, ref, cand)
    assert r.returncode == end, r.stdout + r.stderr
    assert [line for line in r.stdout.splitlines() if line.startswith("== ")] == ["== RTP and SIP", "== SIP only"]
    assert ("on the RTP and SIP corpus" in r.stdout) == (slow_on == "mixed.pcap"), r.stdout
    assert ("\n::warning::SIP only: under 50%" in r.stdout) == (slow_on == "sip.pcap"), r.stdout
    assert r.stdout.count("::warning::") == (slow_on == "sip.pcap"), r.stdout


def test_a_sip_measurement_that_breaks_is_a_warning(tmp_path):
    ref = on_corpus(fake(tmp_path, "ref", 0.02), "sip.pcap", "exit 1")
    r = both_corpora(tmp_path, ref, ref)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "\n::warning::SIP only: not measured (exit 1)" in r.stdout, r.stdout


def test_a_sip_corpus_that_cannot_be_made_is_a_warning(tmp_path):
    ref = fake(tmp_path, "ref", 0.02)
    r = both_corpora(tmp_path, ref, ref, sip="no-such-directory/sip.pcap")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "\n::warning::SIP only: not measured (exit 2)" in r.stdout, r.stdout


def test_a_sip_measurement_that_does_not_end_is_a_warning(tmp_path):
    ref = on_corpus(fake(tmp_path, "ref", 0.02), "sip.pcap", "sleep 200")
    started = time.monotonic()
    r = both_corpora(tmp_path, ref, ref, SIPNAB_BENCH_SIP_LIMIT="3")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "\n::warning::SIP only: not measured, no end within 3 seconds" in r.stdout, r.stdout
    assert time.monotonic() - started < 150, "the limit did not end the run that hung"


def test_the_sip_corpus_holds_the_packets_the_gate_counts_and_no_rtp(tmp_path):
    sip = GATE.read_text().split('NAME="SIP only"\n')[1].split("\nelse\n")[0]
    packets = int(sip.split("PACKETS=")[1].split()[0])
    shape = sip.split('SHAPE="')[1].split('"')[0].split()
    calls = shape.index("--calls") + 1
    assert packets == 7 * int(shape[calls]), "carrier.py writes seven SIP messages a call"
    out = subprocess.run(["python3", "bench/carrier.py", *shape[:calls], "10", *shape[calls + 1:], "--out", str(tmp_path / "s.pcap"), "-q"],
                         cwd=REPO, capture_output=True, text=True, timeout=60)
    assert "70 packets (70 SIP, 0 RTP" in out.stdout + out.stderr, out
    # The release pull request names no corpus, so it measures both.
    release = (REPO / ".github/workflows/release.yml").read_text()
    assert "candidate/sipnab-*-aarch64-unknown-linux-gnu/sipnab\n" in release


def test_each_of_three_binaries_goes_first_in_turn(tmp_path):
    r, rounds = ratio_only(tmp_path, 0.02, 0.02, fixed_s=0.02, rounds=3)
    assert [line.split("first ")[1].split()[0] for line in rounds] == ["ref", "cand", "fixed"], r.stdout + r.stderr


def test_a_night_too_loaded_to_judge_fails_in_a_step_of_its_own(tmp_path):
    """scripts/scheduled-runs.py knows such a night by the step that failed."""
    steps = workflow_yaml.read(WORKFLOW.read_text())["jobs"]["throughput"]["steps"]
    at = next(i for i, s in enumerate(steps) if s.get("id") == "measure")
    refuse = steps[at + 1]
    assert refuse["name"] == load("scheduled-runs").NOT_JUDGED["bench.yml"]
    assert refuse["if"] == "steps.measure.outputs.loaded == 'true'"
    (tmp_path / "bench").mkdir()
    gate_ = tmp_path / "bench/regression-gate.sh"
    for rc, end, said in ((0, 0, ""), (1, 1, ""), (2, 2, ""), (3, 0, "loaded=true\n")):
        gate_.write_text(f"#!/bin/sh\nexit {rc}\n")
        gate_.chmod(0o755)
        out = tmp_path / "out"
        out.write_text("")
        env = {"PATH": "/usr/bin:/bin", "GITHUB_OUTPUT": str(out), "SIPNAB_BENCH_REFERENCE": "ref"}
        r = subprocess.run(["bash", "-e", "-c", steps[at]["run"]], cwd=tmp_path, env=env, timeout=60)
        assert (r.returncode, out.read_text()) == (end, said), rc
    assert subprocess.run(["bash", "-e", "-c", refuse["run"]], capture_output=True, timeout=60).returncode == 3


def test_the_nightly_takes_no_fixed_point(tmp_path):
    one = str(fake(tmp_path, "one", 0.05))
    r = subprocess.run(["bash", str(GATE), "--fixed-point", one, "--reference", one, one], cwd=REPO, capture_output=True, text=True, timeout=60)
    assert r.returncode == 2, r


def test_the_fixed_point_and_its_floor_are_the_baseline_files():
    base = json.loads((REPO / "bench/baseline.json").read_text())
    # A new version with the old reason would move it without saying why.
    assert base["fixed_point"]["version"] in base["fixed_point"]["why"]
    assert base["floor_pct"] < base["ratio_floor_pct"] < 97
    page = (REPO / "docs/internals/build-ci-release.md").read_text()
    assert f"{base['ratio_floor_pct']}% of each" in page and f"at most {100 - base['ratio_floor_pct']}% below the fixed point" in page


@pytest.mark.parametrize("args,var,tag", [
    ((), "SIPNAB_BENCH_REFERENCE", "v9.9.9"),
    (("fixed-point",), "SIPNAB_BENCH_FIXED_POINT", "v" + json.loads((REPO / "bench/baseline.json").read_text())["fixed_point"]["version"]),
])
def test_the_references_are_fetched_by_release(tmp_path, args, var, tag):
    gh = tmp_path / "gh"
    gh.write_text("""#!/bin/sh
[ "$2" = view ] && { echo v9.9.9; exit 0; }
n="sipnab-${3#v}-aarch64-unknown-linux-gnu"; mkdir "$n"; echo x > "$n/sipnab"; tar czf "$n.tar.gz" "$n"; rm -r "$n"
sha256sum "$n.tar.gz" > "$n.tar.gz.sha256"
""")
    gh.chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin", "GITHUB_REPOSITORY": "o/r", "GITHUB_ENV": str(tmp_path / "env")}
    r = subprocess.run(["bash", str(REPO / "bench/fetch-reference.sh"), str(tmp_path / "d"), *args], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r
    assert (tmp_path / "env").read_text() == f"{var}={tmp_path}/d/sipnab-{tag[1:]}-aarch64-unknown-linux-gnu/sipnab\n"


def test_a_ratio_needs_a_reference(tmp_path):
    r = subprocess.run(["bash", str(GATE), "--ratio-only", str(fake(tmp_path, "cand", 0.05))],
                       cwd=REPO, capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and "--reference" in r.stdout + r.stderr, r


def test_a_release_pull_request_measures_the_ratio_on_a_hosted_runner():
    text = (REPO / ".github/workflows/release.yml").read_text()
    speed = text.split("\n  speed:\n", 1)[1].split("\n  build-success:\n", 1)[0]
    assert "runs-on: ubuntu-24.04-arm" in speed
    assert "bash bench/fetch-reference.sh" in speed
    assert 'bench/regression-gate.sh --ratio-only --fixed-point "$SIPNAB_BENCH_FIXED_POINT"' in speed
    assert '--reference "$SIPNAB_BENCH_REFERENCE"' in speed
    assert "continue-on-error" not in speed
