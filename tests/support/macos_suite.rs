// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors
//
// The rule that keeps the whole suite running on macOS, read from the text of
// .github/workflows/macos.yml and of scripts/mac-check.sh, the script that runs
// the tests there and on a Mac of our own. Included (`include!`) by the tests
// that hold it, so the rule is written once.
//
// The suite ran whole in one macOS job until 2026-11-16, when main's CI run
// 43880888975 canceled it at its 45-minute cap: the suite step alone took 38.2
// of the job's 45.5 minutes. It runs in shards on GitHub's runners since.

/// The cap no macOS job may exceed. The fix was to split the work, not to
/// raise the cap.
const MACOS_CAP_MINUTES: u32 = 45;

/// The jobs of macos.yml that test, by id, and what each runs.
const MACOS_JOBS: [(&str, &str); 3] = [
    ("check", "bash scripts/mac-check.sh check"),
    (
        "test",
        "bash scripts/mac-check.sh test ${{ strategy.job-index }} ${{ strategy.job-total }}",
    ),
    ("symbol-split", "bash scripts/mac-check.sh symbol-split"),
];

/// The jobs of a workflow's text, as (id, lines) in file order. A job starts
/// at a two-space-indented `id:` line under `jobs:`; comment lines are left
/// out, so a name in a comment is never read as a setting.
fn macos_suite_jobs(workflow: &str) -> Vec<(String, Vec<String>)> {
    let mut jobs: Vec<(String, Vec<String>)> = Vec::new();
    let mut in_jobs = false;
    for line in workflow.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            in_jobs = line == "jobs:";
            continue;
        }
        if !in_jobs {
            continue;
        }
        // A deeper line keeps a space after the two, which no id starts with.
        let header = line
            .strip_prefix("  ")
            .filter(|r| !r.starts_with(' '))
            .and_then(|r| r.strip_suffix(':'));
        match (header, jobs.last_mut()) {
            (Some(id), _) => jobs.push((id.to_string(), Vec::new())),
            (None, Some((_, body))) => body.push(line.to_string()),
            (None, None) => {}
        }
    }
    jobs
}

/// The lines of a step that hold `run`, from its `- ` line to the next one's.
fn macos_suite_step<'a>(body: &'a [String], run: &str) -> Option<&'a [String]> {
    let want = format!("run: {run}");
    let at = body
        .iter()
        .position(|l| l.trim_start().trim_start_matches("- ") == want)?;
    let step = |l: &String| l.starts_with("      - ");
    let start = body[..=at].iter().rposition(step)?;
    let end = body[at + 1..]
        .iter()
        .position(step)
        .map_or(body.len(), |n| at + 1 + n);
    Some(&body[start..end])
}

/// What keeps macOS from running the whole suite; empty when nothing does.
fn macos_suite_problems(workflow: &str, script: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let jobs = macos_suite_jobs(workflow);
    for (id, run) in MACOS_JOBS {
        let Some((_, body)) = jobs.iter().find(|(j, _)| j == id) else {
            problems.push(format!("macos.yml has no job `{id}`"));
            continue;
        };
        let field = |name: &str| {
            let prefix = format!("    {name}: ");
            body.iter()
                .find_map(|l| l.strip_prefix(&prefix).map(str::to_string))
        };
        if field("runs-on").as_deref() != Some("macos-26") {
            problems.push(format!("`{id}` does not run on macos-26"));
        }
        match field("timeout-minutes").map(|v| v.parse::<u32>()) {
            Some(Ok(m)) if m <= MACOS_CAP_MINUTES => {}
            other => problems.push(format!(
                "`{id}` has the timeout {other:?}, not {MACOS_CAP_MINUTES} minutes or less"
            )),
        }
        for skips in ["if", "continue-on-error"] {
            if field(skips).is_some() {
                problems.push(format!("`{id}` has a job-level `{skips}:`"));
            }
        }
        match macos_suite_step(body, run) {
            None => problems.push(format!("`{id}` does not run `{run}`")),
            Some(step) => {
                if step.iter().any(|l| {
                    let l = l.trim_start().trim_start_matches("- ");
                    l.starts_with("if:") || l.starts_with("continue-on-error:")
                }) {
                    problems.push(format!("the step of `{id}` that tests can be skipped"));
                }
            }
        }
        if id == "test" {
            let shards: Option<Vec<u32>> = body
                .iter()
                .find_map(|l| l.strip_prefix("        shard: [")?.strip_suffix(']'))
                .and_then(|l| l.split(',').map(|s| s.trim().parse().ok()).collect());
            let want = |n: usize| (1..).take(n).collect::<Vec<u32>>();
            if !shards
                .as_ref()
                .is_some_and(|s| s.len() >= 2 && *s == want(s.len()))
            {
                problems.push(format!(
                    "the shards of `test` are {shards:?}, not 1 to N with N at least 2"
                ));
            }
        }
    }
    let code: Vec<&str> = script
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    let runs = code
        .join("\n")
        .replace("\\\n", "")
        .lines()
        .filter(|l| l.contains("scripts/parallel-tests.py"))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>();
    for want in [
        "python3 scripts/parallel-tests.py -- --all-features",
        "python3 scripts/parallel-tests.py --shard-index \"$1\" --shard-count \"$2\" --manifest \"$out/shard.json\" -- --all-features",
    ] {
        if !runs.iter().any(|r| r == want) {
            problems.push(format!("mac-check.sh does not run `{want}`, but {runs:?}"));
        }
    }
    if !code
        .iter()
        .any(|l| l.trim() == "for part in check test symbol-split; do")
    {
        problems.push("`mac-check.sh all` does not run check, test and symbol-split".to_string());
    }
    problems
}
