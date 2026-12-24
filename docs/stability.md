# Check what a release keeps compatible

This page says which machine-readable outputs of sipnab a program can build
on, which changes to them break such a program, and how to compare two
releases with [`scripts/contract-diff.py`](../scripts/contract-diff.py).

sipnab is at 0.5. Until 1.0, a release may change any surface, and the
[changelog](../CHANGELOG.md) names each change. From 1.0 on, a release that
breaks a surface on this page is a new major version, as
[Semantic Versioning](https://semver.org/) defines it.

## The surfaces the script compares

| Surface | File | Kind |
|---|---|---|
| The REST API under `/v1`: each path, operation, parameter, response status and JSON body | [website/static/openapi.json](../website/static/openapi.json) | `openapi` |
| A call report or full dialog: `--call-report --json` and `GET /v1/dialogs/{id}` | [tests/schemas/call_report.schema.json](../tests/schemas/call_report.schema.json) | `schema` |
| The capture analysis: `--json-analyze`, `GET /v1/report` and the MCP `get_capture_report` answer | [tests/schemas/capture_analysis.schema.json](../tests/schemas/capture_analysis.schema.json) | `schema` |
| One dialog of the `GET /v1/dialogs` list | [tests/schemas/dialog.schema.json](../tests/schemas/dialog.schema.json) | `schema` |
| One SIP message: a `--json` or NDJSON line | [tests/schemas/message.schema.json](../tests/schemas/message.schema.json) | `schema` |
| One line of an operator notes file | [tests/schemas/notes.schema.json](../tests/schemas/notes.schema.json) | `schema` |
| One RTP stream: `GET /v1/streams/{id}` and the `streams` items of a dialog | [tests/schemas/stream.schema.json](../tests/schemas/stream.schema.json) | `schema` |
| The command line: each flag and argument, and the exit codes | [tests/contract/cli.json](../tests/contract/cli.json) | `cli` |
| The configuration file: each key, its type and default, and the old names of renamed keys | [tests/contract/config.json](../tests/contract/config.json) | `config` |
| The MCP tools: each tool's name, hints and argument schema | [tests/contract/mcp.json](../tests/contract/mcp.json) | `mcp` |
| The Prometheus metrics: each family, its type and its labels | [tests/contract/metrics.json](../tests/contract/metrics.json) | `metrics` |

The site serves each report schema of the table at the URL of its `$id`,
such as `https://sipnab.com/schemas/call_report.schema.json`. That copy is
the schema of `main`, from which the site was last built. The schema of a
release is the file at that release's tag.

The files under tests/contract/ are snapshots that
[tests/contract_snapshot_test.rs](../tests/contract_snapshot_test.rs) writes
from the binary's own source, and a pull request that changes the surface
without its snapshot fails that test. They are in the repository from 0.5.303.
Older releases hold none, and the script of 0.5.302 compares only report
schemas and the REST API. The vCon output follows the IETF vCon draft, and
tests/schemas/vcon.schema.json is that draft's schema, so this page leaves it
out.

## Which changes break a program

A change breaks a program when a program written against the older release
can fail against the newer one. Every other change is additive. The script
reads a report and a response body from the side of the program that reads
them, and a request body and a parameter from the side of the client that
writes them. The script applies all of the rules below from 0.5.303. The script
of 0.5.302 does not compare bounds, patterns, formats, `uniqueItems`, `oneOf`,
`anyOf`, `allOf`, request bodies or the details of a parameter.

### A report or a response body

A change is breaking when:

- a property disappears;
- a required property becomes optional, so it may be absent;
- a value may take a type the older release never sent, `null` included;
- a schema drops its `type`, so the value may be of any type;
- a closed list of values (`enum`) gains a value;
- a closed list of values loses its list;
- a fixed value (`const`) changes;
- a bound loosens, as a `maximum` raised or a `minLength` removed;
- a pattern or a format changes or disappears;
- the items of an array need no longer be unique (`uniqueItems`);
- an alternative of a `oneOf` or an `anyOf` appears;
- a member of an `allOf` disappears;
- a `not` changes, which the script does not compare.

A change is additive when:

- a new property appears, required or not;
- an optional property becomes required;
- a type narrows, as `number` to `integer`;
- a closed list of values loses a value;
- a list marked `"x-sipnab-open-enum": true` in both releases gains a value;
- a bound tightens, as a `minimum` set or a `maxLength` lowered;
- a pattern or a format appears;
- an alternative of a `oneOf` or an `anyOf` disappears;
- a member of an `allOf` appears;
- a schema starts or stops allowing members it does not list (`additionalProperties`).

### A request body or a parameter

A client writes these, so a change is breaking when sipnab may refuse a
value it accepted, or read it another way. A change is breaking when:

- a property disappears;
- a new required property appears;
- an optional property becomes required;
- a type the older release accepted is no longer accepted;
- a closed list of values (`enum`) loses a value;
- a value that took any value takes only a closed list of values;
- a fixed value (`const`) appears or changes;
- a bound tightens, as a `minimum` raised or a `maxLength` set;
- a pattern or a format appears or changes;
- the items of an array must now be unique (`uniqueItems`);
- a schema starts refusing members it does not list (`"additionalProperties": false`);
- a default changes or disappears;
- an alternative of a `oneOf` or an `anyOf` disappears;
- a member of an `allOf` appears;
- a `not` changes, which the script does not compare.

A change is additive when:

- a new optional property appears;
- a required property becomes optional;
- a type widens, as `integer` to `number`;
- a closed list of values gains a value;
- a bound loosens;
- an alternative of a `oneOf` or an `anyOf` appears;
- a default appears where there was none.

### The REST API operations

A change is breaking when:

- an operation, a method on a path, disappears;
- a parameter disappears;
- a new required parameter appears;
- an optional parameter becomes required;
- a request body becomes required;
- a request body disappears;
- a media type of a request body disappears;
- a request body or a parameter changes in a way the request rules call breaking;
- a response status disappears;
- a response's JSON body disappears;
- a response's JSON body changes in a way the rules above call breaking.

A change is additive when:

- a new operation appears;
- a new optional parameter appears;
- an optional request body appears;
- a request body gains a media type;
- a request body or a parameter changes in a way the request rules call additive;
- a new response status appears;
- a response's JSON body changes in a way the rules above call additive.

### The command line

A script runs sipnab, so a change is breaking when a command line that
worked may fail or do another thing. tests/contract/cli.json lists every flag
sipnab accepts, hidden ones and other names of a flag included, each
argument by its place, and each exit code with the lead of its meaning: the
words before the first dash, colon or full stop of its row in the
[exit codes table](cli-reference.md#exit-codes). A change is breaking when:

- a flag, or one of its names, disappears;
- a short name of a flag disappears;
- a flag starts or stops taking a value;
- a flag's optional value becomes mandatory;
- a default changes or disappears;
- a flag that took any value takes only a list of values;
- a value of such a list disappears;
- sipnab stops reading a flag from its environment variable;
- a flag stops accepting more than one use;
- a flag becomes required, or a new required flag appears;
- an argument disappears;
- an exit code disappears or appears;
- the lead of an exit code's meaning changes.

A change is additive when:

- a new optional flag appears;
- a flag gains a short name;
- a list of values gains a value;
- sipnab reads a flag from a new environment variable;
- a flag's value becomes optional;
- a default appears where there was none;
- a flag starts accepting more than one use.

### The configuration file

A configuration file written for the older release must keep doing what it
did. sipnab loads a file with a key it does not know, warns, and ignores the
key, so a key that disappears is a setting that stops acting without an
error. tests/contract/config.json lists each key with the type and the
default of its row in the [configuration reference](config-reference.md),
and each old name of a renamed key with the key sipnab reads it as. A change
is breaking when:

- a key disappears with no old name kept for it;
- the type of a key changes;
- a default written as one value changes, as `65535` to `9000`;
- sipnab stops reading an old name of a renamed key.

A change is additive when:

- a new key appears;
- a release renames a key and keeps its old name;
- a default written as one value appears where there was none.

### The MCP tools

An MCP client calls a tool by its name with arguments it writes, and may let
an agent call a read-only tool without asking. tests/contract/mcp.json lists
each tool a server registers with its argument schema and its four hints. It
reads a hint left unset as the MCP specification does. A change is
breaking when:

- a tool disappears;
- a tool is no longer read-only or idempotent, or becomes destructive;
- a tool starts reaching outside sipnab (`openWorldHint`);
- an argument schema changes in a way the request rules call breaking.

A change is additive when:

- a new tool appears;
- a hint of a tool becomes safer;
- an argument schema changes in a way the request rules call additive.

### The Prometheus metrics

A dashboard, an alert rule or a recording rule selects series by the name of
a metric family and its labels. tests/contract/metrics.json lists each family
sipnab writes with the type and the labels of its row in the
[metrics table](prometheus-metrics.md). A change is breaking when:

- a family disappears;
- the type of a family changes, as `counter` to `gauge`;
- a label of a family disappears;
- a family gains a label, which changes the series a selector matches.

A change is additive when:

- a new family appears.

### What the script does not compare

The script follows only references inside a document, those that start with
`#/`, and it does not compare:

- descriptions, titles, examples and the `info` object;
- a response body of another media type than `application/json`;
- a JSON body added to a response that had none.

sipnab also reads a notes file back (`--notes`), and the script reads the
notes schema as output only.

## Changes announced

This table announces a change that breaks an older peer on purpose, one
release before sipnab makes it, with a way to try it and a way to keep what
was.

| Surface | What changes | When | Who may break | To try it | To keep what was |
|---|---|---|---|---|---|
| Command line and configuration file | the default of `--tls-profile` and `[tls] profile`, from `hybrid` to `approved` | announced in 0.6.0, made in a release after it | A TLS peer that has only X25519, or only ChaCha20-Poly1305: a client of a listener, or a server sipnab connects to. It gets no connection. A peer that also has secp256r1 or secp384r1 and AES-GCM changes over by itself | `--tls-profile approved` | `--tls-profile hybrid`. It works today and keeps its meaning |

The log and `GET /metrics` say what to look at first: see
[The coming default](post-quantum-tls.md#the-coming-default).

## Before you start

- **A clone of the repository with its tags.** A clone made before the newer
  release needs `git fetch --tags`. The script is in the repository from
  0.5.269; run it from a clone of `main` or of that release or a later one,
  and name any two release tags.
- **Python 3.** The script uses the standard library only.
- **No change on any other system.** The script reads files of the clone and
  connects to no server, so a running sipnab, its API and the SIP servers
  stay as they are.

```sh
# Run all of these, in order.
git clone https://github.com/NormB/sipnab
cd sipnab
```

## Compare the REST API of two releases

From the top of the clone, write each release's openapi.json to a file,
then compare the files:

```sh
# Run all of these, in order.
git show v0.5.266:website/static/openapi.json > old.json
git show v0.5.267:website/static/openapi.json > new.json
python3 -I scripts/contract-diff.py --kind openapi old.json new.json
```

Between those two releases every change is additive:

```text
additive GET /v1/aggregate query named: parameter added
additive GET /v1/dialogs query named: parameter added
additive GET /v1/dialogs/rates query named: parameter added
additive GET /v1/filters: operation added
additive GET /v1/filters/validate: operation added
additive GET /v1/talkers query named: parameter added
contract-diff: 6 change(s), 0 breaking
```

## Compare a report schema of two releases

Name the file of the schema under tests/schemas/ in both `git show` lines:

```sh
# Run all of these, in order.
git show v0.5.263:tests/schemas/call_report.schema.json > old.json
git show v0.5.264:tests/schemas/call_report.schema.json > new.json
python3 -I scripts/contract-diff.py --kind schema old.json new.json
```

```text
additive $.seen_by: property added
contract-diff: 1 change(s), 0 breaking
```

## Read the result

Each line is one change: `breaking` or `additive`, then where it is, then
what changed. For the REST API, the place is the method and the path, then a
parameter (`query named`), a request body (`body application/json`) or a
response status, then a `$` path into the JSON body. For a report schema, it
is the `$` path alone. A `.name` step names a property, `[]` names the items
of an array, `.*` names the members a schema does not list, and `.oneOf[1]`
names the second schema of a `oneOf`. The last line counts the changes. The
script exits 0 when no change is breaking, 1 when one is, and 2 when it could
not decide.

## Compare another surface

Compare every other file of the table the same way: write each release's
file with `git show`, then give the script the kind the table names for it.
The script reads a file under tests/contract/ only from a release that holds it.

## Compare a work tree with a release

From the top of a clone, `--against` compares every file of the table in the
work tree with the same file at a tag, one surface after another. The script
has it from 0.5.303, and the script of 0.5.302 compares two files only:

```sh
python3 -I scripts/contract-diff.py --against v0.5.301
```

Each line starts with the file it compares. A file the tag does not hold
prints `no baseline` and passes. A file the work tree no longer holds is a
breaking change. The last line counts the changes of every file, and the
script exits as it does for one file.

Each pull request runs this against the newest release tag, in the
`Contract` job of [.github/workflows/contract.yml](../.github/workflows/contract.yml).
A breaking change makes the job fail. Branch protection does not require the
job, so its failure names the change and does not block the merge.

## Verify the script runs

Compare the work tree's openapi.json with itself. The script prints no
change and exits 0:

```sh
# Run all of these, in order.
python3 -I scripts/contract-diff.py --kind openapi website/static/openapi.json website/static/openapi.json
echo "exit $?"
```

```text
contract-diff: 0 change(s), 0 breaking
exit 0
```

## Troubleshoot

- **Exit 1.** Each `breaking` line names a change that can fail a program
  written against the older release. In a pull request, make the change
  additive: add an optional property or parameter in place of a required
  one, and keep the old property beside a new one.
- **`fatal: invalid object name`.** `git show` found no such tag in the
  clone: run `git fetch --tags`, and check the name with `git tag`.
- **`Expecting value`.** A file is not JSON. When a `git show` line fails,
  its redirection leaves an empty file behind: fix the tag or the path, and
  run that line again.
- **`No such file or directory`.** The script found no file at a path on
  its command line: run it from the top of the clone, or give the full path.
- **`is not local to the document; nothing was decided`.** A `$ref` names
  another file. The script follows only references inside the document.
- **`does not resolve; nothing was decided`.** A `$ref` names a part of the
  document that the document does not hold.
- **``an OpenAPI document has no `paths` object; nothing was decided``.**
  One of the files is not an OpenAPI document, such as a report schema
  given with `--kind openapi`: use `--kind schema` for it.
- **``a command line snapshot has no `commands` object; nothing was decided``.**
  One of the files is not tests/contract/cli.json, such as an OpenAPI document
  given with `--kind cli`: give each file the kind the table names for it.
- **``a configuration snapshot has no `keys` object; nothing was decided``.**
  One of the files is not tests/contract/config.json: give each file the
  kind the table names for it.
- **``an MCP snapshot has no `tools` object; nothing was decided``.** One
  of the files is not tests/contract/mcp.json: give each file the kind the
  table names for it.
- **``a metrics snapshot has no `metrics` object; nothing was decided``.**
  One of the files is not tests/contract/metrics.json: give each file the
  kind the table names for it.
- **`names no commit; nothing was decided`.** The tag or commit given to
  `--against` is not in the clone: run `git fetch --tags`, and check the name
  with `git tag`.
- **`usage: contract-diff.py --kind schema|openapi|cli|config|mcp|metrics OLD.json NEW.json | --against REF`.**
  The arguments are not the form the usage line shows.
