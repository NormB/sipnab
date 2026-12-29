# Recipes for abuse and fraud

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Use these recipes to find scanners, floods of registrations, and calls that
somebody else pays for. They also show how to block a source.

A block can cut off a customer. Read the evidence before you block.

## Detect SIP scanners and auto-block via fail2ban

**Problem:** Your honeypot or edge box is getting probed by `friendly-scanner`, `sipvicious`, etc.

### Detect + log

```bash
sudo sipnab -N -d eth0 \
            --kill-scanner \
            --alert syslog \
            --json
```

`--kill-scanner` actively responds to known scanner User-Agents.

- The responses come from a scanner-kill worker that runs as a process of its own.
- The process parsing your traffic holds none of the sockets it sends through.
- The response code defaults to **200**.
- Pass `--kill-response 403` (or any 100–699 code) to change it.

`--alert syslog` writes alerts to `LOCAL0`. So you can pick them up from `/var/log/syslog`.
(`--syslog` is the equivalent boolean form.)

### Detect scanners without answering them

Use `--kill-scanner-detect-only` when you want to know which sources scan you, and you do not want sipnab to send them anything.

- It detects scanners exactly as `--kill-scanner` does: the same User-Agent signatures and the same behavior thresholds.
- It never answers them. sipnab starts no scanner-kill worker and sends no packet, on a live interface too.
- You do not need `--kill-scanner` with it. If you give both, detect-only wins.
- To make it the default, set `kill_scanner_detect_only = true` in the `[security]` section of the configuration file. `--no-kill-scanner-detect-only` turns it off for one run.

On a live interface:

```bash
sudo sipnab -N -d eth0 --kill-scanner-detect-only --alert syslog
```

To see what it reports, run it over a capture first:

```bash
sipnab -N -I capture.pcap --kill-scanner-detect-only --no-cli-print
```

The lines below came from this command with
[`tests/fixtures/sip-scanner-and-register-flood.pcap`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/sip-scanner-and-register-flood.pcap)
from the sipnab repository as `capture.pcap`. It holds a probe from a `friendly-scanner` User-Agent.

sipnab says at startup that detection is detect-only:

```text
2026-10-18T16:12:53.806330Z  INFO sipnab::app::bootstrap: Scanner detection is detect-only (--kill-scanner-detect-only or [security] kill_scanner_detect_only): sipnab detects, alerts on and reports SIP scanners and never answers them. The scanner-kill worker is not started and nothing is transmitted.
```

It reports each scanner it detects:

```text
2026-10-18T16:12:53.945702Z  WARN sipnab::alert: [ALERT] scanner src=203.0.113.42 method="OPTIONS" ua="friendly-scanner" detection=ua_pattern alert_type="scanner" src_ip=203.0.113.42 sanitized_detail=method="OPTIONS" ua="friendly-scanner" detection=ua_pattern
```

The end-of-run summary says it again:

```text
2026-10-18T16:12:53.956077Z  INFO sipnab::app::batch: sipnab: scanner detection was detect-only: no scanner was answered and nothing was transmitted
```

The server here presents the certificate that `sipnab cert create --dir tls`
makes, and its clients trust `tls/ca.pem`. Make it once:
[Make a certificate](auth.md#make-a-certificate).

With `--api`, `GET /v1/security/findings` reports `"scanner_response": "detect_only"`, and so does the MCP `security_findings` tool. A program reading `armed_kinds: ["scanner"]` can use it to tell that sipnab detected the scanners and did not answer them. Start the run with the REST API (it keeps serving until you stop it), then ask it from a second terminal:

```bash
sipnab -N -I capture.pcap --kill-scanner-detect-only --no-cli-print --api 127.0.0.1:8080 \
  --api-tls-cert tls/cert.pem --api-tls-key tls/key.pem
```

```bash
curl --cacert tls/ca.pem -s -H "Authorization: Bearer $SIPNAB_API_KEY" https://127.0.0.1:8080/v1/security/findings | jq '{armed_kinds, scanner_response}'
```

```json
{
  "armed_kinds": [
    "scanner"
  ],
  "scanner_response": "detect_only"
}
```

sipnab refuses `-K`/`--kill-target` together with detect-only, with exit status 2. `-K` asks sipnab to answer every request from a source you name, and detect-only asks it to answer nothing.

### Wire to fail2ban

`--fail2ban` is a boolean flag. It switches sipnab's stdout to fail2ban-friendly log lines.
Pipe to a file (or run under systemd and capture the unit's stdout).

`--fail2ban` writes **detections**. So it needs a detector switched on beside it:

- `--kill-scanner` for `scanner_detected`,
- `--reg-flood` for `reg_flood`.

On its own, it selects the format, and nothing produces lines for it.
A jail reading an always-empty file never says so.

Detections carried by HEP input never reach the log without `--hep-allow-kill`.
The kill path refuses them for the same reason:

- The inner addresses are the sender's claim.
- A jail line would ban whatever address the sender chose.

sipnab warns once at startup when `--fail2ban` meets HEP input without the opt-in.
So the empty file is not mistaken for an all-clear.

```bash
# Run sipnab with fail2ban-format output, write to a logfile
sudo sipnab -N -d eth0 --kill-scanner --fail2ban \
     >> /var/log/sipnab/fail2ban.log 2>&1
```

**Measure it against your own traffic before any of it reaches fail2ban.**
Point sipnab at a capture of a normal hour, and count who it would have banned:

```bash
sipnab -N -I trunk.pcap --kill-scanner --fail2ban | grep -oE 'src=[^ ]+' | sort | uniq -c | sort -rn
```

Every address in that list is one the jail below would ban.
Use `ignoreip` in the jail for the peers you already trust.

`--reg-flood` does two things:

- It counts refused credentialed REGISTERs per source, inside a one-second window of capture time.
- It treats a `401` that arrives more than 32 seconds after its REGISTER ([RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) Timer F) as a stray.

Some sites see slow guessing runs, or have phones that run a longer T1. Such a site tunes both:

```bash
sipnab -N -I registrar.pcap --reg-flood --reg-flood-threshold 20 \
       --reg-flood-window 60 --reg-flood-transaction-timeout 64000
```

[Registration-flood timers](troubleshooting.md#registration-flood-timers) explains which transaction timeout matches your proxy's `fr_timer`/`fr_timeout` and T1.

### Block a scanner with a rule sipnab wrote, after reading the evidence

Counting `src=` fields tells you who. It does not tell you whether banning them costs you a customer.

`--recommend-block` groups the detections by source. It prints one block per accused address. Each block carries:

- the evidence,
- the counter-evidence,
- a rule in the dialect you name (`fail2ban`, `nftables`, `iptables` or `all`):

```bash
sipnab -N -I trunk.pcap --kill-scanner --reg-flood --recommend-block all --quiet
```

**sipnab recommends and does not apply.**

- sipnab ran none of that output.
- It contacted no firewall.
- It holds no credential anywhere in sipnab.
- It prints text and stops.

The line to read in every block is `COUNTER-EVIDENCE:`. It says one of three things:

- **`also completed a registration or a call`**
  - The source is a working peer, and a block disconnects it.
  - So the `nftables` and `iptables` commands arrive commented out.
  - The fail2ban jail arrives with `ignoreip` already filled in.
- **`none`**
  - Nothing in this capture says the source has a relationship.
  - The commands are live.
- **`UNKNOWN`**
  - No scanner detector ran, so sipnab asked nothing.
  - The commands are live.
  - The block tells you to re-run with `--kill-scanner` before acting on them.

The third case is the one worth pausing on.

- "Asked and it had not" and "never asked" produce the same silence.
- Only the first is a reason to feel safe.

#### What the behavioral rules actually test

Neither behavioral rule fires on volume. Volume does not separate reconnaissance from operation.

- A trunk sends OPTIONS keepalives continuously by design. That is how each end learns the other is alive.
- An SBC fronting a hunt group reaches dozens of distinct extensions a second.

Both rules therefore need an OUTCOME as well as a rate:

| Signal | What it counts | What arms it |
|---|---|---|
| `behavioral` | More than 10 probe transactions from one source in 5s | Probing evidence |
| `enumeration` | More than 5 distinct target extensions in 5s | Probing evidence |

Probing evidence means one of two things inside that window:

- **5 refusals.** These are final responses past `4xx` that are neither of these:
  - an auth challenge (`401`, `407`),
  - an ordinary call outcome (`408`, `480`, `486`, `487`, `488`, `491`, `600`, `603`).
  - A `5xx` blames the server. So it counts for nothing.
  - Only a refusal on a probe transaction counts. The `Via` branch matches it.
  - So a `481` answering a stray `NOTIFY` says nothing about the OPTIONS beside it.
- **5 probes with no answer.**
  - They are still unanswered half a second later.
  - They outnumber the ones that drew a reply.
  - Any response settles a probe, including a `100 Trying`.
    - The question is whether anything is there.
    - Waiting for the final response would count every ringing call as a probe into a hole.
  - Retransmissions of one request count once. So a peer resending an INVITE is one probe rather than four.

Some sources have completed a registration or a call: a `2xx` to its REGISTER or its INVITE.
Such a source needs four times either number.
Answering its OPTIONS earns it nothing, because sipnab answers anyone's.

Two consequences follow for anyone reading a file rather than watching an interface:

- A capture of one direction holds no responses.
  - So sipnab stands the unanswered test down entirely.
  - Only the signature and refusal rules remain.
- You may take a capture upstream of whatever generates your `404`s (between two proxies, say).
  - It never shows the refusals either.

Sample log line shape (from [`src/output/fail2ban.rs`](https://github.com/NormB/sipnab/blob/main/src/output/fail2ban.rs)):

```text
2026-05-05 12:34:56 sipnab[12345]: scanner_detected src=203.0.113.42 ua="friendly-scanner" method="OPTIONS"
2026-05-05 12:34:57 sipnab[12345]: scanner_detected src=203.0.113.43 ua=- method="REGISTER"
2026-05-05 12:34:57 sipnab[12345]: reg_flood src=203.0.113.42 count=37
```

sipnab **quotes** the `ua=` and `method=` values.

- A bare `-` means the request carried none.
- An absent `User-Agent` is itself a scanner signal.
- So it is worth keeping distinct from a client that sends the string `-`. That renders as `"-"`.

Both fields carry attacker-influenced text (`method` can be a non-standard token).

- So quoting is also what stops a crafted value forging a second `src=` field inside the line.
- sipnab escapes embedded `"` and `\`.
- It writes `src=` inside a value as `src\=`, and `[ALERT]` as
  `[ALERT\]`. It does the same in every log message that is not an alert, and
  in reports and other text answers such as those of `--report` and
  `--count-by`. So a filter that looks for them finds only sipnab's own.
  - A Call-ID that holds one of them has a backslash there too. Copy it from
    JSON output when you give it to `--call-report`.
- `src=` carries no quotes. It holds a parsed IP address, not text from the wire.

`/etc/fail2ban/filter.d/sipnab.conf`:

```ini
[Definition]
failregex = ^\s*(?:[\w.:@/-]+ sipnab\[\d+\]: )?(?:[\d-]+ [\d:]+ )?sipnab\[\d+\]: scanner_detected src=<HOST> ua=.* method=.*$
            ^\s*(?:[\w.:@/-]+ sipnab\[\d+\]: )?(?:[\d-]+ [\d:]+ )?sipnab\[\d+\]: reg_flood src=<HOST> count=\d+$
ignoreregex =
```

Do not shorten the start of these patterns to `^.*`.

- Such a pattern can match text that the sender wrote.
- When you update sipnab, replace your file with the one on this page and run
  `sudo fail2ban-client reload`.

Keep printed SIP messages out of a log that a jail reads.

- Without `--fail2ban` or `--no-cli-print`, sipnab prints each message on
  standard output, line for line as the sender wrote it.
- A line of it can read as an event of sipnab, and the jail bans the address in it.
- JSON output keeps the text as sent, inside a line. The filters on this page
  pass such a line over.
- What a hook command prints, such as the one of `--alert-exec`, goes to sipnab's
  standard output, or to its standard error with `--mcp` on standard input and
  output. So do not let it print a `SIPNAB_*` value there.

`/etc/fail2ban/jail.d/sipnab.local`:

```ini
[sipnab]
enabled = true
filter = sipnab
logpath = /var/log/sipnab/fail2ban.log
# Never ban the boxes the phone system needs. List every carrier SBC, every
# trunk peer and the PBX itself, before enabling the jail — these are the
# addresses that talk to you most, so they are the ones a detector tuned for a
# honeypot flags first.
ignoreip = 127.0.0.1/8 ::1 203.0.113.0/24 198.51.100.10
findtime = 600
# Several detections inside findtime, not one. A single enumeration alert is
# how a busy trunk looks, and `maxretry = 1` turns any one of them into a ban.
maxretry = 5
# An hour, not a day. Long enough to shed a scan, short enough that a wrong
# ban of your own carrier heals without an engineer.
bantime = 3600
# Read logpath whatever the distribution's default backend is: Ubuntu 24.04's
# is systemd, which reads the journal and never this file.
backend = auto
# Ban on every port, UDP and TCP, with nftables, as Debian 13's fail2ban does.
action = nftables[type=allports, name=sipnab, protocol="udp,tcp"]
# On a host that bans with legacy iptables instead, use:
# action = iptables-allports[name=sipnab, protocol=all]
```

Verify the filter against a real log file before enabling the jail. Check the ban list afterwards.
`fail2ban-regex` reports what it would have matched, without banning anything:

```bash
fail2ban-regex /var/log/sipnab/fail2ban.log /etc/fail2ban/filter.d/sipnab.conf
```

### Detect toll fraud and wangiri call-back bait

**Symptom:** any of these:

- an unexpected spike of international or premium-rate calls,
- bursts of short calls to one number prefix (wangiri call-back bait),
- sequential dialing through a number range.

```bash
# Live fraud heuristics on the edge box (batch mode required)
sudo sipnab -N -d eth0 --fraud-detect --alert syslog
```

Where a call is going is a signal the shape-based heuristics cannot see.
Name the destinations you never expect to dial.
Then sipnab reports an INVITE to one the moment it sees it. It needs no pattern:

```bash
sipnab -d eth0 -N --fraud-detect --fraud-destination DO,VG,MA
```

sipnab reads numbers through the common international prefixes.

- It resolves them by the longest calling code.
  - So `+1 809 555 0100` is the Dominican Republic and not the United States.
- A number dialed with no prefix is domestic and never matches.
- Every other fraud finding names the resolved destination beside its detail.

`--fraud-detect` runs three heuristics over INVITE traffic per source IP:

- **VolumeSpike**: call rate far above the rolling baseline.
- **Wangiri**: repeated short calls to the same number prefix.
- **SequentialScanning**: consecutive destination numbers.

Alerts fire through the same alert engine as the scanner detectors.
So `--alert syslog` and `--alert-exec` both work.

You should see alert lines like:

```text
[ALERT] fraud src=203.0.113.42 Wangiri: 4 short calls to prefix '+44900' in 60s
[ALERT] fraud src=203.0.113.42 SequentialScanning: sequential dialing detected: 3 consecutive numbers ending at 15550104
[ALERT] fraud src=203.0.113.42 VolumeSpike: 40 calls in 60s (baseline: 1.5/window)
```

**What to look for:**

- A `Wangiri` alert on a premium-rate prefix (`+44 9xx`, `+2xx` IRSF ranges) is the classic revenue-fraud signature.
  - Block the destination prefix at the trunk, not just the source IP.
- `SequentialScanning` from an external source usually precedes a toll-fraud attempt.
  - Feed the source IP to fail2ban ([Wire to fail2ban](#wire-to-fail2ban)).
  - Review outbound dial permissions.

### Run your own script when an alert fires

For exec hooks instead of syslog/fail2ban:

```bash
sudo sipnab -N -d eth0 --kill-scanner \
            --alert-exec '/usr/local/bin/notify-slack.sh "$SIPNAB_RULE" "$SIPNAB_SRC" "$SIPNAB_DETAIL"'
```

Alert data reaches the hook as the `SIPNAB_RULE`, `SIPNAB_SRC`, and `SIPNAB_DETAIL` environment variables.
It is never interpolated into the command string.

- sipnab rewrites only the three legacy placeholders `%rule`, `%src`, and `%detail`.
  - It rewrites them into quoted references to those variables, such as `"${SIPNAB_DETAIL}"`.
  - So each value reaches the hook as one argument.
- Anything else, such as `%type%` or `%source_ip%`, reaches the shell verbatim.

The hook is rate-limited (`--exec-rate-limit 10` default). On a live capture started as root it runs as the user sipnab drops to, `nobody` unless `--user` names another, with `NoNewPrivs` set. Nothing else confines it. [Run commands and send alerts on sipnab's events](integrations.md#run-a-command-on-an-event) covers every hook and alert channel.

**Pitfalls:**

- Forging the source of a kill response needs a raw socket. A raw socket needs `CAP_NET_RAW`.
  - Run sipnab as root or with capabilities.
  - It opens the raw socket and starts the scanner-kill worker process before it drops privileges.
  - The worker keeps that socket and gives up everything else.
  - Without the capability, responses still go out, from sipnab's own port.
- `--kill-ua "<regex>"` adds a custom User-Agent pattern beyond the built-in scanner list.

**Runnable example:** [Ban a scanner through TFPS, and verify it](client-examples.md#ban-a-scanner-through-tfps-and-verify-it) does two things:

- It bans through `POST /v1/tfps/ban` only the sources `--recommend-block` finds no counter-evidence for.
- It then checks TFPS's banned list.

## Find the device flooding REGISTER

**Problem:** A device is hammering `REGISTER`, and the proxy's CPU shows it. You need to name the device and the reason.

```bash
sipnab -N -I capture.pcap --filter "method == 'REGISTER' AND state == 'Failed'" --json
```

```bash
sipnab -N -I capture.pcap --group-by src --filter "method == 'REGISTER'"
```

The pattern to look for is a `401`/`403` answered by an immediate retry with the same credentials.

- That is a client that treats an auth challenge as a transient error.
- It does not stop on its own:

```text
{"status_code":403,"reason":"Forbidden","cseq":{"number":2,"method":"REGISTER"},
 "ua":"SynthSwitch/1.0","from":"Alice <sip:alice@example.com>"}
```

`ua` and `from` are what you take to the desk that owns the endpoint.
The `frame` field in the same object is what proves it ([Verify the exact bytes behind a finding](recipes-share.md#verify-the-exact-bytes-behind-a-finding)).

**Pitfalls:**

- A storm from many sources with one `From` is credential reuse, not one broken phone.
  - Group by `src` before concluding.
- Registration traffic is often on a different port from calls.
  - If the counts look impossibly low, widen `--portrange`.

**Runnable example:** [Ban a scanner through TFPS, and verify it](client-examples.md#ban-a-scanner-through-tfps-and-verify-it) does two things:

- It withholds a flooding device that completed a registration earlier in the capture.
- It bans the ones that never did.

## Detect fraud placed outside business hours

**Problem:** The international bill jumped, and the calls all happened at 03:00.

`--fraud-detect` runs the volume, wangiri and sequential-dialing heuristics.
`--business-hours` adds the off-hours detector.

- That detector is otherwise unreachable.
- With no window declared, there is no "outside" for a call to fall in:

```bash
sipnab -N -I capture.pcap --fraud-detect --business-hours 8-18 --alert-json --no-cli-print
```

A wrapping range is the overnight window:

```bash
sipnab -N -I capture.pcap --fraud-detect --business-hours 22-6 --alert-json --no-cli-print
```

**What to look for:**

- The window is whole **UTC** hours.
  - A site that works 08:00–18:00 local is a different pair of numbers.
  - Getting it wrong moves the alert rather than silencing it.
- Off-hours volume from a single extension is the classic compromised-handset signature.
  - Feed the source to the block recommendation in [Detect SIP scanners and auto-block via fail2ban](#detect-sip-scanners-and-auto-block-via-fail2ban) before banning it.
  - Then a night-shift desk is not the thing you disconnect.

**Pitfalls:**

- `--business-hours` without `--fraud-detect` arms nothing.
  - The second flag is what runs the detector.
- As with every detector on this page, a finding without an alert channel is only a `WARN sipnab::alert: [ALERT]` line on standard error.
  - Use `--alert-json`, `--alert syslog` or `--recommend-block` to send it somewhere.

## Check what a STIR/SHAKEN Identity header actually claims

**Problem:** Somebody is spoofing a number, or a carrier says your calls arrive with a bad attestation.
The argument is about what the header actually held.

`--stir-shaken` decodes the [RFC 8224](https://www.rfc-editor.org/rfc/rfc8224.html) `Identity` header's PASSporT. It reports what the PASSporT claims:

```bash
sipnab -N -I capture.pcap --stir-shaken --no-cli-print
```

Each decoded token prints one line:

```text
STIR/SHAKEN: attest=A orig=+15551234567 dest=["+15559876543"] verified=NotChecked
```

**What to look for:**

- `attest=A` means the originator **claimed** full attestation.
  - Nothing here confirms the claim.
  - A forged Identity header decodes exactly like a genuine one.
  - So this is evidence about what the originator claimed. It is never grounds for trusting a calling number.
- `verified=Expired` is the one check sipnab applies locally.
  - The check is [RFC 8224 section 6.2](https://www.rfc-editor.org/rfc/rfc8224.html#section-6.2), Step 4, `iat` freshness.
  - sipnab checks it against the capture timestamp of the packet carrying the header.
  - An old pcap therefore reports the tokens that were still fresh at the moment they crossed the tap.
- No `STIR/SHAKEN:` line at all means no `Identity` header reached the capture point.
  - On an inbound trunk, that is itself the finding.

**Pitfalls:**

- sipnab makes no outbound request to analyze a capture.
  - So it never fetches the certificate the token references.
  - It never checks the signature over it.
  - `verified=NotChecked` is the honest answer, not a failure.
- sipnab logs the line at `info`.
  - `--quiet` floors the log at `warn` and hides it. So does the TUI.

## Detect weak digest authentication on a registrar

**Problem:** An audit asks whether the phones authenticate properly.
Nobody can answer from the switch's configuration alone, because the challenge is what the wire actually carried.

`--digest-leak` reads the 401/407 challenges and the `Authorization` headers answering them. It reports four weaknesses:

- an MD5 algorithm,
- a nonce reused across challenges,
- a challenge with no `qop`,
- a response with no `cnonce` where the challenge offered `qop`.

```bash
sipnab -N -I capture.pcap --digest-leak --alert-json --no-cli-print
```

Findings arrive as one JSON object per detection:

```text
{"alert":"digest","detail":"WeakAlgorithm: challenge uses algorithm=MD5 (should be SHA-256+)","src":"203.0.113.101","ts":"2016-05-17T08:01:35.432231+00:00"}
```

Group the accused sources and get a firewall rule with the evidence beside it:

```bash
sipnab -N -I capture.pcap --digest-leak --recommend-block fail2ban --quiet
```

**What to look for:**

- `WeakAlgorithm` with **no** `algorithm` parameter in the challenge is the same finding as `algorithm=MD5`.
  - [RFC 2617](https://www.rfc-editor.org/rfc/rfc2617.html) makes MD5 the default when the parameter is absent.
  - So silence is a choice.
- `NonceReuse` across challenges is the one to act on first.
  - A nonce that repeats is a replay window.
  - It usually means a registrar cluster whose nodes do not share nonce state.
  - A 401 the registrar retransmitted (the same Call-ID, CSeq and Via branch) is the same challenge arriving twice. It does not count.

**Pitfalls:**

- **Without an alert channel, a finding is only a log line.**
  - `--digest-leak` on its own writes each finding to standard error in a line that starts with `WARN sipnab::alert: [ALERT] digest`. `--quiet` does not hide it.
  - Pass `--alert-json` for JSON on standard output, or `--alert syslog`, or read it through `--recommend-block`.
  - A script that discards standard error sees nothing.
- This is a configuration audit, not a credential dump.
  - sipnab reports the weakness in the exchange.
  - It never prints the `response` hash. That hash is an offline attack against the subscriber's password.

## Detect your own fault patterns with a plugin

**Problem:** You have a site-specific fault pattern. A filter can select the calls.
But you want sipnab to *diagnose* it: as a finding, with evidence, everywhere findings appear.

```bash
sipnab -N -I capture.pcap --plugin ./my-detector.wasm --report
```

Findings appear beside the built-in ones, in the same shape.
So `--call-report`, the TUI and the JSON all render yours with no extra work.

Before loading one someone sent you, know what you are trusting:

**A plugin has no imports at all.** Not a restricted set: none.

- No WASI, no filesystem, no network, no clock, not even logging.
- A module that imports anything fails to instantiate.
- Fuel metering bounds CPU.
- A 16 MiB ceiling bounds memory.
- 4 MiB bounds each reply.
- A trap or exhausted budget fails *that dialog's* plugin findings and nothing else.

What is **not** bounded is what it reads.

- A plugin sees every dialog sipnab reconstructs, including `Authorization` headers and `MESSAGE` bodies.
- It cannot send them anywhere. But it chooses what to report.
- Load one the way you would run a script: from someone you trust, or after reading it.

**Pitfalls:**

- Needs a build with `--features plugins`. That is **not** in the default feature set.
  - `sipnab --version` tells you whether the binary in front of you can load one.
- A filter or a `jq` pipeline may already answer your question.
  - Then use those: no build step, no trust decision.
  - See [plugins](plugins.md).

## Next

- [Ban scanners with fail2ban](fail2ban-sipnab.md)
- [Recipes for sharing evidence](recipes-share.md)
