# Getting started

This page takes you from the download to the reason why a phone call failed.
You need no SIP server for it: you use a small recorded capture with five calls.

A **capture** is a file of recorded network packets. Tools such as `tcpdump`
and Wireshark write them, and their names often end in `.pcap`. sipnab reads
the SIP messages in it, puts the messages of each call together, and says what
went wrong.

## Before you start

- **Linux** on x86_64 or ARM64, or a **Mac** with Apple Silicon.
- **`curl`, `tar` and `sha256sum`** (on a Mac, `shasum`). Most systems have them.
- **No change on any other system.** The steps read one downloaded file.
- **Before you capture real calls,** read
  [Laws on capturing and recording calls](recording-law.md). The capture on this
  page holds no real calls, so you need no permission yet.

## Install sipnab

```bash
curl -fsSL https://sipnab.com/install.sh | sh
```

The script finds the file for your machine, compares its checksum, and copies
the program to `/usr/local/bin`. It asks for your `sudo` password when that
directory needs it. These two lines tell you that it worked:

- `sipnab-install: sha256 verified`
- a line that starts with `sipnab-install: installed` and ends with
  `run 'sipnab --version' to confirm`

The lines after it are about live capture. You need them only for
[Use it on your own calls](#use-it-on-your-own-calls), further down.

Check it:

```bash
sipnab --version
```

The first line starts with `sipnab` and the version number. The rest lists what
this build can do.

To install a package, to use Homebrew or Docker, or to install without `sudo`,
see [Install sipnab](install.md).

## Download the capture

```bash
curl -fsSLO https://github.com/NormB/sipnab/raw/main/tests/pcap-samples/sip-problem-call.pcap
```

It prints nothing. The file `sip-problem-call.pcap` is now in your directory.
Run the next commands in the same directory.

## List the calls

```bash
sipnab -N -q -I sip-problem-call.pcap --report --no-cli-print
```

```text
Call-ID                          From           To             State        Code   Duration   Msgs   PDD      Tags
-------------------------------------------------------------------------------------------------------------------------
completed-9f8e7d@192.0.2.10      alice          bob            Completed    200    20s        7      0.8s     -
busy-3a2b1c@192.0.2.30           carol          dave           Failed       486    1s         4      -        -
decline-7c6d5e@198.51.100.30     erin           frank          Failed       603    1s         4      -        -
notfound-1b2c3d@203.0.113.30     grace          heidi          Failed       404    1s         4      -        -
unavail-4e5f60@192.0.2.50        ivan           judy           Failed       503    1s         4      -        -
```

One line is one call. Alice reached Bob, and the four other calls failed.

- **Call-ID** is the name of the call. SIP gives every call its own. You use it
  to ask for one call.
- **Code** is the SIP answer that ended the attempt to call: `200` is "answered".
- **PDD** (post-dial delay) is the time until it rang. A call that never rang
  has none.

What the options mean:

| Option | Meaning |
|---|---|
| `-N` | Print text. Without it, sipnab opens its full-screen view |
| `-q` | Leave out the progress messages |
| `-I FILE` | Read this file, not the network |
| `--report` | Print one line for each call |
| `--no-cli-print` | Do not print each SIP message as well |

## Ask why one call failed

Take a Call-ID from the first column. Keep the single quotes: a Call-ID can hold
characters that the shell reads as its own.

```bash
sipnab -N -q -I sip-problem-call.pcap --call-report 'unavail-4e5f60@192.0.2.50' --no-cli-print
```

```text
Call Report: unavail-4e5f60@192.0.2.50
════════════════════════════════════════
Time:       2023-11-14 22:13:32 -> 22:13:33 (1s)
From:       "ivan" <sip:ivan@...>
To:         <sip:judy@...>
Result:     Failed
Frame:      sip-problem-call.pcap#17@cc2aeb6bbdcb704c

Timing:
  PDD:        -
  Setup:      -
  Ring:       -
  Teardown:   -
  Retransmits: 0

SIP Transactions:
  INVITE (SDP) -> 100 (4ms) -> 503 (1800ms)
  ACK

Media Streams:
  None

Issues Detected: None in the media; see the signaling issues below

Signaling Issues:
  - Final failure: 503 Service Unavailable
    meaning: The server is overloaded or under maintenance. Check Retry-After header. May also indicate no available routes to the destination.
    evidence: #2 503 Service Unavailable
```

Read the end first. **`Final failure: 503 Service Unavailable` is the reason:**
the server that Ivan called said that it cannot take the call now. From 0.6.5 on,
the line `meaning` says what such an answer usually means.

`SIP Transactions` shows how it went. Ivan's phone sent the call (`INVITE`). After
4 milliseconds the server answered `100`, "I am working on it". After 1.8 seconds
it gave up with `503`. There was no audio, so `Media Streams` says `None`.

What to do next depends on the code:

| Code | What happened | Where to look |
|---|---|---|
| `404` | Nobody knows this number or name | The number that the caller dialed, and the dial plan |
| `486` | The phone was busy | Nowhere: this is an ordinary end of a call |
| `503` | The server had no capacity, or a server behind it was down | The log of the server that sent it, and the link to your provider |
| `603` | The person called did not want the call | Nowhere, as for `486` |

[Look up a SIP response code](sip-response-codes.md) has all of them.

## See the call on the screen

The same file, in the full-screen view:

```bash
sipnab -I sip-problem-call.pcap
```

1. The list of the five calls opens. The first time, sipnab also prints a
   notice about the law on recording. You can read it after you leave the list.
2. Press the down arrow until you reach the last call, then `Enter`. You see
   each message as an arrow between the two sides.
3. Press `Esc` to go back to the list.
4. Press `q`, then `y`, to leave.

`F1` shows all keys.

## Use it on your own calls

**From a file.** Replace `capture.pcap` with your file. `--problems` keeps only
the calls that failed or had bad audio:

```bash
sipnab -N -q -I capture.pcap --problems --report --no-cli-print
```

A table without rows means that sipnab found no problem in the file.

**Live, on Linux.** Allow sipnab to read the network once, then start it on your
SIP server as your own user. `any` stands for all network interfaces:

```bash
sudo sipnab --setup-caps
```

```bash
sipnab -d any
```

Make a test call. It appears in the list. On a Mac, use `sudo sipnab` and leave
out the first command.

## Check that it worked

Count the calls that failed in the sample:

```bash
sipnab -N -q -I sip-problem-call.pcap --problems --json-dialogs --no-cli-print | wc -l
```

```text
4
```

`--json-dialogs` prints one line of JSON for each call. A script can read it.

## When something does not work

| You see | Do this |
|---|---|
| `sipnab: command not found` | The directory of the program is not in your `PATH`. Run `/usr/local/bin/sipnab --version`. If that works, add `/usr/local/bin` to `PATH` |
| `-I/--input: 'sip-problem-call.pcap' does not exist` | You are in another directory. Go to the one with the file, or download it again |
| `'sip-problem-call.pcap' is a file, and sipnab reads the words after its options as a capture filter. Read the file with: sipnab -I sip-problem-call.pcap` | Put `-I` before the name of the file |
| `Call-ID 'nosuch@example.com' not found in tracked dialogs` | Copy the whole Call-ID from the table. A part of it is not enough |
| `Permission denied on 'any'. Grant capture capabilities once (Linux), then re-run without sudo:` | Run `sudo sipnab --setup-caps`. Do it again after each upgrade |

For any other message, search [Look up an error message](errors.md) for its
first words. An install that stops has
[its own list](install.md#when-something-does-not-work).

## Next

- [What do you want to do?](tasks.md) leads to audio quality, live view, export,
  a service, and AI tools.
- [Triage a capture from the command line](first-cli-triage.md) goes on from
  here with a call that had audio.
- [Glossary](glossary.md) explains each word in a few sentences.
