# Keybindings

> [!IMPORTANT]
> **Check the law before you capture calls.** The law regulates capturing or
> recording calls. You are responsible for determining that yours is lawful
> before you start: [Recording law by jurisdiction](recording-law.md).
> It is not legal advice.

Complete keyboard shortcut reference for sipnab's interactive TUI.

You can remap keys marked **(configurable)** in the `[keybindings]` config section. See [config-reference.md](config-reference.md#keybindings) for details. All other keys are hardcoded.

Annotated screenshots of every view are in the [TUI visual tour](#tui-views) at the bottom of this page.

## Essential keys

> **Quick start:**
>
> - `j`/`k` for vim-style up/down.
> - `Enter` to drill into a call.
> - `Esc` to go back.
> - `Tab` to switch between Call List and RTP Streams.

| Key | Action | Views |
|-----|--------|-------|
| `j` / `k` | Navigate down / up | All list and scroll views |
| `Enter` | Drill in (call flow, raw message, stream detail) | Call List, Call Flow, RTP Streams |
| `Esc` | Back to the previous view (asks to quit from the Call List) | All views |
| `Tab` | Switch between Call List and RTP Streams | Call List, RTP Streams |
| `/` | Search | Call List, Raw Message, RTP Streams |
| `F7` | Open filter dialog | Call List, Call Flow, RTP Streams |
| `F2` | Save capture (or the selected stream's audio) | Call List, Call Flow, Raw Message, RTP Streams, Stream Detail |
| `Space` | Star dialogs for multi-select — save them, or open them as one merged flow | Call List |
| `t` | Cycle timestamp mode | Call List, Call Flow |
| `F1` | Help | Call List, Call Flow, Raw Message, Message Diff, Combined Detail, RTP Streams, Stream Detail |

## Global

| Key | Action |
|-----|--------|
| Ctrl+C | Force quit (skips the confirmation) |
| Ctrl+L | Clear calls — Call List only, same as F5 there. During a live capture it asks first: see [Clear confirmation](#clear-confirmation) |
| v | Show version (with git commit) in the status line |
| n | Cycle name resolution (Off / Static / DNS) |
| F | Show the filter the F7 dialog built as a summary or in full on status line 3 **(configurable: `filter_detail`)** |
| F12 | Toggle mouse capture — off enables the terminal's native drag-to-select (wheel scrolling pauses until re-enabled) |
| Mouse wheel | Scroll: lists move the selection, text views scroll. The call timeline, packet loss map and capture filter editor ignore it, as does any open popup |

### Quit confirmation

`Esc` and the quit key open a confirmation rather than ending the session.

- `Esc` means "go back" in every other view.
- It was ending captures that had been running for hours.

The dialog shows two buttons, `[ Yes ]` and `[ No ]`, and opens with Yes
selected.

| Key | Action |
|-----|--------|
| Tab, Shift+Tab, Left, Right, Up, Down | Move the selection to the other button |
| Enter | Take the selected button: Yes quits, No returns to the session |
| Y | Quit |
| N, Esc, q | Return to the session |
| Ctrl+C | Quit at once, from anywhere, including this dialog |

Any other key leaves the question on screen. A stray keypress must not dismiss
the dialog, and it certainly must not answer it.

### Confirmation dialogs

Every confirmation with two answers works the same way: the quit, clear,
unsaved-notes and G.729 download dialogs.

- The two answers show as buttons. The selected one is in reverse video.
- `Tab`, `Shift+Tab` and the arrow keys move the selection to the other
  button. With two buttons, a second press comes back.
- `Enter` takes the selected button.
- `Y` and `N` answer directly, whichever button has the selection. `Esc` and
  `q` answer No.
- Each question opens on its preselected answer, even after you moved the
  selection in an earlier one.

| Dialog | Buttons | Selected when it opens |
|--------|---------|------------------------|
| Quit confirmation | Yes, No | Yes |
| Clear confirmation | Discard, Keep | Keep |
| Unsaved notes (opening another capture) | Open anyway, Keep this capture | Keep this capture |
| G.729 decoder tables | Download, Not now | Not now |

In every popup with a list of options, `Tab` and `Down` move to the next one
and `Shift+Tab` and `Up` to the previous one. `Left` and `Right` move between
buttons in a row. In a popup with a text field they move the text cursor.

### Clear confirmation

`F5`, `Ctrl+L`, `i` and `I` discard dialogs and their RTP streams.

- From a capture file the clear runs at once. `O` reads the file again.
- During a live capture sipnab asks first, because it cannot read those packets
  again. The dialog names what the clear discards and how much.
- With nothing to discard, sipnab does not ask.

The dialog shows two buttons, `[ Discard ]` and `[ Keep ]`, and opens with
Keep selected, so `Enter` keeps everything.

| Key | Action |
|-----|--------|
| Tab, Shift+Tab, Left, Right, Up, Down | Move the selection to the other button |
| Enter | Take the selected button |
| Y | Discard |
| N, Esc, q | Keep everything |

Any other key leaves the question on screen.

`v`, `n`, and `F12` ship as fallbacks.

- A key you explicitly rebind in `[keybindings]` always wins over them.
- In the Raw Message view with an active search, `n`/`N` are match navigation
  instead.

## Copying text

Clipboard copies (`y` in the Raw Message view, `E` in the Call Flow view, `Y`
in the Call List) use
**OSC 52**. This is an escape sequence the terminal maps to your system
clipboard.

- It travels in-band over the pty. So it works across SSH with no X11
  forwarding.
- Your terminal must support it. Most modern ones (kitty, WezTerm, iTerm2,
  Windows Terminal, foot, recent xterm) do.

On top of OSC 52, sipnab also feeds
`pbcopy`/`xclip` silently when one is available.

- Copies stop at 72 KiB (terminals limit OSC 52 payloads).
- The status line reports how much it copied.

To select arbitrary screen text with the mouse:

- Press `F12` to turn mouse capture off.
- Drag as usual.
- Press `F12` again to get wheel scrolling back.

In many terminals, holding **Shift** while dragging bypasses mouse capture
without toggling anything.
To start every session with capture off, set `mouse_capture = false` under
[`[display]`](config-reference.md#display) in the config file.

## Call list

| Key | Action |
|-----|--------|
| Up / k | Navigate up |
| Down / j | Navigate down |
| PgUp | Page up |
| PgDn | Page down |
| Home | Jump to first dialog |
| End | Jump to last dialog |
| Enter | Open call flow for the selected dialog — with two or more starred rows, opens one chronologically merged flow of all of them |
| Space | Star/unstar dialog (`[*]`) for multi-select: F2 saves all starred dialogs, Enter opens them as one merged flow |
| Esc / q | Quit, after a confirmation **(configurable: `quit`)** |
| < | Sort by previous column |
| > | Sort by next column |
| Z | Reverse sort direction |
| L | Sort by each dialog's last message, the one updated last at the bottom; `L` again returns to `#` order. Status line 1 always names the sort (`Sort: Last update ▲`) |
| d | Show only the dialogs that are not over; `d` again shows all. A REGISTER whose challenge got no answering REGISTER, or whose registration expired by the capture's clock, counts as over. Status line 1 says `Showing: not over` while it is on |
| A | Toggle autoscroll **(configurable: `autoscroll`)** |
| p | Pause/resume capture **(configurable: `pause`)** |
| / | Activate search **(configurable: `search`)** — while typing, ↑/↓/PgUp/PgDn/Home/End move the highlight in the narrowed list, Space stars rows, and Enter commits the query and opens the selection in one press |
| i | Clear non-matching dialogs. During a live capture it asks first: see [Clear confirmation](#clear-confirmation) |
| I | Clear matching dialogs. During a live capture it asks first: see [Clear confirmation](#clear-confirmation) |
| t | Cycle timestamp mode (absolute / delta from previous / delta from first / scaled) |
| u | Cycle From/To column display (default / host:port / user / user@host:port) |
| r / F6 | Show raw SIP message for selected dialog |
| s | Switch to Statistics view |
| h | Open the [Capture health](#capture-health) panel: drops, undecodable frames, and on a `-L` run the HEP listener's senders |
| g | Open [Top talkers](#top-talkers): every IP address that sent or received SIP, ranked by the dialogs it took part in |
| m | Open [Carrier metrics](#carrier-metrics): ASR, NER and ACD per destination IP |
| c | Open [Compare two calls](#compare-two-calls) for the two starred dialogs (star exactly two with `Space` first; any other count leaves a hint on the status line) |
| e | Open the [Endpoint rollup](#endpoint-rollup) for the selected dialog's source address |
| b | Open the [Call volume histogram](#call-volume-histogram): calls per 60-second bucket |
| o | Open the [SDP offer/answer timeline](#sdp-offeranswer-timeline) of the selected dialog |
| f | Open the [RFC conformance](#rfc-conformance) findings of the selected dialog |
| x | Open [TFPS observe](#tfps-observe): the sources an enforcing TFPS peer bans, and its drop counters |
| a | Open [Security findings](#security-findings): the alerts of the armed detectors |
| B | Open the [Capture filter editor](#capture-filter-editor) to append an expression to the BPF capture filter |
| N | Name the selected dialog's addresses (map IP → host/FQDN; Tab switches between source and destination) |
| S | Open the **Relay statistics** view — asks the live relay for its own counters (`s` asks what this capture saw, `S` asks what the relay says). See [Relay statistics](#relay-statistics) |
| D | Open the Quality Dashboard (live MOS/jitter/loss) |
| T | Open the call timeline for the selected dialog (Esc / q closes it) |
| Y | Copy the view filter in force as a `sipnab` command line with `--filter`, and show it. See [Run the same filter from a shell](tui-walkthrough.md#run-the-same-filter-from-a-shell) |
| O | Open pcap file (File Open dialog) |
| F8 | Open Settings popup **(configurable: `settings`)** |
| Tab | Switch to RTP Streams view |
| F1 / ? | Help **(configurable: `help`)** |
| F2 | Save capture **(configurable: `save`)** |
| F3 | Search (same as `/`) — matches Call-ID, method, From/To user, addresses, dialog state, and the full raw message text (headers and bodies, including SDP and multipart payloads) |
| F4 | Open extended multi-leg flow for the selected dialog **(configurable: `extended_flow`)** |
| F5 / Ctrl+L | Clear calls **(configurable: `clear_calls`)** — the starred dialogs when any carry a star, otherwise all of them. `Ctrl+L` is a fixed alias |
| F7 | Open filter dialog **(configurable: `filter`)** |
| F9 | Clear filter: drops the view filter **and** the persisted search |
| F10 | Column selector **(configurable: `column_selector`)** — a popup to show/hide any of the eleven Call List columns (#, Method, From, To, Source, Destination, State, Msgs, Date, PDD, Duration) |

A search committed with Enter keeps narrowing the list. It appears on the
status line as `Search: /query (F9 clears)`. F9 clears it together with any
active filter.

> **Gotcha:** the `clear_calls` action binds `F5` in *both* views.
>
> - In the Call List it clears calls.
> - In the Call Flow it resets a pending message-compare selection.
> - Rebinding `clear_calls` moves both.

## Call flow

| Key | Action |
|-----|--------|
| Tab / Shift+Tab | Switch focus between the ladder (left) and detail (right) panes |
| Up / k | Previous message or RTP row — or scroll detail up when the detail pane has focus |
| Down / j | Next message or RTP row — or scroll detail down when the detail pane has focus |
| PgUp | Page up (ladder, or detail when focused) |
| PgDn | Page down (ladder, or detail when focused) |
| Home | Jump to first message (or top of detail when focused) |
| End | Jump to last message (or bottom of detail when focused) |
| Enter | Open full-screen raw message view — or, with the cursor on an RTP stream's row, that stream's Stream Detail view (MOS, jitter, quality intervals, burst/gap analysis, silence detection, sparklines) |
| Space | Select message for diff (press on two messages to compare). `Space` again on the selected message clears the selection and its hint |
| q | Quit, after a confirmation **(configurable: `quit`)** |
| Esc | Back to call list |
| d | Cycle SDP display mode (hidden / summary / full) |
| t | Cycle timestamp mode (absolute / delta from previous / delta from first / scaled) |
| c | Cycle color scheme (method / Call-ID / CSeq) |
| h | Cycle header-name display (as captured / expanded / compact) — visual only, rewrites `From:` ↔ `f:` etc. in the message text views |
| R | Show or hide the detail pane |
| + / = / 0 / Left | Widen the detail pane, narrowing the ladder (with the detail pane off, shows a hint instead) |
| - / 9 / Right | Narrow the detail pane, widening the ladder (with the detail pane off, shows a hint instead) |
| w | Toggle line wrapping in the detail pane (off = long lines truncate and a scrollbar appears along the bottom edge) |
| ← / → | Scroll the detail pane horizontally when it has focus with wrap off |
| \[ | Scroll the detail pane up |
| \] | Scroll the detail pane down |
| e | Expand/collapse the selected fold header (retransmissions, auth retries) |
| f | Filter the ladder to the selected message's transaction (toggle) |
| a | Open combined detail for the selected message's transaction |
| A | Open combined detail for the whole dialog |
| m | Set mark at current message — navigate to another message and sipnab shows the **delta** between the mark and the cursor, for measuring the delay between two specific SIP messages |
| M | Clear mark |
| E | Export Mermaid sequence diagram to clipboard |
| y | Copy the selected message's raw text to the clipboard, as the raw message view shows it (see [Copying text](#copying-text)) |
| C | Write, amend or remove your note on the selected message. The note is yours, never sipnab's analysis: sipnab shows it in a pane titled so, marks the row with `✎`, writes it as a packet comment when you save PCAP-NG, and saves it to a notes file with the NOTES save format. See [Operator notes](#operator-notes) |
| x / F4 | Toggle extended multi-leg flow **(configurable: `extended_flow`)** — shows related B2BUA/SBC call legs together, for tracing a call through proxies and back-to-back user agents |
| r | Open RTP Streams narrowed to this call's streams (in a merged or extended flow, every call the flow shows). `a` there switches to every stream and back, and `Esc` returns here with the selected message kept |
| S | Open the **Relay statistics** view, which asks the live relay for its own counters. See [Relay statistics](#relay-statistics) |
| N | Name endpoints (map IP → host/FQDN, and Tab/Shift+Tab switch between the offered participants) |
| F1 / ? | Help **(configurable: `help`)** |
| F2 | Save **(configurable: `save`)** |
| F5 | Reset message-compare selection **(configurable: `clear_calls`)** |
| F6 / Ctrl+R | Toggle the call's RTP streams in the ladder: one arrow per stream, from sender to receiver, with codec, packet count and a `one-way` mark (see [Follow each RTP stream in the call flow](tui-walkthrough.md#follow-each-rtp-stream-in-the-call-flow)). `Ctrl+R` is an alias for front-ends that cannot send F-keys |
| F7 | Open filter dialog **(configurable: `filter`)** |
| F9 | Clear filter: drops the view filter **and** the persisted search |

While the detail pane shows, `Tab` moves keyboard focus between the two panes.

- The status line names the focused pane (`Focus: Ladder` / `Focus: Detail`).
- That pane gets a highlighted border.
- When either pane has more rows than fit, a vertical scrollbar appears on its
  right edge.
- `[` and `]` always scroll the detail pane regardless of focus.

### Operator notes

`C` opens a one-line editor on the selected message.

- Enter keeps the note.
- An empty note removes it.
- Esc leaves it as it was.

sipnab refuses a note over 4096 bytes, or one holding:

- a control character,
- an SDES `inline:` key,
- a TLS key-log line,
- or a digest `response=` value.

It says why on the status line without repeating it. A message sipnab read
from no frame takes no note.

The note goes three places:

- The pane under the flow, titled "operator note —
  not sipnab analysis".
- A PCAP-NG save, as the packet comment on that message's frame. A line names
  the frame you typed it on.
- The NOTES format of the save dialog (`F2`, Tab to NOTES). It writes the file
  `--notes` resumes from.

A classic PCAP save refuses rather than drop the notes. sipnab never reads a
packet comment back.

Quitting with notes you have not saved to a notes file says so in the quit
confirmation. Opening another capture asks first. The notes are about this
capture's frames, and opening another drops them.

## Raw message

| Key | Action |
|-----|--------|
| Up / k | Scroll up |
| Down / j | Scroll down |
| PgUp | Page up |
| PgDn | Page down |
| Home / End | Jump to top/bottom |
| / | Search within message |
| n / N | Jump to the next / previous search-match line (wraps) |
| s | Toggle syntax highlighting |
| c | Cycle color scheme |
| h | Cycle header-name display (as captured / expanded / compact) |
| y | Copy the displayed message's raw text to the clipboard (OSC 52, works over SSH — see [Copying text](#copying-text)) |
| C | Write, amend or remove your note on this message — see [Operator notes](#operator-notes) |
| F1 / ? | Help **(configurable: `help`)** |
| F2 | Save **(configurable: `save`)** |
| q | Quit, after a confirmation **(configurable: `quit`)** |
| Esc | Back to the view you came from (call flow or call list) |

## Message diff

| Key | Action |
|-----|--------|
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| h | Cycle header-name display (as captured / expanded / compact) |
| q | Quit, after a confirmation **(configurable: `quit`)** |
| Esc | Back to call flow |
| F1 / ? | Help **(configurable: `help`)** |

## Combined detail

Opened from the call flow with `a` (transaction) or `A` (whole dialog). It
renders every message of the selection as one scrollable document.

| Key | Action |
|-----|--------|
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| h | Cycle header-name display (as captured / expanded / compact) |
| F1 / ? | Help **(configurable: `help`)** |
| q | Quit, after a confirmation **(configurable: `quit`)** |
| Esc | Back to call flow |

## RTP streams

| Key | Action |
|-----|--------|
| Up / k | Navigate up |
| Down / j | Navigate down |
| PgUp / PgDn | Page scroll |
| Home | Jump to first stream |
| End | Jump to last stream |
| / | Search streams (SSRC, codec, addresses, dialog) **(configurable: `search`)** — while typing, ↑/↓/PgUp/PgDn/Home/End move the highlight in the narrowed list and Enter commits the query and opens the highlighted stream |
| Enter | Open the Stream Detail view for the selected stream |
| D | Open the Quality Dashboard (live MOS/jitter/loss) |
| < | Sort by the previous column: status, duration, loss, jitter, packets, then the order the streams began in |
| > | Sort by the next column. A sorted column starts with its highest value or worst status, and the cursor goes to the first row. Status line 1 names the sort (`Sort: Loss ▼`) |
| Z | Reverse sort direction |
| c | Go to the call: opens the Call List with the call of the highlighted stream selected. When no call claims the stream, or the list hides the call, the status line says so |
| Tab | Switch to Call List |
| a | After `r` from a call flow: switch between that call's streams and every stream. Status line 3 says which the list shows, and how many streams sipnab linked to no call |
| Esc | Back to the call flow when `r` opened the list from one, otherwise to the Call List |
| q | Quit, after a confirmation **(configurable: `quit`)** |
| N | Name the selected stream's source address (map IP → host/FQDN) |
| F1 / ? | Help **(configurable: `help`)** |
| F2 | Save the highlighted stream's audio, and only that stream's, as a mono WAV **(configurable: `save`)**. An RTP JSON save from here also holds only the highlighted stream. With no stream highlighted, sipnab saves nothing. The call list and the call flow save the whole call |
| F7 | Open filter dialog **(configurable: `filter`)** |

## Stream detail

| Key | Action |
|-----|--------|
| Up / k | Scroll up |
| Down / j | Scroll down |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Shift+P | Play / stop the stream's audio (G.711 or Opus; requires the `audio` build) |
| L | Open the packet loss map (RTP loss pattern) — a single screen with nothing to scroll, so `Esc` or `q` is the only key it takes, and either returns here |
| F1 / ? | Help **(configurable: `help`)** |
| F2 | Save this stream's audio, and only this stream's, as a mono WAV **(configurable: `save`)** |
| q | Quit, after a confirmation **(configurable: `quit`)** |
| Esc | Back to the view you came from (RTP Streams, Call Flow, or Quality Dashboard) |

The Stream Detail view shows comprehensive per-stream quality data:

- MOS score,
- jitter statistics,
- quality intervals,
- burst/gap analysis ([RFC 3611](https://www.rfc-editor.org/rfc/rfc3611.html)),
- silence detection,
- sparkline graphs for MOS and jitter trends over the stream's lifetime.

## Quality dashboard

Live call-quality overview:

- aggregate MOS/jitter/loss,
- the worst streams ranked first,
- per-stream trend sparklines.

Open with `D` from the Call List or RTP Streams view.

| Key | Action |
|-----|--------|
| Up / k, Down / j | Select stream (worst first) |
| PgUp / PgDn | Page through streams |
| Home / End | Jump to worst/best |
| Enter | Open stream detail for the selection |
| L | Open the packet loss map (RTP loss pattern) for the selection |
| Esc / q / D | Close (returns to the opening view) |

## Statistics

| Key | Action |
|-----|--------|
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / q / s | Back to Call List |

## Top talkers

Every IP address that sent or received SIP, ranked by the number of dialogs it took part
in, then by messages.

- Each row counts the participant's dialogs, messages, INVITEs, and how many
  of those INVITEs got an answer or failed.
- The view credits a participant for every dialog it took part in. So the
  shares overlap.

Open with `g` from the Call List.

| Key | Action |
|-----|--------|
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / q / g | Back to Call List |

## Carrier metrics

Answer-seizure ratio (ASR), network effectiveness ratio (NER) and average call
duration (ACD) for each destination IP. That is the address each call went to.

- A call attempt is an INVITE that got a final response.
- A group with no call attempt shows `—` rather than a zero.
- The figures come from the same calculation as `GET /v1/dialogs/rates`.

Open with `m` from the Call List.

| Key | Action |
|-----|--------|
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / q / m | Back to Call List |

## Compare two calls

Two dialogs side by side: Call-ID, state, final status, message count and the
methods each carried. The view:

- marks each field that differs `(differs)`,
- lists the differences by name,
- shows a failed call's diagnosis hints.

Star exactly two dialogs with `Space` in the Call List, then press `c`.

| Key | Action |
|-----|--------|
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / q / c | Back to Call List |

## Endpoint rollup

Everything the selected dialog's source address did in the capture:

- its dialogs,
- messages sent and received,
- counts by method and by state,
- INVITE outcomes,
- registrations,
- the User-Agent and Server values it sent,
- its RTP streams with codecs, loss and jitter,
- its most recent Call-IDs.

The same report as `GET /v1/endpoints`. Open with `e` from the Call List.

| Key | Action |
|-----|--------|
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / q / e | Back to Call List |

## Capture health

The capture's own health:

- the loss, decode and media-path counters,
- on a run with a HEP listener (`-L`), one line counting its senders.

Open with `h` from the Call List.

| Key | Action |
|-----|--------|
| s | Open [HEP senders](#hep-senders) |
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / q / h | Back to Call List |

## HEP senders

Who is feeding the `-L` listener:

- each sender (the capture id it claims and the address it sends from),
- its packet count,
- when it was last heard and whether it went silent,
- then every address the listener refused, with the reasons.

The same table `--hep-senders` prints at the end of a headless run.
A session with no listener says so. Open with `s` from Capture health.

| Key | Action |
|-----|--------|
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / q / s | Back to Capture health |

## Call volume histogram

Calls per 60-second bucket across the capture, one bar per bucket. The view
scales the bars against the busiest bucket. Open with `b` from the Call List.

| Key | Action |
|-----|--------|
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / q / b | Back to Call List |

## SDP offer/answer timeline

Each SDP offer and answer of the selected dialog in order:

- its time,
- the codecs,
- the media address and port,
- the direction attribute (`sendrecv`, `sendonly` and so on).

The row of a mid-call change names it:

- on hold,
- resumed,
- codec change,
- switched to T.38 fax,
- media anchor moved,
- or a transfer.

Each change is relative to the same party's previous SDP. An answer that
differs from its offer is not a change: the two parties' SDP describe two
different endpoints.

Open with `o` from the Call List.

| Key | Action |
|-----|--------|
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / q / o | Back to Call List |

## RFC conformance

The selected dialog's RFC conformance findings. They are the same ones
`GET /v1/dialogs/:call_id/lint` returns. Each names:

- its severity,
- the RFC section,
- the message it came from,
- the rule ID,
- what sipnab observed,
- what the RFC expects,
- and why it matters.

Open with `f` from the Call List.

| Key | Action |
|-----|--------|
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / q / f | Back to Call List |

## TFPS observe

What an enforcing [TFPS](tfps.md) peer reports, read by running its
`tfps_ctl` command:

- the sources it bans now,
- or its per-source drop counters.

The view only reads; it bans and unbans nothing. Without `tfps_ctl` on the
`PATH` (or named by `--tfps-ctl` or `[tfps] ctl`) the view says so. Open with
`x` from the Call List.

| Key | Action |
|-----|--------|
| b | Show the banned sources (the view opens on these) |
| d | Show the drop counters: the 1,000 sources with the most drops |
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / q / x | Back to Call List |

## Security findings

The detectors armed on this run and the alerts they raised. For each finding:
rule, source address, detail and time.

- It shows 200 findings and gives the total when more matched.
- With no detector armed, the view says that nothing was watching. So an
  empty list is not a clean bill.
- The same report as `GET /v1/security/findings`.
- Arm a detector with `--kill-scanner`, `--fraud-detect`, `--digest-leak` or
  `--reg-flood`.
- With scanner detection armed, a `Scanner responses:` line says whether
  sipnab answers scanners. The TUI never answers one, so it reads
  `detect-only, scanners are detected and never answered` under
  `--kill-scanner-detect-only`, and `none sent by this run` otherwise.

Open with `a` from the Call List.

| Key | Action |
|-----|--------|
| Up / k, Down / j | Scroll |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / q / a | Back to Call List |

## Capture filter editor

Appends an expression to the BPF capture filter.

- The upper pane previews the filter in force.
- The lower pane takes the expression.
- `Enter` compiles the combined filter first. It refuses one libpcap rejects,
  with the reason on the status line.
- A live capture then applies it to the running capture.
- sipnab reads a single capture file again under it.
- With several input files, or none, it reports that the filter compiles and
  applies nothing.

Open with `B` from the Call List.

| Key | Action |
|-----|--------|
| Tab | Switch between AND (narrow the current filter) and OR (widen it) |
| Enter | Check the combined filter and apply it |
| Backspace | Delete the last character |
| Up / Down | Scroll the preview |
| PgUp / PgDn | Page the preview |
| Home / End | Jump to top/bottom of the preview |
| Esc | Discard the edit and return to the Call List |

## Relay statistics

The live relay's own view of media, asked over its control socket. This is
distinct from the **Statistics** view above, which is about what this capture
saw. Open with `S`:

- From the Call List it asks the relay's global counters.
- From a call's flow view it scopes them to that call.

It needs a relay control address and
a live capture. A run reading a file reports that it may not ask. The ask runs
in the background. So the view never freezes waiting on a slow relay.
[Ask a media relay about itself](relay-statistics.md#use-the-terminal-ui)
shows the view against a live relay.

| Key | Action |
|-----|--------|
| ? | Show the names the relay knows (what you can ask for) |
| K | Compare the relay's per-call count against this capture's (per-call view only); in one call of the sessions view, set each relay socket's counts beside what this capture saw on it (press again to return) |
| H | Open the relay sessions: each held call (up to `--relay-holdings-max`, 32 by default) and whether media reaches the relay each way (press again to return to the counters) |
| Up / k, Down / j | Scroll; in the sessions list, move the cursor |
| Enter | In the sessions list, open the call under the cursor: its directions and the relay's counters per socket |
| a | In the sessions views, ask the relay about every held call once (up to `--relay-holdings-max`, 32 by default) |
| p | In the sessions list, show only the calls with a direction `never_received` or `stalled`; press again for every call |
| PgUp / PgDn | Page scroll |
| Home / End | Jump to top/bottom |
| Esc / S / q | Close; from one call of the sessions view, Esc returns to the list |

The sessions view refreshes the relay's call list and the call under the
cursor every `--relay-stats-interval` seconds, or every 2 s without it, and
only while it is open.
[See whether media reaches the relay](relay-statistics.md#see-whether-media-reaches-the-relay)
explains the verdicts.

## Help

The help text can run past the screen, so it scrolls.

| Key | Action |
|-----|--------|
| Esc / F1 / q | Close help |
| Up / k, Down / j | Scroll one line |
| PgUp / PgDn | Scroll ten lines |
| Home / End | Jump to top/bottom |

## Save popup

| Key | Action |
|-----|--------|
| Esc | Cancel and close |
| Enter | Save to the specified path |
| Tab / Down | Cycle format forward (PCAP -> PCAP-NG -> PCAP+RTP -> TXT -> JSON -> NDJSON -> CSV -> Mermaid/HTML -> Markdown -> WAV -> SIPp XML -> RTP JSON -> NOTES) |
| Shift+Tab / Up | Cycle format backward |
| Left / Right | Move cursor in filename |
| Home / End | Jump to start/end of filename |
| Backspace | Delete character before cursor |
| (any char) | Insert character |

Save formats: **PCAP**, **PCAP-NG**, **PCAP+RTP**, **TXT**, **JSON**, **NDJSON**, **CSV**, **Mermaid/HTML**, **Markdown**, **WAV**, **SIPp XML**, **RTP JSON**, **NOTES**

**PCAP and PCAP-NG hold the SIP messages alone. PCAP+RTP adds the audio.**

- PCAP+RTP copies each call's SIP, RTP and RTCP packets out of the capture file, as PCAP-NG.
- sipnab reads the capture file once more for it, so it needs a session that reads a file. An archive opened with `O` is not enough. Start sipnab with `-I` on it.
- The `Dialogs` line counts the calls that Enter saves: the checked ones, or the ones the list shows.

**sipnab writes a CSV cell that a spreadsheet would run as a formula as text.**

- The From and To users come from the SIP messages, so whoever places a call chooses them.
- sipnab adds a leading `'` to a text cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return, and quotes it.
  - A spreadsheet then shows `=1+1` as text instead of running it (CWE-1236).
- sipnab quotes a cell holding a comma, a double quote, a line feed or a carriage return, as [RFC 4180](https://www.rfc-editor.org/rfc/rfc4180.html) requires.
- sipnab writes the numeric and time columns (`messages`, `pdd_ms`, `setup_ms`, `created_at`) as it formats them.
  - They hold no caller text, and a negative `pdd_ms` stays a number.

## Filter popup

| Key | Action |
|-----|--------|
| Esc | Cancel without applying. With the field help shown, Esc hides it first; with a `Kept @name for this session only` note shown, Esc closes the note first |
| Enter | Apply filter (or cancel if Cancel button focused) |
| Tab | Focus next field |
| Shift+Tab / BackTab | Focus previous field |
| Down | Next field (or checkbox down). In Expression during a recall: the next newer expression, then the text you typed |
| Up | Previous field (or checkbox up). In Expression: the expression applied before, newest first; past the oldest, the previous field |
| Left / Right | Move within checkboxes or text cursor |
| Space | Toggle checkbox / activate button |
| F1 | Show or hide the Filter DSL field names and operators in place of the method boxes. Esc hides them first |
| F2 | Save the dialog's filter as a `[filters]` entry: type the name, Enter saves, Esc closes the prompt. See [Save the dialog's filter under a name](tui-walkthrough.md#save-the-dialogs-filter-under-a-name) |
| F3 | With a `Kept @name for this session only` note shown: copy its `[filters]` entry line to the clipboard. Without the note, nothing |
| F9 | Clear all fields, the Expression field included, and the active filter, close popup |
| Backspace / Delete | Text editing in focused text field |
| Home / End | Jump to start/end of text field |
| (any char) | Insert character in focused text field |

The SIP-method grid starts with an **All** master checkbox. Space on it checks
or unchecks every method at once.

## Settings popup

| Key | Action |
|-----|--------|
| Esc | Close settings |
| Up / k / Shift+Tab | Previous setting (stops at the first) |
| Down / j / Tab | Next setting (stops at the last) |
| Enter / Space | Toggle or cycle the focused setting |

Settings items: Colors, Timestamps, Autoscroll, Detail pane, SDP, Syntax colors.

Values read as the rest of the TUI spells them: `Delta from previous`, `Call-ID`, `Hidden`, `On` and `Off`.

## File open popup

The popup opens on the file browser. `Tab` switches to typing a path instead,
and `Tab` again returns to the browser.

| Key | Action |
|-----|--------|
| Esc | Cancel and close |
| Tab | Switch between the browser and typing a path, in either direction |
| Up / Down | Browser: move the selection |
| PgUp / PgDn | Browser: page through the listing |
| Home / End | Browser: jump to the first or last entry |
| Enter | Browser: descend into the selected directory, or load the selected capture. Typed path: load that path |
| (any char) | Browser: extend the name filter, which narrows the listing. Typed path: insert the character |
| Backspace | Browser: trim the name filter, then climb to the parent directory once the filter is empty. Typed path: delete the character before the cursor |
| Left / Right | Typed path: move the cursor |
| Home / End (typed path) | Jump to the start or end of the path |
| Delete | Typed path: delete the character under the cursor |

The browser lists:

- `.pcap`, `.pcapng`, and `.cap` files,
- their gzip-compressed forms (`.pcap.gz`, `.pcapng.gz` and `.cap.gz`),
- archives of captures (`.tar`, `.tgz` and `.tar.gz`, and `.zip` and `.7z` in
  builds with the `archive` feature),
- stored vCon containers (`.vcon.json` and `.vcon.json.gz`).

sipnab decompresses on the fly. It loads an archive as the set of captures it
holds, member by member into one view. The status line says how many captures
came out of the archive and how many members it did not read.

If sipnab cannot read the directory, the dialog shows the reason instead of a
blank list.

- The most common cause: sipnab started with `sudo` and dropped privileges to
  an unprivileged user that can't read your home directory.
- Run sipnab **without** `sudo` to browse your own files. See
  [install.md](install.md#capture-live-traffic-without-root) for capabilities.

## Archive password popup

A capture load that meets an encrypted archive member asks here when no
password you configured opens it (see [Archives](cli-reference.md#archives)).

- The load waits for the answer.
- The popup names the archive, the member and the attempt.
- Each archive gets three attempts.

| Key | Action |
|-----|--------|
| Enter | Try the password. A wrong one reopens the popup, masked, saying so |
| Esc | Skip this archive's locked members and load the rest |
| Ctrl-R | Show or hide what you typed. The popup always opens masked, one dot per character, and masks again after every attempt. While shown, the title says "password visible" |
| Ctrl-U | Clear the entry |
| Backspace | Delete the last character |

A paste arrives as one entry. So a password manager works, and no character
of the password acts as a key.

- The session remembers the password that opened an archive for that archive
  only. It forgets it when another capture opens.
- The action trail says `archive_password_accepted` or
  `archive_locked_members_skipped` with the archive's name. It never says the
  password or its length.
- The status line counts locked members. It marks an archive that uses
  ZipCrypto, which protects nothing.

## Column selector

| Key | Action |
|-----|--------|
| Up / k / Shift+Tab | Move selection up |
| Down / j / Tab | Move selection down |
| Space | Toggle column visibility |
| s | Save the current layout to `[display] visible_columns` in the config file this run loaded, or the user config file (`$XDG_CONFIG_HOME/sipnab/sipnab.toml`, by default `~/.config/sipnab/sipnab.toml`) when none was (persists across runs). Refused, with a message, when the settings came from `/etc/sipnab/sipnab.toml` |
| Enter / Esc | Close selector |

## Timestamp modes

Press `t` in the Call List or Call Flow to cycle through the timestamp modes. Both views share the mode:

- **Absolute** -- `HH:MM:SS.mmm` wall-clock time
- **Delta from previous** (default) -- `+N.NNNs` time since previous entry. Color-coded in call flow:
  - Green: < 100 ms
  - Yellow: 100 ms - 1 s
  - Red: 1 s - 5 s
  - Bold red: > 5 s
- **Delta from first** -- `+N.NNNs` cumulative time from first entry
- **Scaled** -- delta-from-previous timestamps plus time-proportional spacer rows.
  So quiet gaps are visible in the ladder. The set of visible messages is
  identical in every mode. Only the presentation changes.

In the Call List, the timing column's header names the mode. The column shows
different data in each:

- **Start** in Absolute (the dialog's start time, `HH:MM:SS`).
- **+Prev** in Delta from previous (time since the dialog above it, in the
  list's current sort order).
- **+First** in Delta from first (time since the first dialog).
- The spacer rows of Scaled belong to the ladder. So the Call List shows
  Scaled as **+Prev**.

The F10 column selector and the `visible_columns` setting still call this
column `Date`.

<div class="terminal">
<div class="terminal-bar">
<span class="terminal-dot red"></span><span class="terminal-dot yellow"></span><span class="terminal-dot green"></span>
<span class="terminal-title">Timestamp Modes Comparison</span>
</div>
<pre class="terminal-body"><span class="t-header">Absolute:</span>           <span class="t-header">Delta from previous:</span> <span class="t-header">Delta from first:</span>
14:23:01.000  INVITE  +0.000s  INVITE      +0.000s  INVITE
14:23:01.003  100     <span class="t-good">+0.003s</span>  100         +0.003s  100
14:23:01.847  180     <span class="t-warn">+0.844s</span>  180         +0.847s  180
14:23:03.134  200     <span class="t-bad">+1.287s</span>  200         +2.134s  200
14:23:03.137  ACK     <span class="t-good">+0.003s</span>  ACK         +2.137s  ACK
14:24:08.320  BYE     <span class="t-bad">+65.18s</span>  BYE         +67.32s  BYE</pre>
</div>

> **Tip:** Delta from previous is ideal for spotting latency spikes in call setup. Delta from first is useful for measuring total elapsed time from the first message.

## Name resolution

sipnab can display host names instead of raw IP addresses (Wireshark-style).
It does so in:

- the call list **Source**/**Destination** columns,
- call-flow participant labels,
- the RTP stream views.

Press **`n`** to cycle the mode (shown briefly in the status line):

- **Off** (default) -- raw `ip:port`
- **Static** -- operator mappings + the system `/etc/hosts`. No network traffic
- **DNS** -- additionally resolves via reverse DNS (PTR). A background worker
  looks names up and caches them (so the UI never blocks)

Names come from four sources, highest priority first:

- operator-entered mappings,
- then `/etc/hosts` (or a `--names` / `[names] hosts_file`),
- then any Name Resolution Block in the capture you opened,
- then reverse DNS.

Substitution touches only the IP. The `:port` stays (`sbc-edge:5060`).

To name an address **in context**, select a call-list row, stream row, or
call-flow message and press **`N`**.

- A popup opens with the endpoints of that row or message. A call-list row
  offers its source and its destination.
- Each endpoint is pre-filled with the name it has now.
- **`Tab`** or **`Down`** and **`Shift+Tab`** or **`Up`** move between the
  endpoints, wrapping at either end.
- Type a host/FQDN and press Enter to apply every endpoint. An empty name
  clears that mapping.
- **`Esc`** closes the popup without applying.

Naming an address turns resolution on automatically. sipnab saves the mapping
to `$XDG_CONFIG_HOME/sipnab/hosts` (`~/.config/sipnab/hosts`) so it persists
across runs.

Mappings can also persist into your **config file**.

- Set `[names] persist_to_config = true`. `N`-dialog edits then land in the
  `[names.manual]` table of:
  - the file this run loaded (`~/.sipnabrc`, a `--config` file, whichever it
    was),
  - or the user config file (`$XDG_CONFIG_HOME/sipnab/sipnab.toml`, by default
    `~/.config/sipnab/sipnab.toml`) when none was.
- The edits leave comments and other sections intact.
- When the settings came from `/etc/sipnab/sipnab.toml`, edits are not written
  there. The status line says so when the session opens.

You can also pre-declare mappings there by hand:

```toml
[names.manual]
"192.0.2.1" = "sbc-edge"
```

When saving a capture as **PCAP-NG** with resolution active, sipnab embeds the
mappings as a Name Resolution Block. It reads them back when you reopen the file.

Related flags:

- `--resolve` (start with resolution on),
- `--reverse-dns` (enable PTR lookups, which implies `--resolve`),
- `--names <FILE>` (preload an `/etc/hosts`-format mapping file, repeatable).

See [cli-reference.md](cli-reference.md#name-resolution) and the `[names]`
section of [config-reference.md](config-reference.md#names).

## sngrep mode

`--sngrep-mode` (or `[display] sngrep_mode = true`) gives the call list, call
flow, raw message and message compare screens sngrep's keys, colors and
bottom key bar. Keys these tables do not list work as in sipnab. Under
`NO_COLOR` the keys, help and key bar are the same and sipnab draws no color.
See [Use sngrep's keys and colors](tui-walkthrough.md#use-sngreps-keys-and-colors).

### Call list in sngrep mode

| Key | Action |
|-----|--------|
| Ctrl+F / Ctrl+B | Page down / up (Ctrl+D / Ctrl+U too) |
| Ctrl+A / Ctrl+E | First / last call |
| Enter | Call flow |
| F4, x | Extended call flow |
| F6, r, R | Raw messages of the call |
| F7, f, F | Filter dialog |
| F3, /, Tab, P | Search |
| F10, t, T | Column selector; in it `-` and `+` move a column |
| F8, o, O | Settings |
| F2, s, S | Save |
| F5, Ctrl+L | Clear calls |
| F9 | Clear the calls that do not match the filter |
| i | Statistics |
| c / C | Cycle ladder colors / toggle syntax colors |
| a | Cycle name resolution |
| z | Reverse sort; `<` `>` change the sort column |
| M | Sort by last update; again for `#` order (sipnab's `L`) |
| d | Only the dialogs that are not over; again for all |
| p, Space | Pause; check a call |
| A | Autoscroll on or off. Moving the cursor or searching turns it off. It starts off |
| Ctrl+W | Clear the check mark of every call |
| K | Letters instead of function keys on the bottom bar |
| F1, h, H, ? | Help |
| q, Q, Esc | Quit |

### Call flow in sngrep mode

| Key | Action |
|-----|--------|
| Enter | Raw message of the selected arrow |
| F6, r, R | Raw messages of the whole call |
| F2, d | SDP form: hidden, summary, full, sngrep (the default: `INV (192.0.2.26)` on the arrow and one `audio 12220 (PCMU)` line per RTP stream) |
| F3, m | RTP streams in the ladder |
| F4, x | Extended call flow |
| F7, f, F | Filter dialog |
| 9 / 0 | Raw pane two columns wider / narrower |
| T | Raw pane back to its default width |
| t | Show or hide the raw pane |
| D | Only the messages with SDP |
| M | Only media |
| s | One column per host |
| F5, Ctrl+L, F9 | Clear calls (F9: the calls that do not match the filter) |
| K | Letters instead of function keys on the bottom bar |
| w | Absolute or delta time |
| c / C, F8 | Cycle colors / toggle syntax colors |
| Space | Compare two messages (Ctrl+W resets the choice) |
| S | Save |
| q, Q, Esc | Back to the call list |

### Raw message in sngrep mode

| Key | Action |
|-----|--------|
| F2, s, S | Save |
| C, F8 | Toggle syntax colors |
| F5, Ctrl+L, F9 | Clear calls (F9: the calls that do not match the filter) |
| q, Q, Esc | Back |

### sipnab keys that move in sngrep mode

sngrep uses these keys for its own commands, so the sipnab command moves.

| Key in sngrep mode | sipnab command | Its key outside the mode |
|-----|--------|--------|
| L | RTP streams | `Tab` (call list), `r` (call flow) |
| w | Cycle timestamps (call list) | `t` |
| W | Relay statistics | `S` |
| X | TFPS observe (call list) | `x` |
| J | RFC conformance (call list), transaction filter (call flow) | `f` |
| G | Filter summary or full on status line 3 | `F` |
| Y | SDP timeline (call list), wrap (call flow) | `o`, `w` |
| U | Open a pcap file (call list) | `O` |
| E | Security findings (call list) | `a` |
| y | Call timeline (call list) | `T` |
| # | Capture health (call list) | `h` |
| = | Compare two calls (call list) | `c` |
| Backslash | Clear the view filter and search (call list, call flow) | `F9` |
| b / B | Mark / clear marks (call flow) | `m` / `M` |
| g | Combined detail of the transaction (call flow) | `a` |
| u | Header names form (call flow, raw message) | `h` |
| Z | Operator note (call flow, raw message) | `C` |

---

## TUI views

### Call list view

The call list is the main view when sipnab starts. It shows all tracked SIP dialogs with their state, timing, and quality metrics.

On a narrow terminal the call list drops whole columns, in a fixed order, and
never draws part of one. The same width always gives the same columns.

| Terminal width | Column dropped below it |
|---|---|
| 85 columns | Source and Destination |
| 69 columns | Duration |
| 60 columns | Date (the timing column) |
| 51 columns | PDD |
| 44 columns | Msgs |

`#`, Method, From, To and State stay down to 40 columns, the narrowest terminal
sipnab draws into.

<div class="terminal">
<div class="terminal-bar">
<span class="terminal-dot red"></span><span class="terminal-dot yellow"></span><span class="terminal-dot green"></span>
<span class="terminal-title">sipnab -- Call List</span>
</div>
<pre class="terminal-body"><span class="t-header"> Live capture: eth0    Dialogs: 47 shown of 47    Sort: # ▲    Autoscroll: on</span>
<span class="t-muted"> Capture filter (BPF): port 5060</span>
<span class="t-muted"> View filter: none</span>
<span class="t-muted">  #  Method     From           To             Source         Destination    State        Msgs  +Prev       PDD</span>
<span class="t-selected">▸</span><span class="t-accent"> 1  INVITE     alice          bob            192.0.2.1      192.0.2.2      </span><span class="t-good">InCall</span><span class="t-accent">         12  +0.000s     847ms</span>
  <span class="t-accent">2  INVITE     charlie        dave           192.0.2.3      192.0.2.4      </span><span class="t-warn">Ringing</span><span class="t-accent">         6  +1.234s     --</span>
  <span class="t-accent">3  REGISTER   admin          --             192.0.2.5      192.0.2.1      </span><span class="t-good">Registered</span><span class="t-accent">      4  +0.012s     --</span>
  <span class="t-accent">4  INVITE     +15551234      +15559876      192.0.2.6      192.0.2.7      </span><span class="t-bad">Failed</span><span class="t-accent">          8  +3.456s     --</span>
  <span class="t-accent">5  INVITE     1005           1006           192.0.2.1      192.0.2.2      </span><span class="t-good">Completed</span><span class="t-accent">      14  +0.003s     923ms</span>
  <span class="t-accent">6  OPTIONS    monitor        --             192.0.2.8      192.0.2.1      </span><span class="t-good">Completed</span><span class="t-accent">       2  +0.001s     --</span>
  <span class="t-accent">7  INVITE     1010           +441234567     192.0.2.9      192.0.2.7      </span><span class="t-good">InCall</span><span class="t-accent">         10  +0.215s     1.2s</span>
<span class="t-muted">  Esc Quit  F1 Help  Enter Open call  Tab Streams  F2 Save  F7 Filter</span></pre>
</div>

The three lines above the list say what you are looking at.

- Line 1 names:
  - the source (`Live capture: eth0` or `File: call.pcap`),
  - how many dialogs the list shows out of how many sipnab holds,
  - whether autoscroll is on.
- Line 2 is the capture (BPF) filter the kernel applies. It is `none` when
  sipnab compiled no filter.
  - The filter can belong to a different source from the one line 1 names.
    Then line 2 says which after the filter:
    - `[live capture]` when a file opened with `O` replaced the screen while
      the live capture keeps running behind it,
    - `[file re-scan]` when `B` re-read a capture file under the filter.
- Line 3 is the view filter from `F7` and any search you kept with Enter.
  - It also carries status messages, with errors in red.
  - A line wider than the terminal ends in `…`.

The key bar
at the bottom lists the keys of the view you are in, `F1 Help` first after the
way out, and fewer of them on a narrow terminal.

> **Tip:**
>
> - The `#` column is the dialog's own number, given when sipnab first sees it. It stays the same through a filter, a search, a sort, eviction and a clear.
> - Press `Space` to star dialogs. A starred row shows `[*]` in the `#` column (the `▸` above is just the cursor).
> - `F2` then saves only the starred dialogs.
> - `Enter` opens two or more of them as a single merged flow.
> - Use `<` / `>` to sort by different columns and `Z` to reverse sort direction.

### Call flow view

The call flow shows a ladder diagram for a selected dialog, with timing, SDP, and RTP quality indicators.

<div class="terminal">
<div class="terminal-bar">
<span class="terminal-dot red"></span><span class="terminal-dot yellow"></span><span class="terminal-dot green"></span>
<span class="terminal-title">sipnab -- Call Flow</span>
</div>
<pre class="terminal-body"><span class="t-header">    192.0.2.1:5060           192.0.2.3:5060           192.0.2.2:5060</span>
<span class="t-header">     (alice UAC)           (OpenSIPS proxy)             (bob UAS)</span>
<span class="t-muted">          |                        |                        |</span>
<span class="t-accent"> +0.000s  </span><span class="t-good">|------- INVITE --------&gt;|</span><span class="t-muted">                        |</span>
<span class="t-accent"> +0.003s  </span><span class="t-warn">|&lt;--------- 100 ---------|</span><span class="t-muted">                        |</span>
<span class="t-accent"> +0.005s  </span><span class="t-muted">|                        </span><span class="t-good">|------- INVITE --------&gt;|</span>
<span class="t-accent"> +0.008s  </span><span class="t-muted">|                        </span><span class="t-warn">|&lt;--------- 100 ---------|</span>
<span class="t-accent"> +0.847s  </span><span class="t-muted">|                        </span><span class="t-warn">|&lt;--------- 180 ---------|</span>  <span class="t-badge-delta">+839ms</span>
<span class="t-accent"> +0.850s  </span><span class="t-warn">|&lt;--------- 180 ---------|</span><span class="t-muted">                        |</span>
<span class="t-accent"> +2.134s  </span><span class="t-muted">|                        </span><span class="t-good">|&lt;--------- 200 ---------|</span>  <span class="t-badge-delta">+1.28s</span>
<span class="t-accent"> +2.137s  </span><span class="t-good">|&lt;--------- 200 ---------|</span><span class="t-muted">                        |</span>
<span class="t-accent"> +2.140s  </span><span class="t-good">|--------- ACK ---------&gt;|</span><span class="t-muted">                        |</span>
<span class="t-accent"> +2.143s  </span><span class="t-muted">|                        </span><span class="t-good">|--------- ACK ---------&gt;|</span>
<span class="t-muted">          |</span><span class="t-good"> ██ RTP PCMU MOS 4.2 ██ </span><span class="t-muted">|                        |</span>
<span class="t-muted">          |                        |</span><span class="t-good"> ██ RTP PCMU MOS 4.1 ██ </span><span class="t-muted">|</span>
<span class="t-accent">+65.320s  </span><span class="t-muted">|                        </span><span class="t-bad">|&lt;--------- BYE ---------|</span>
<span class="t-accent">+65.323s  </span><span class="t-bad">|&lt;--------- BYE ---------|</span><span class="t-muted">                        |</span>
<span class="t-accent">+65.326s  </span><span class="t-good">|------- 200 OK --------&gt;|</span><span class="t-muted">                        |</span>
<span class="t-muted">          |                        |                        |</span>
<span class="t-muted">  Esc Back  F1 Help  ↑↓ Move  Enter Raw  d SDP  t Time  c Color  R Detail</span></pre>
</div>

> **Tip:**
>
> - Press `m` to set a mark at any message. Then navigate to another message to see the delta badge showing elapsed time between them.
> - Press `M` to clear the mark.
> - Use `d` to cycle through SDP display modes (none / summary / full).

### Raw message view

Full SIP message with optional syntax highlighting, searchable.

<div class="terminal">
<div class="terminal-bar">
<span class="terminal-dot red"></span><span class="terminal-dot yellow"></span><span class="terminal-dot green"></span>
<span class="terminal-title">sipnab -- Raw Message</span>
</div>
<pre class="terminal-body"><span class="t-good">INVITE</span> sip:bob@192.0.2.2:5060 SIP/2.0
<span class="t-header">Via:</span> SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-524287-1
<span class="t-header">Max-Forwards:</span> 70
<span class="t-header">From:</span> "alice" &lt;sip:alice@192.0.2.1&gt;;tag=as6e4f2c8b
<span class="t-header">To:</span> &lt;sip:bob@192.0.2.2&gt;
<span class="t-header">Contact:</span> &lt;sip:alice@192.0.2.1:5060&gt;
<span class="t-header">Call-ID:</span> 3c9a82f1e7b4@192.0.2.1
<span class="t-header">CSeq:</span> 102 INVITE
<span class="t-header">User-Agent:</span> Olle/1.0
<span class="t-header">Content-Type:</span> application/sdp
<span class="t-header">Content-Length:</span> 263

<span class="t-accent">v=</span>0
<span class="t-accent">o=</span>alice 2890844526 2890844526 IN IP4 192.0.2.1
<span class="t-accent">s=</span>-
<span class="t-accent">c=</span>IN IP4 192.0.2.1
<span class="t-accent">t=</span>0 0
<span class="t-accent">m=</span>audio 10000 RTP/AVP 0 8 101
<span class="t-accent">a=</span>rtpmap:0 PCMU/8000
<span class="t-accent">a=</span>rtpmap:8 PCMA/8000
<span class="t-accent">a=</span>rtpmap:101 telephone-event/8000
<span class="t-accent">a=</span>fmtp:101 0-16
<span class="t-muted">  Esc Back  F1 Help  s Highlight  c Color  / Search  y Copy  F2 Save</span></pre>
</div>

### RTP streams view

Shows all tracked RTP streams with quality metrics. Switch here from the Call List with `Tab`.

<div class="terminal">
<div class="terminal-bar">
<span class="terminal-dot red"></span><span class="terminal-dot yellow"></span><span class="terminal-dot green"></span>
<span class="terminal-title">sipnab -- RTP Streams</span>
</div>
<pre class="terminal-body"><span class="t-header"> RTP Streams: 14 tracked                                                         </span>
<span class="t-muted">  #  SSRC        Src IP:Port          Dst IP:Port          Codec   Pkts    Jitter  Loss%   MOS</span>
<span class="t-selected">▸</span><span class="t-accent"> 1  0x1a2b3c4d  192.0.2.1:10000      192.0.2.2:20000      PCMU    4820    </span><span class="t-good">2.1ms</span><span class="t-accent">   </span><span class="t-good">0.0%</span><span class="t-accent">    </span><span class="t-good">4.2</span>
  <span class="t-accent">2  0x5e6f7a8b  192.0.2.2:20000      192.0.2.1:10000      PCMU    4815    </span><span class="t-good">1.8ms</span><span class="t-accent">   </span><span class="t-good">0.0%</span><span class="t-accent">    </span><span class="t-good">4.3</span>
  <span class="t-accent">3  0x9c0d1e2f  192.0.2.6:12000      192.0.2.7:22000      PCMA    1205    </span><span class="t-warn">18.3ms</span><span class="t-accent">  </span><span class="t-warn">1.2%</span><span class="t-accent">    </span><span class="t-warn">3.4</span>
  <span class="t-accent">4  0xa1b2c3d4  192.0.2.7:22000      192.0.2.6:12000      PCMA    1198    </span><span class="t-bad">45.7ms</span><span class="t-accent">  </span><span class="t-bad">3.8%</span><span class="t-accent">    </span><span class="t-bad">2.1</span>
  <span class="t-accent">5  0xe5f60718  192.0.2.9:14000      192.0.2.7:24000      opus    9612    </span><span class="t-good">3.2ms</span><span class="t-accent">   </span><span class="t-good">0.1%</span><span class="t-accent">    </span><span class="t-good">4.1</span>
  <span class="t-accent">6  0x29304150  192.0.2.7:24000      192.0.2.9:14000      opus    9608    </span><span class="t-good">2.9ms</span><span class="t-accent">   </span><span class="t-good">0.0%</span><span class="t-accent">    </span><span class="t-good">4.2</span>
  <span class="t-muted">7  0xdeadbeef  192.0.2.3:16000      --                   PCMU    340     </span><span class="t-bad">--</span><span class="t-muted">      </span><span class="t-bad">--</span><span class="t-muted">      </span><span class="t-bad">orphan</span>
<span class="t-muted">  Esc Back  F1 Help  Enter Detail  Tab Calls  F2 Save WAV  F7 Filter  a All/Call</span></pre>
</div>

> **Tip:** Streams marked `orphan` have no matching SIP dialog. This often indicates:
>
> - RTP arriving on unexpected ports (check your NAT/ALG config),
> - or calls that started before capture began.

### Filter dialog (F7)

The filter popup lets you build filter expressions with text fields and checkboxes for common options.

<div class="terminal">
<div class="terminal-bar">
<span class="terminal-dot red"></span><span class="terminal-dot yellow"></span><span class="terminal-dot green"></span>
<span class="terminal-title">sipnab -- Filter Dialog</span>
</div>
<pre class="terminal-body"><span class="t-muted"> ┌ Filter ──────────────────────────────────────────────────────────────────┐</span>
<span class="t-muted"> │</span>  <span class="t-header">From user:</span>       <span class="t-selected">[alice                                              ]</span>  <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-header">To user:</span>         [                                                   ]  <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-header">Source IP:</span>       [                                                   ]  <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-header">Destination IP:</span>  [                                                   ]  <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-header">Text in message:</span> [                                                   ]  <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-header">Header:</span>          [<span class="t-muted">Name: text</span>                                         ]  <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-header">After:</span>           [<span class="t-muted">2026-07-07T08:00:00Z</span>                               ]  <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-header">Before:</span>          [<span class="t-muted">2026-07-07T09:00:00Z</span>                               ]  <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-header">Named filter:</span>    [<span class="t-muted">sales, support</span>                                     ]  <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-header">Expression:</span>      [<span class="t-muted">any --filter expression</span>                            ]  <span class="t-muted">│</span>
<span class="t-muted"> │</span>  ──────────────────────────────────────────────────────────────────────  <span class="t-muted">│</span>
<span class="t-muted"> │</span>  All       <span class="t-good">[*]</span>                                                           <span class="t-muted">│</span>
<span class="t-muted"> │</span>  REGISTER  <span class="t-good">[*]</span>                       OPTIONS   <span class="t-good">[*]</span>                       <span class="t-muted">│</span>
<span class="t-muted"> │</span>  INVITE    <span class="t-good">[*]</span>                       PUBLISH   <span class="t-good">[*]</span>                       <span class="t-muted">│</span>
<span class="t-muted"> │</span>     <span class="t-good">[ Filter ]</span>                           <span class="t-muted">[ Cancel ]</span>                      <span class="t-muted">│</span>
<span class="t-muted"> └──────────────────────────────────────────────────────────────────────────┘</span>
<span class="t-muted"> Tab Next  Space Toggle  Enter Apply  Esc Cancel  F9 Clear  F1 Fields</span></pre>
</div>

Each label says what its field matches:

- From user and To user match the user part of the URI.
- Source IP and Destination IP match the addresses.
- Text in message searches every SIP message of the call.
- Header takes `Name: text`, or a bare header name to find the calls that
  carry it.
- After and Before take an
  [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339.html) timestamp.
- The empty fields show an example in gray.
- Named filter takes the names of [`[filters]`](config-reference.md#filters)
  entries, separated by spaces, with or without the leading `@`. While it is
  empty, it lists the names the config defines.
- Expression takes any [Filter DSL](filter-dsl.md) expression, typed as it
  is: the text `--filter` takes, `@name` references and alias names included.
  - It joins the other fields with AND: a dialog must match it and every
    other field to stay in the list.
  - A session started with `--filter` or `[filter] expression` opens with
    that text here, already applied.
  - When Enter refuses it, the dialog stays open with the parser's message
    and position, the cursor moves to that position, and the filter in force
    stays.
  - Up recalls the expressions applied earlier in the session, newest first,
    and Down walks back to the text you typed. The session keeps the newest
    50, each once.
  - `F1` lists every field name and operator the DSL takes.
  - [Filter with an expression](tui-walkthrough.md#filter-with-an-expression)
    walks through it.

> **Tip:** Press `F9` to clear every field and the method boxes at once,
the Expression field included.

`F2` saves the dialog's filter under a name in `[filters]`. When sipnab may
write no config file, it keeps the name for the session and the dialog shows
the entry to add to a file. `F3` copies that entry, and `Esc` closes the
note. [Save the dialog's filter under a
name](tui-walkthrough.md#save-the-dialogs-filter-under-a-name) walks through
it.

Status line 3 shows the applied selections as a summary, one short item per
field:

- `7 methods` counts the checked methods. One checked method shows its name,
  as in `INVITE`.
- `From~alice` names the field and the text it matches.
- `@sales` names a `[filters]` entry.
- `expr msg_count > 5` repeats a typed expression.
- `after 2026-07-07T08:00:00Z` repeats a time bound.

For example, `F7: 7 methods, From~alice, To~bob · F full`.

- Press `F` in any view to show the full expression instead, and again to
  return to the summary.
  - The key is `filter_detail` in
    [`[keybindings]`](config-reference.md#keybindings).
  - Set `view_filter_detail = "full"` under
    [`[display]`](config-reference.md#display) to start with the full
    expression.

### Save dialog (F2)

Save captured data in multiple formats. Use `Tab` to cycle through formats.

<div class="terminal">
<div class="terminal-bar">
<span class="terminal-dot red"></span><span class="terminal-dot yellow"></span><span class="terminal-dot green"></span>
<span class="terminal-title">sipnab -- Save capture</span>
</div>
<pre class="terminal-body"><span class="t-muted"> ┌ Save capture ────────────────────────────────────────────────────────┐</span>
<span class="t-muted"> │</span>  <span class="t-header">Save to:</span> <span class="t-selected">/tmp/sipnab_20240615_120000.pcap</span>                           <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-muted">Dialogs: 3 of 47 (3 checked) · Messages: 21</span>                         <span class="t-muted">│</span>
<span class="t-muted"> │</span>                                                                      <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-accent">Packet capture</span>                                                      <span class="t-muted">│</span>
<span class="t-muted"> │</span>    <span class="t-good">▸ PCAP      Universal baseline (Wireshark, tcpdump, Homer)</span>        <span class="t-muted">│</span>
<span class="t-muted"> │</span>      PCAP-NG   Modern format with metadata and annotations           <span class="t-muted">│</span>
<span class="t-muted"> │</span>      PCAP+RTP  PCAP-NG with the audio, from the capture file         <span class="t-muted">│</span>
<span class="t-muted"> │</span>                                                                      <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-accent">SIP-specific</span>                                                        <span class="t-muted">│</span>
<span class="t-muted"> │</span>      TXT       Plain text SIP messages                               <span class="t-muted">│</span>
<span class="t-muted"> │</span>      SIPp      Replayable SIPp scenario for QA testing               <span class="t-muted">│</span>
<span class="t-muted"> │</span>                                                                      <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-accent">Structured/analytics</span>                                                <span class="t-muted">│</span>
<span class="t-muted"> │</span>      JSON      Full call detail for ELK, ClickHouse, etc.            <span class="t-muted">│</span>
<span class="t-muted"> │</span>      NDJSON    Streaming-friendly for large captures                 <span class="t-muted">│</span>
<span class="t-muted"> │</span>      CSV       Summary rows for spreadsheets and BI tools            <span class="t-muted">│</span>
<span class="t-muted"> │</span>                                                                      <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-accent">Reporting</span>                                                           <span class="t-muted">│</span>
<span class="t-muted"> │</span>      HTML      Ladder diagram page (Mermaid), no dependencies        <span class="t-muted">│</span>
<span class="t-muted"> │</span>      Markdown  Call summary for tickets and incidents                <span class="t-muted">│</span>
<span class="t-muted"> │</span>                                                                      <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-accent">RTP/media</span>                                                           <span class="t-muted">│</span>
<span class="t-muted"> │</span>      WAV       Decoded G.711 audio per RTP stream                    <span class="t-muted">│</span>
<span class="t-muted"> │</span>      RTP JSON  Jitter, packet loss, MOS per stream                   <span class="t-muted">│</span>
<span class="t-muted"> │</span>                                                                      <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-accent">Operator notes</span>                                                      <span class="t-muted">│</span>
<span class="t-muted"> │</span>      NOTES     Your notes, to resume with --notes (not analysis)     <span class="t-muted">│</span>
<span class="t-muted"> │</span>                                                                      <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-good">[Enter]</span> Save  <span class="t-header">[Tab/⇧Tab]</span> Format  <span class="t-warn">[Esc]</span> Cancel                       <span class="t-muted">│</span>
<span class="t-muted"> └──────────────────────────────────────────────────────────────────────┘</span>
<span class="t-muted"> Enter Save  Tab Format  Esc Cancel</span></pre>
</div>

The path and the dialog count stay at the top on any terminal height. The keys
stay at the bottom. Only the format list scrolls. With no dialog checked, the
count line says `none checked, so all are saved`.

> **Tip:**
>
> - Select specific dialogs in the Call List with `Space` before pressing `F2`. The save dialog shows the count and saves only those.
> - **HTML** writes a ladder diagram page drawn with Mermaid that you can open in any browser.

### Settings dialog (F8)

Toggle display options without leaving the TUI.

<div class="terminal">
<div class="terminal-bar">
<span class="terminal-dot red"></span><span class="terminal-dot yellow"></span><span class="terminal-dot green"></span>
<span class="terminal-title">sipnab -- Settings</span>
</div>
<pre class="terminal-body"><span class="t-muted"> ┌ Settings ──────────────────────────────────────┐</span>
<span class="t-muted"> │</span>                                                <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-selected">Colors:           [Method]</span>                    <span class="t-muted">│</span>
<span class="t-muted"> │</span>  Timestamps:       <span class="t-good">[Delta from previous]</span>       <span class="t-muted">│</span>
<span class="t-muted"> │</span>  Autoscroll:       <span class="t-good">[On]</span>                        <span class="t-muted">│</span>
<span class="t-muted"> │</span>  Detail pane:      <span class="t-good">[On]</span>                        <span class="t-muted">│</span>
<span class="t-muted"> │</span>  SDP:              <span class="t-good">[Hidden]</span>                    <span class="t-muted">│</span>
<span class="t-muted"> │</span>  Syntax colors:    <span class="t-good">[On]</span>                        <span class="t-muted">│</span>
<span class="t-muted"> │</span>                                                <span class="t-muted">│</span>
<span class="t-muted"> │</span>  <span class="t-muted">↑/↓ move · Enter toggle · Esc close</span>           <span class="t-muted">│</span>
<span class="t-muted"> └────────────────────────────────────────────────┘</span>
<span class="t-muted"> ↑↓ Move  Enter Toggle  Esc Close</span></pre>
</div>

## See also

- [theme-guide.md](theme-guide.md) — recolor every TUI element via `[theme]`
- [config-reference.md](config-reference.md#keybindings) — rebind the 12 configurable keys
  via `[keybindings]`
- [filter-dsl.md](filter-dsl.md) — the expression language the F7 filter
  dialog compiles down to (and the `--filter` flag exposes directly)
