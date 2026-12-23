# A TLA+ model of SIP dialog tracking

**Status:** PILOT, not adopted. Written against `b2b5b15e7` (main, 2026-11-30).
**Model:** [`formal/SipDialogObserver.tla`](formal/SipDialogObserver.tla).
**Conformance test:** [`tests/formal_sip_dialog_conformance_test.rs`](../../tests/formal_sip_dialog_conformance_test.rs).

## 1. What this is

A model of one SIP INVITE dialog as a passive observer on the path between
caller and callee sees it, built only from the text of [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html). TLC checks
five properties of the model, a planted bug in a copy of the model breaks
each one, and every complete behavior of the model is replayed through
sipnab's real dialog tracker by a Rust test that compares labels.

**What it found.** The tracker agrees with the model on retransmissions (no
repeated message ever changed sipnab's state), on the ACK for a 2xx (never a
state change), and on every legal sequence that ends in a 2xx then a BYE, a
487, a 486 or a 302 with no CANCEL or BYE crossing it. It disagrees in six
ways, FS-1 to FS-6 in [section 4](#4-conformance). Two are defects in the
tracker that the RFC decides plainly:

- **FS-1.** A CANCEL that reaches the capture after the INVITE's final
  response re-labels the call `Canceled`: an answered call, a completed one,
  a failed one, a redirected one.
  [RFC 3261 section 9.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.2) says such a CANCEL
  "has no effect". `Canceled` is a final state, so an answered call reads as
  ended until its BYE, and a call whose CANCEL is reordered behind its BYE
  stays `Canceled` for good.
- **FS-2.** A BYE labels the call `Completed` even when it ends no session:
  the caller's BYE in an early dialog (the callee then sends 487), or a BYE
  that crossed a 486 or 302 and drew a 481. The call was never answered.

The others: a 2xx to a re-INVITE re-answers a call FS-1 mislabeled (FS-3); a
CANCEL before the final labels the call `Canceled` at once, which sipnab
documents as intended (FS-4); there is no label for an INVITE nobody answers
(FS-5); and the linter reports nothing for 47,740 of the 59,480 sequences the
RFC forbids (FS-6).

**What was fixed.** FS-1, FS-2, FS-3 and FS-4, each in a commit of its
own on this branch, test first. For FS-4 the owner chose the second option
of [its section](#fs-4-a-cancel-before-the-final-labels-the-call-canceled-at-once-documented-design-one-wrong-end):
a CANCEL alone changes nothing, and `Canceled` comes from the 487 or from
64*T1 with no final response. The conformance test now also checks P1 on
sipnab's own labels, and P1 holds over the full replay. The `KNOWN` list
holds 9 groups, each with the reason it remains: FS-5 (1) and FS-6 (8),
both filed as backlog items.

## 2. The model

### 2.1 What is modeled

| RFC 3261 section | In the model |
|---|---|
| [17.1.1.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.1.2) INVITE client transaction | `ict` (the INVITE), `rict` (the re-INVITE): Calling, Proceeding, Completed, Terminated; timer A; the ACK for a non-2xx, re-sent for each retransmitted final; timer B |
| [17.1.2.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.1.2.2) non-INVITE client transaction | the CANCEL (`canSt`) and the BYE (`byeSt`), timer E |
| [17.2.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.2.1) INVITE server transaction | the callee's server transactions for the INVITE and the re-INVITE: Proceeding, Completed, Confirmed, Terminated; the optional 100; the latest provisional re-sent on a retransmitted INVITE; timer G; timer I |
| [17.2.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.2.2) non-INVITE server transaction | the answers to CANCEL and BYE, re-sent on a retransmitted request |
| [17.2.3](https://www.rfc-editor.org/rfc/rfc3261.html#section-17.2.3) matching | an ACK goes to the INVITE server transaction only when its branch is the INVITE's (`CalleeAck`) |
| [13.2.2.4](https://www.rfc-editor.org/rfc/rfc3261.html#section-13.2.2.4), [13.3.1.4](https://www.rfc-editor.org/rfc/rfc3261.html#section-13.3.1.4) | the callee's core re-sends the 2xx until the ACK; the caller's core ACKs every 2xx, on a branch of its own |
| [9.1](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.1), [9.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.2) CANCEL | sent only after a provisional and before a final; 200 and a 487 while the INVITE is pending; 200 and no effect once it has its final; 481 once its transaction is gone (after a 2xx) |
| [12](https://www.rfc-editor.org/rfc/rfc3261.html#section-12), [15](https://www.rfc-editor.org/rfc/rfc3261.html#section-15) dialogs and BYE | early dialog on a 180 with a To tag; the caller's BYE in an early or confirmed dialog; the callee's BYE only after the ACK or once its 2xx retransmissions run out; 487 to a pending INVITE on an early BYE (15.1.2); 481 when no dialog matches |
| [14](https://www.rfc-editor.org/rfc/rfc3261.html#section-14) re-INVITE | one re-INVITE from the caller once the first INVITE is done: 200, 488, or 481 once the callee ended the dialog |

The observer: the network is a multiset of messages in flight. A step
delivers any one of them, which is every reordering causality allows, or
loses one before the tap (never seen) or after it (seen, never received).
Every delivered message passes the tap first. A retransmission timer fires
only in the transaction states the RFC lets it fire in, either because a
message or its answer was lost (always allowed, once per loss) or because the
answer is late (a "spurious" retransmission, bounded by `MaxRetx` per
behavior). The callee may be down for the whole call, which is the only way
timer B fires.

No process is sequential: each user agent reacts to whichever message
arrives, as Figures 5 to 8 of the RFC draw it. The model is written as TLA+
actions, one per edge of those figures, and not in PlusCal; PlusCal would add
program-counter labels without making any edge clearer.

### 2.2 Messages

A message is a token. RFC 3261 makes every retransmission byte-identical, so
a token names a message and all its copies. The conformance test builds each
token's SIP text (`sip_text` in the test) with these values: caller
`alice@example.com` at `192.0.2.10:5060`, tag `caller-tag`; callee
`bob@example.com` at `198.51.100.20:5060`, tag `callee-tag`; Call-ID
`formal-dialog@example.com`; branch `z9hG4bK-` plus the model's `Branch`.

| Token | Message | CSeq | Branch | To tag |
|---|---|---|---|---|
| `INV` | INVITE | 1 INVITE | `bI` | none |
| `100` `180` | 100 Trying, 180 Ringing | 1 INVITE | `bI` | none on the 100 (17.2.1) |
| `200I` `487I` `486I` `302I` | the INVITE's final | 1 INVITE | `bI` | callee |
| `ACKF` | ACK for a non-2xx (17.1.1.3) | 1 ACK | `bI` | callee |
| `ACK2` | ACK for the 2xx (13.2.2.4) | 1 ACK | `bA` | callee |
| `CAN` | CANCEL (9.1) | 1 CANCEL | `bI` | none |
| `200C` `481C` | the CANCEL's answer | 1 CANCEL | `bI` | callee |
| `BYE` | the caller's BYE | 2 BYE | `bB` | callee |
| `200B` `481B` | its answer | 2 BYE | `bB` | callee |
| `BYEc` | the callee's BYE, From and To reversed | 1 BYE | `bC` | caller |
| `200Bc` | its answer | 1 BYE | `bC` | caller |
| `RINV` | re-INVITE | 3 INVITE | `bR` | callee |
| `200R` `488R` `481R` | its answer | 3 INVITE | `bR` | callee |
| `RACK2` `RACKF` | its ACK, for a 2xx or a non-2xx | 3 ACK | `bRA`, `bR` | callee |

### 2.3 Labels

`Label(s, ended)` gives the label the RFC supports for an observed
sequence `s`. The names are sipnab's `DialogState` names
([`dialog.rs:24`](https://github.com/NormB/sipnab/blob/main/src/sip/dialog.rs#L24)<!-- "pub enum DialogState {" -->), plus two sipnab has no state for:

| Label | When | RFC |
|---|---|---|
| `Violation` | the sequence breaks a MUST or MUST NOT (`Forbidden`, F1 to F6 below) | |
| `InCall` | the INVITE's final is a 2xx, no BYE seen | 13.3.1.4; 9.2 and 15 for a CANCEL that crossed the 2xx |
| `Completed` | the INVITE's final is a 2xx, and a BYE was seen | 15.1 |
| `Canceled` | the final is 487; or, at the end, no final after a CANCEL or an early BYE | 9.2, 15.1.2; 9.1 (64*T1 after a CANCEL) |
| `Failed` | the final is 486 | 21.4 |
| `Redirected` | the final is 302 | 21.3 |
| `TimedOut` | at the end, no final and no CANCEL | 17.1.1.2 timer B, which 8.1.3.1 treats as a 408 |
| `Ringing` / `Trying` | no final yet, with / without a 180 | 21.1.2 |

Forbidden sequences, each one an observer on the path can check:

| Id | Rule | RFC |
|---|---|---|
| F1 | two different finals to the INVITE | 17.2.1, 15 |
| F2 | a CANCEL before any provisional | 9.1 "MUST NOT be sent" |
| F3 | the callee's BYE before the 2xx | 15 "MUST NOT send a BYE on early dialogs" |
| F4 | the caller's BYE before any 180 or 2xx | 15 "MUST NOT send a BYE outside of a dialog", 12.1 |
| F5 | an ACK with a branch of its own before any 2xx | 13.2.2.4 |
| F6 | a re-INVITE before the 2xx | 14.1 |

### 2.4 Properties

| Id | Property | TLA+ | RFC |
|---|---|---|---|
| P1 | every behavior ends in exactly one final label, and a final label is never replaced (except by `Violation`) | `EndsInFinalLabel`, `FinalLabelStable` | 17.1.1.2, 9.1, 8.1.3.1 |
| P2 | a 2xx and a CANCEL in either order leave the call answered | `RaceAnswered` | 9.2, 15 |
| P3 | a retransmission never changes the label | `RetransmissionKeepsLabel` | 17.1.1.2, 13.3.1.4 |
| P4 | the ACK for a 2xx is its own transaction: its branch is used by no other request, delivering it never touches the INVITE server transaction, and it stops the 2xx retransmissions | `AckBranchOwn`, `Ack2IsOwnTransaction` | 13.2.2.4, 13.3.1.4, 17.2.3 |
| P5 | a forbidden sequence happens exactly when a misbehaving element sent a message, and is labeled `Violation` | `ForbiddenIffRogue`, `ViolationLabeled` | the F rules |
| | hygiene: the end is reached only with every transaction done | `SettledAtEnd`, `TypeOK` | |

`ForbiddenIffRogue` is the one that checks the model against the RFC: the
user agents, following sections 9 to 17, never produce a forbidden sequence
on their own, whatever the reordering, loss and retransmission.

### 2.5 Bounds

One dialog, one CANCEL, at most one BYE from either side, at most one
re-INVITE, the callee's 180 at most once. Four bounds, each one dimension:

| Configuration | Spurious retransmissions | Losses | re-INVITE | Forbidden message |
|---|---|---|---|---|
| [`SipDialogObserver.cfg`](formal/SipDialogObserver.cfg) | 1 | 0 | no | no |
| [`SipDialogLoss.cfg`](formal/SipDialogLoss.cfg) | 0 | 1 | no | no |
| [`SipDialogReInvite.cfg`](formal/SipDialogReInvite.cfg) | 0 | 0 | yes | no |
| [`SipDialogRogue.cfg`](formal/SipDialogRogue.cfg) | 0 | 0 | no | one |

Two of the dimensions together multiply the state space: at the bound "one
spurious retransmission, one loss, a re-INVITE and a forbidden message" TLC
had found 11.3 million distinct states, still growing, when its 580 s limit
ended the run.

## 3. Results

TLC 2.19 (v1.7.4), 2 workers, in the shared build host's quick slot, 2026-12-01:

| Configuration | Distinct states | Depth | Time | Result |
|---|---|---|---|---|
| `SipDialogObserver.cfg` (retx) | 500,252 | 18 | 32 s | no error |
| `SipDialogLoss.cfg` | 311,479 | 18 | 19 s | no error |
| `SipDialogReInvite.cfg` | 598,409 | 19 | 41 s | no error |
| `SipDialogRogue.cfg` | 249,445 | 16 | 11 s | no error |

Every property of 2.4 holds at every bound.

TLC found one flaw in the first version of the model. The callee's "2xx
retransmissions ran out" BYE could fire while every 2xx copy was still in
flight, so the BYE overtook the 2xx and `ForbiddenIffRogue` failed: the
model's own callee broke F3. 13.3.1.4 sends that BYE 64*T1 after the first
2xx, when no copy is in flight, and `SBye` now says so.

**The model is sound in the sense that each property can fail.**
[`check_model.py`](formal/check_model.py) makes one textual change to a copy
of the model per planted bug and runs TLC checking only the property it
targets. All nine went red:

| Planted bug | Property that failed |
|---|---|
| no `TimedOut` label: an unanswered INVITE ends `Trying` | `EndsInFinalLabel` |
| a CANCEL beats a 2xx | `RaceAnswered` |
| a CANCEL alone labels `Canceled`, then a 2xx relabels | `FinalLabelStable` |
| the label counts copies of the 2xx | `RetransmissionKeepsLabel` |
| the ACK for the 2xx carries the INVITE's branch | `Ack2IsOwnTransaction`, and `AckBranchOwn` |
| the caller may CANCEL before any provisional | `ForbiddenIffRogue` |
| `Label` ignores `Forbidden` | `ViolationLabeled` |
| the caller ignores the answer to its BYE | `SettledAtEnd` |

The ten canaries, checked on the unchanged model, were all violated, so each
behavior they name is reachable: something happens (`NothingEverHappens`),
each of `InCall`, `Completed`, `Canceled`, `Failed`, `Redirected`,
`TimedOut`, `Violation` is reached, the 2xx/CANCEL race happens, and
behaviors end.

## 4. Conformance

TLC enumerated every complete behavior at the four bounds:
[`SipDialogTraces.tla`](formal/SipDialogTraces.tla) prints each finished
state once, and [`export_traces.py`](formal/export_traces.py) writes their
union, 342,355 traces, to
[`tests/fixtures/formal/sip_dialog_traces.txt.gz`](https://github.com/NormB/sipnab/raw/main/tests/fixtures/formal/sip_dialog_traces.txt.gz) (1.1 MB; a letter per
message and per label, the tables in its header; the same bytes on every
run). One behavior leaves the tap empty (the callee is down and the only
INVITE is lost before the tap) and is skipped.

[`formal_sip_dialog_conformance_test.rs`](../../tests/formal_sip_dialog_conformance_test.rs)
builds each token's SIP text, parses it with the real parser
(`sipnab::sip::parse_sip`), feeds it to a fresh `DialogStore` with
`process_message`, the call the capture pipeline makes, and reads
`state().as_str()` after every message. On a forbidden sequence it asks the
real linter (`Linter::lint_dialog`, every rule) for a finding instead. It
replayed 342,354 traces, 3,655,584 messages, in 230 s in a debug build.
That is past the suite's 180 s limit, so the full replay is an ignored test
that the `check` job in [`.github/workflows/ci.yml`](https://github.com/NormB/sipnab/blob/main/.github/workflows/ci.yml) runs with `--ignored`,
and every suite run replays the 6,760 traces of seven messages or fewer
and fails on any disagreement `KNOWN` does not list. No
pcap round trip: the capture path hands the store the same parsed message,
and a file write and read per trace would reach no other tracker code.

A disagreement is grouped by where it starts: the model's label, sipnab's,
and the message after which they first differ (`prefix`); or the two labels
at the end of the trace (`end`). The test lists every group in `KNOWN` with
its finding, and fails on a new group and on a listed group that is gone. It
was red with `KNOWN` empty, for these groups and no others.

Two checks found nothing to report, and the test holds both: no legal trace
drew a lint finding (so a finding on a forbidden one means something), and
no repeated message ever changed sipnab's state.

### FS-1. A CANCEL after the final re-labels the call (tracker defect)

**Fixed** by the commit "fix(sip): a CANCEL after the INVITE's final response
changes nothing": the CANCEL arm moves only an undecided call (`Trying`,
`Ringing`). The test `fs1_a_cancel_after_the_final_response_changes_nothing`
holds it. What follows describes the defect as found.

| Shortest sequence | RFC label | sipnab |
|---|---|---|
| `INV 100 200I ACK2 CAN 481C BYE 200B` | `InCall` after `CAN`, then `Completed` | `Canceled` after `CAN`, then `Completed` |
| `INV 100 200I ACK2 BYE 200B CAN 481C` | `Completed` | `Canceled` |
| `INV 100 486I ACKF CAN 200C` | `Failed` | `Canceled` |
| `INV 100 302I ACKF CAN 200C` | `Redirected` | `Canceled` |

The caller sent the CANCEL before the final reached it, which 9.1 allows,
and the network delivered the CANCEL after the final.
[RFC 3261 section 9.2](https://www.rfc-editor.org/rfc/rfc3261.html#section-9.2):
once the UAS has sent a final response, "the CANCEL request has no effect on
the processing of the original request, no effect on any session state";
section 15: after a 2xx, "The UAC MAY continue with the sessions". The 481
to the CANCEL in the first two rows says the same on the wire.

Cause: `request_cell` moves an INVITE dialog to `Canceled` on any CANCEL,
whatever the state
([`dialog_state_machine.rs:254`](https://github.com/NormB/sipnab/blob/b2b5b15e7d65785f5cb34089d17e885dd10bc6f6/src/sip/dialog_state_machine.rs#L254)<!-- "SipMethod::Cancel => Cell::To(DialogState::Canceled)," -->,
pinned to the commit the conformance run read).
That breaks the rule the same module states for responses: "once a final
response has decided the call, a later message about the same transaction
may not re-decide it. That property is what makes the live store's answer
independent of the order packets arrive in" (`:433-437`). `Canceled` is
final (`dialog.rs:123`), so while it lasts the call is left out of the live
call list (`output/api.rs:3366`), live audio reports it ended
(`output/live_rtp.rs:742`), fleet treats it as ended (`app/fleet_calls.rs:404`),
and `active_call_count_at` stops counting it (`dialog_store.rs:2590`). When
the CANCEL arrives after the BYE, nothing moves it back.

Groups: 4 `prefix` groups, and 3 `end` groups (two of them shared with
FS-4).

### FS-2. A BYE that ends no session labels the call Completed (tracker defect)

**Fixed** by the commit "fix(sip): a BYE that ends no session no longer
completes the call": a BYE, and a 2xx answering one, complete only a call
where a session may be up (`Trying`, `InCall`, `Transferring`), and a 2xx
to the INVITE that crossed an early BYE moves the call to `Completed`. The
test `fs2_a_bye_that_ends_no_session_does_not_complete_the_call` holds it.
What follows describes the defect as found.

| Shortest sequence | RFC label | sipnab |
|---|---|---|
| `INV 180 BYE 200B 487I ACKF` | `Ringing`, then `Canceled` | `Completed` |
| `INV 180 486I ACKF BYE 481B` | `Failed` | `Completed` |
| `INV 180 302I ACKF BYE 481B` | `Redirected` | `Completed` |

Section 15 lets the caller send a BYE in an early dialog; section 15.1.2 has
the callee answer it and RECOMMENDS a 487 to the pending INVITE. No session
was established. A BYE that crosses a non-2xx final matches no dialog and
draws a 481 (15.1.2). sipnab's `Completed` is documented as "BYE completed;
dialog terminated normally" (`dialog.rs:31`), and a call that was never
answered is reported as one that was.

Cause: `request_cell` moves an INVITE dialog to `Completed` on any BYE
([`dialog_state_machine.rs:256`](https://github.com/NormB/sipnab/blob/b2b5b15e7d65785f5cb34089d17e885dd10bc6f6/src/sip/dialog_state_machine.rs#L256)<!-- "SipMethod::Bye => Cell::To(DialogState::Completed)," -->,
pinned to the commit the conformance run read).

Groups: 6 (3 `prefix`, 3 `end`).

### FS-3. A re-INVITE's 2xx answers a call FS-1 ended (tracker defect, needs FS-1)

**No longer reachable in legal traffic** once FS-1 is fixed: the CANCEL that
moved the ended call to `Canceled` changes nothing now, and the conformance
test no longer finds this group. The routing it exposed is **fixed** by the
commit "fix(sip): a re-INVITE's answer is matched to the re-INVITE": the
dialog records the CSeq numbers of its re-INVITEs, and an answer under one
of them decides nothing about the call. The test
`fs3_a_reinvite_response_does_not_answer_the_call` holds it.

`INV 100 200I ACK2 RINV BYEc 200Bc CAN 200R 481C RACK2`: RFC label
`Completed`, sipnab `InCall`. The callee's BYE ended the call; the reordered
CANCEL moved it to `Canceled` (FS-1); then the 2xx to the re-INVITE (CSeq 3
INVITE) went through `invite_response_cell`, whose `invite_answerable`
admits `Canceled` (`dialog_state_machine.rs:206`), and the call was live
again. `response_cell` routes on the CSeq method only (`:351`), so a
re-INVITE's answer is read as the answer to the call. Fixing FS-1 removes
this path; the routing is worth a look on its own.

### FS-4. A CANCEL before the final labels the call Canceled at once (documented design, one wrong end)

**The wrong end is fixed** by the commit "fix(sip): a 486 or 302 that
crossed a CANCEL decides the call": the failure and redirect arms accept
`Canceled` as the 2xx and 487 arms already did. The test
`fs4_a_final_that_crossed_the_cancel_decides_the_call` holds it.

**The immediate label is fixed too**, by the commit "fix(sip): a call is
canceled by the 487 or 64*T1 after the CANCEL": the owner chose option 2
below on 2026-12-01. A CANCEL now changes no state; the 487 makes the call
`Canceled`, and so does 64*T1 (32 s) of capture time after the first
CANCEL with no final response, applied by the call's next message and by
`SipDialog::state_at`. Every final arm moves only an undecided call. The
tests `fs4_a_cancel_with_no_final_times_out` and
`fs4_a_final_state_is_never_replaced` hold it, and the conformance test's
`p1` check holds P1 over every trace. What follows is the proposal as it
was put to the owner.

sipnab labeled a call `Canceled` the moment it saw a
CANCEL, before any final response. When a 2xx, 486 or 302 crossed the
CANCEL, the label then moves once more, from the final state `Canceled` to
`InCall`, `Failed` or `Redirected`. Property P1 says a final label is never
replaced, and the live views that act on a final state (`is_final`) see the
call end and then come back. Two ways to satisfy P1, either a change to a
public state:

1. A new, non-final state, for example `Canceling`, from the CANCEL until
   the final response or 64*T1 (RFC 3261 9.1), when it becomes `Canceled`.
   This keeps the immediate signal and makes the later move legal.
2. Leave the label at `Ringing`/`Trying` until the final response, and
   label `Canceled` from the 487, or from a CANCEL with no final response
   64*T1 later. This drops the immediate signal that
   [`docs/internals/domain-primer.md`](https://github.com/NormB/sipnab/blob/main/docs/internals/domain-primer.md) describes.

Either one changes what filters, the REST API, metrics and vCon export see.
Option 2 adds no state value: they see the same names, and `Canceled` later.
One limit of option 2 as built: the 64*T1 timeout needs a clock, so a
surface that reads the state without one (the filter DSL, CSV and JSON
output, the REST and MCP state fields, fleet push) shows `Canceled` for a
call whose 487 was never captured only once a later message of that call
arrives past 64*T1. The TUI call list reads `state_at` and shows it on time.

As found: `INV 180 CAN 200C 302I ACKF`: after `CAN` the RFC label is `Ringing` (the
CANCEL asks; the final decides, 9.1, 9.2) and sipnab says `Canceled`. When
the 487 follows, both end `Canceled`. When a 2xx crossed the CANCEL, sipnab
moves from the final state `Canceled` to `InCall`, which P1 forbids. When a
486 or a 302 crossed it, as in this sequence, sipnab stays `Canceled` to the
end, because those arms move only an undecided call
([`dialog_state_machine.rs:471-484`](https://github.com/NormB/sipnab/blob/b2b5b15e7d65785f5cb34089d17e885dd10bc6f6/src/sip/dialog_state_machine.rs#L471-L484)<!-- "ResponseClass::Redirect => {" -->,
pinned to the commit the conformance run read),
while the RFC outcome is `Failed` or `Redirected`: the INVITE's one final
response was seen, and it was not a 487. That end result is wrong even by
sipnab's own rationale. The first half, `Canceled` before any final, sipnab
chose on purpose: "A CANCEL request moves the
dialog to `Canceled`. So does the 487 on its own. Either is sufficient", so
that a capture that misses the 487 still says the caller gave up
([`domain-primer.md:225-229`](https://github.com/NormB/sipnab/blob/b2b5b15e7d65785f5cb34089d17e885dd10bc6f6/docs/internals/domain-primer.md#L225-L229)<!-- "- A CANCEL request moves the dialog to" -->); and
`dialog.rs:119-121` warns that final is not frozen. The model cannot judge
that choice, because it has no capture loss (section 6). RFC 9.1 supports
the end label: with no final 64*T1 after a CANCEL, the client "SHOULD then
consider the original transaction" canceled.

### FS-5. No label for an unanswered INVITE (gap)

`INV INV`, the callee down: RFC label `TimedOut` (timer B, 17.1.1.2, which
8.1.3.1 treats as a 408); sipnab stays `Trying`, which is not final. An
observer can run timer B itself (64*T1 with no response). sipnab has no
time-based label for INVITE dialogs; `state_at` covers REGISTER only
(`dialog.rs:466`).

### FS-6. Forbidden orders draw no lint finding (gap)

Of the 59,480 traces the RFC forbids, the linter reported a finding on
11,740 and nothing on 47,740; sipnab gives each an ordinary label. The 26
groups cover every F rule: two different finals to one INVITE (F1, e.g.
`INV 200I 486I ACK2 BYE 200B`, sipnab `InCall`), a CANCEL with no
provisional before it (F2), the callee's BYE before the 2xx (F3), a BYE with
no dialog (F4), an ACK for a 2xx that never came (F5), and a re-INVITE before
the call was answered (F6). The lint catalog has no dialog-order rule
([`docs/sip-lint-rules.md`](../sip-lint-rules.md)). Which rules produced the
11,740 findings was not broken down.

### Mutation check

The test was checked against a change to the tracker: the CANCEL arm at
`dialog_state_machine.rs:254` was made to move only an undecided call
(`Trying` or `Ringing`), the first change a fix for FS-1 would try. The test
went red: the four FS-1 `prefix` groups, the FS-1 `end Completed/Canceled`
group and the FS-3 group were "no longer seen", the two `end` groups shared
with FS-4 stayed, and four `unflagged` groups appeared with new sipnab labels
(a forbidden CANCEL now leaves the label alone). The file was restored and
compared byte for byte with the saved copy.

## 5. What sipnab promises, traced to code

| Promise | Where it is made | Where the code keeps it | Model verdict |
|---|---|---|---|
| The INVITE machine reaches `Ringing`, `InCall`, `Transferring`, `Completed`, `Canceled`, `Redirected`, `Failed` | [`sip-methods.md:50`](https://github.com/NormB/sipnab/blob/main/docs/sip-methods.md#L50)<!-- "`Ringing`, `InCall`, `Transferring`, `Completed`" --> | `dialog_state_machine.rs:249-291`, `:438-493` | the six this model covers are all reached (`Transferring` needs REFER, not modeled) |
| `Completed`: "BYE completed; dialog terminated normally" | `dialog.rs:31` | `dialog_state_machine.rs:256`, `:357` | was broken for a BYE that ends no session (FS-2); holds after the FS-2 fix |
| `Canceled`: "a CANCEL was seen, a 487 came back, or both. Either alone is enough" | `dialog.rs:33-36`; [`domain-primer.md:225-229`](https://github.com/NormB/sipnab/blob/b2b5b15e7d65785f5cb34089d17e885dd10bc6f6/docs/internals/domain-primer.md#L225-L229)<!-- "- A CANCEL request moves the dialog to" --> | `dialog_state_machine.rs:254`, `:461-467` | holds as written; was also applied after a final, against RFC 9.2 (FS-1, fixed); the immediate label conflicts with P1 (FS-4, proposal) |
| "a `2xx` beats a `CANCEL`" | `dialog_state_machine.rs:202-205`; `dialog.rs:119-121` | `invite_answerable`, `:206` | held only when the 2xx came after the CANCEL (FS-1); holds in either order after the fix |
| "once a final response has decided the call, a later message about the same transaction may not re-decide it. That property is what makes the live store's answer independent of the order packets arrive in." | `dialog_state_machine.rs:433-437` | the guards in `invite_response_cell` | held for responses only; the CANCEL and BYE request arms re-decided (FS-1, FS-2); holds after the fixes, except the FS-4 immediate label |
| "sipnab records the ACK but makes **no state transition**" | [`domain-primer.md:142`](https://github.com/NormB/sipnab/blob/main/docs/internals/domain-primer.md#L142)<!-- "- sipnab records the ACK but makes" --> | `dialog_state_machine.rs:276` | holds on every trace, the ACK for a 2xx included (P4) |
| A `2xx` to a `BYE` ends the call even when the BYE was missed | [`domain-primer.md:263-265`](https://github.com/NormB/sipnab/blob/main/docs/internals/domain-primer.md#L263-L265)<!-- "- A `2xx` answering a `BYE` *is* evidence" --> | `dialog_state_machine.rs:357-363` | consistent; the model never loses a BYE the tap must see, so this path is not exercised |
| A retransmission "changes nothing else but the two times" | `dialog_store.rs:3461-3463` | `dialog_store.rs:3512-3537` (`seen_cseq_key`, `dialog.rs:347`) | holds on every trace (P3) |
| Arrival order does not change the outcome "for answered, canceled and failed calls alike" | [`tests/arrival_order_parity_test.rs:57`](https://github.com/NormB/sipnab/blob/main/tests/arrival_order_parity_test.rs#L57)<!-- "//! responses — for answered, canceled and failed calls alike." --> | the guards above | holds for the permutations that file tests; failed for a CANCEL or BYE that crossed a final (FS-1, FS-2), holds after the fixes |
| The linter checks "does this traffic obey the specification" | [`src/sip/lint/mod.rs:20-23`](https://github.com/NormB/sipnab/blob/main/src/sip/lint/mod.rs#L20-L23)<!-- "//! # Conformance is not outcome" --> | the rules in [`src/sip/lint/dialog.rs`](https://github.com/NormB/sipnab/blob/main/src/sip/lint/dialog.rs) | no rule covers message order: FS-6 |

## 6. What the model does not catch

- Forking: one callee, one To tag. A forked INVITE's several 2xx
  (13.2.2.4) are not modeled; sipnab's `forked_answers` is not checked.
- Capture loss: a packet the endpoint received but the capture missed. Every
  delivered message passes the tap. A capture that starts mid-dialog, or a
  CANCEL taking another path (the case
  [`domain-primer.md:237`](https://github.com/NormB/sipnab/blob/main/docs/internals/domain-primer.md#L237)<!-- "- A CANCEL can travel a different path" --> gives for labeling
  `Canceled` on the CANCEL alone), is outside the model.
- Timing. Timers are events, not durations. Timer B fires only when the
  callee is down, and the callee's "2xx retransmissions ran out" BYE only once
  no 2xx is in flight: network delay and the callee's TU are assumed faster
  than 64*T1. sipnab's time-based labels (`state_at`, REGISTER expiry) are not
  checked.
- Other methods and families: PRACK, UPDATE, INFO, REFER and NOTIFY,
  REGISTER and SUBSCRIBE dialogs, authentication challenges (401/407).
- A retransmitted INVITE that reaches the callee after its 2xx: RFC 3261
  destroys the server transaction on the 2xx and names no response; the model
  absorbs it ([RFC 6026](https://www.rfc-editor.org/rfc/rfc6026.html) later changed this, and is not modeled).
- TCP and TLS, where there are no retransmissions.
- Anything outside one Call-ID: correlation, B2BUA legs, the store's
  capacity and eviction, idle compaction.
- The bounds above. A defect that needs two retransmissions, or a loss and a
  re-INVITE together, is not reached.
- The Rust code's own arithmetic. The model is of the protocol, and the
  conformance test compares labels. That a parser never reads past a packet,
  or that a count never overflows, is what the Kani proofs check:
  [Kani proofs](../internals/testing.md#kani-proofs).

## 7. How to run it

Tools, kept in a `.tools/` directory outside version control:

| Tool | Version | Digest | Where the digest comes from |
|---|---|---|---|
| Temurin JRE, Linux aarch64 | 21.0.13.1+2 (`OpenJDK21U-jre_aarch64_linux_hotspot_21.0.13.1_2.tar.gz`) | SHA-256 `52bc58323d9266538a6361a3cf8365fc1186dd9510d7f33f623681c4aabb7e72` | the Adoptium API's `package.checksum` for that file |
| `tla2tools.jar` | TLA+ v1.7.4 (TLC 2.19, rev `5a47802`) | SHA-1 `bee4a54f3ee3d4afc347c3240ec2d9e93b075104`; SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88` | the SHA-1 is the one the v1.7.4 release notes publish; the SHA-256 was computed here |

Every script reads `TLA_TOOLS`, the directory holding `jre/` and
`tla2tools.jar`, and writes TLC's working files to `$TLA_TOOLS/meta`. Each
TLC run is

```sh
java -Xmx4g -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC \
    -workers 2 -deadlock -cleanup -metadir "$TLA_TOOLS/meta" \
    -config <Bound>.cfg SipDialogObserver.tla
```

(`run-tlc.sh` wraps it). `-deadlock` turns off TLC's deadlock check: a
behavior stops on purpose once `Finish` fires.

```sh
export TLA_TOOLS=$PWD/.tools
# The properties at the four bounds (103 s of TLC on 2026-12-01):
sh docs/design/formal/run-all.sh 120
# The nine planted bugs and the ten canaries (under a minute):
python3 -I docs/design/formal/check_model.py
# Regenerate the fixture; the bytes must not change:
sh docs/design/formal/run-export.sh
# The conformance test (230 s in a debug build):
cargo test --test formal_sip_dialog_conformance_test -- --include-ignored
```

## 8. Proposed CI job

Proposed, not added. The conformance test needs no new job: its full
replay is one step of the existing `check` job. The job below
keeps the model and the fixture honest: it checks the model, proves each
property can fail, and fails when the committed fixture is not what the model
exports.

```yaml
  formal-sip-dialog:
    name: TLA+ model of SIP dialog tracking
    runs-on: [self-hosted, jetson]   # aarch64, matching the JRE digest
    timeout-minutes: 20
    if: >-
      github.event_name == 'push' ||
      contains(join(github.event.pull_request.labels.*.name), 'formal')
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
      - name: Fetch and verify the tools
        run: |
          mkdir -p .tools/jre
          curl -fsSL --retry 3 -o .tools/jre.tar.gz \
            https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jre_aarch64_linux_hotspot_21.0.13.1_2.tar.gz
          echo "52bc58323d9266538a6361a3cf8365fc1186dd9510d7f33f623681c4aabb7e72  .tools/jre.tar.gz" | sha256sum -c -
          tar -xzf .tools/jre.tar.gz -C .tools/jre --strip-components=1
          curl -fsSL --retry 3 -o .tools/tla2tools.jar \
            https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar
          echo "bee4a54f3ee3d4afc347c3240ec2d9e93b075104  .tools/tla2tools.jar" | sha1sum -c -
          echo "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88  .tools/tla2tools.jar" | sha256sum -c -
      - name: Check the model at its four bounds
        run: TLA_TOOLS=$PWD/.tools sh docs/design/formal/run-all.sh 300
      - name: Every property fails on its planted bug, every canary is reached
        run: TLA_TOOLS=$PWD/.tools python3 -I docs/design/formal/check_model.py
      - name: The committed fixture is what the model exports
        run: |
          TLA_TOOLS=$PWD/.tools sh docs/design/formal/run-export.sh "$RUNNER_TEMP/traces.txt.gz"
          cmp "$RUNNER_TEMP/traces.txt.gz" tests/fixtures/formal/sip_dialog_traces.txt.gz
```

The job runs on pushes to main and on pull requests labeled `formal`, so
ordinary PRs pay nothing for it; a change to [`src/sip/dialog_state_machine.rs`](https://github.com/NormB/sipnab/blob/main/src/sip/dialog_state_machine.rs)
or `docs/design/formal/` could add the label by a path rule. It needs about
5 minutes of two cores. A tools cache keyed on the two digests would save the
downloads.
