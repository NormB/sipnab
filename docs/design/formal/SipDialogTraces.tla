-------------------------- MODULE SipDialogTraces --------------------------
(***************************************************************************)
(* Exports every complete behavior of SipDialogObserver as one line of TLC *)
(* output: the end label, the observed messages, and the label after each. *)
(* export_traces.py turns those lines into the fixture the conformance     *)
(* test tests/formal_sip_dialog_conformance_test.rs replays.               *)
(*                                                                         *)
(* Each line is printed as ONE string: TLC wraps a long tuple across lines *)
(* but never breaks a string.                                              *)
(***************************************************************************)
EXTENDS SipDialogObserver

RECURSIVE Join(_)
Join(s) == IF Len(s) = 0 THEN ""
           ELSE IF Len(s) = 1 THEN Head(s)
           ELSE Head(s) \o " " \o Join(Tail(s))

\* The branch of every token, so the fixture carries the model's own table
\* rather than a second copy of it.
ASSUME \A t \in Tokens : PrintT("branch " \o t \o " " \o Branch(t))

\* TLC checks an invariant once on every distinct state, so each complete
\* behavior (a finished state) is printed exactly once per bound.
Export ==
    finished =>
        PrintT("trace " \o endLabel \o " | " \o Join(obs) \o " | "
               \o Join(Labels(obs)))
=============================================================================
