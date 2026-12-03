------------------------- MODULE SipDialogObserver -------------------------
(***************************************************************************)
(* One SIP INVITE dialog between a caller (UAC) and a callee (UAS), as a   *)
(* passive observer on the path between them sees it.                      *)
(*                                                                         *)
(* Built only from the text of RFC 3261:                                   *)
(*   17.1.1.2  INVITE client transaction      (ict, rict)                  *)
(*   17.1.2.2  non-INVITE client transaction  (CANCEL, BYE)                *)
(*   17.2.1    INVITE server transaction      (invSrv, reinvSrv)           *)
(*   17.2.2    non-INVITE server transaction  (CANCEL, BYE answers)        *)
(*   12, 15    dialogs, and ending them with BYE                           *)
(*   13.2.2.4, 13.3.1.4  the 2xx and its ACK, retransmitted by the cores   *)
(*   9.1, 9.2  CANCEL                                                      *)
(*                                                                         *)
(* The network is a multiset of messages in flight.  A step delivers any   *)
(* one of them (so UDP reordering is every order causality allows), or     *)
(* loses one before the tap (never observed) or after it (observed, never  *)
(* received).  Every delivered message passes the tap first.               *)
(*                                                                         *)
(* A message is a token.  RFC 3261 makes every retransmission of a message *)
(* byte-identical (17.1.1.2 "retransmit", 13.3.1.4), so one token names    *)
(* the message and all its retransmissions.  The table in                  *)
(* docs/design/formal-sip-dialog.md gives the SIP each token stands for.   *)
(*                                                                         *)
(* Retransmission.  A retransmission timer (A, E, G, or the 2xx one of     *)
(* 13.3.1.4) fires only in the states the RFC lets it fire in, and then    *)
(* for one of two reasons: the message or its answer was lost (the timer   *)
(* fires before anything comes back), or the answer is merely late (a      *)
(* "spurious" retransmission that crosses it).  The first kind is always   *)
(* allowed once per loss; the second is bounded by MaxRetx per behavior.   *)
(* Counting per stream instead made the state space too large for TLC in   *)
(* minutes, and an observer cannot tell which stream's budget a copy used. *)
(*                                                                         *)
(* No process here is sequential: each user agent reacts to whichever      *)
(* message arrives, which is how Figures 5 to 8 draw the transactions.     *)
(* So the model is written as TLA+ actions, one per edge of those figures, *)
(* and not in PlusCal.                                                     *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    MaxRetx,        \* spurious retransmissions in one behavior
    MaxLoss,        \* messages the network may lose in one behavior
    AllowReInvite,  \* may the caller send one re-INVITE (section 14)
    AllowRogue      \* may one RFC-forbidden message appear on the wire

ASSUME MaxRetx \in Nat /\ MaxLoss \in Nat /\ AllowReInvite \in BOOLEAN
       /\ AllowRogue \in BOOLEAN

-----------------------------------------------------------------------------
(* Tokens *)

\* Sent by the caller.
CallerTokens ==
    { "INV",    \* INVITE, CSeq 1                                   (13.2.1)
      "ACKF",   \* ACK for a non-2xx final, INVITE's branch         (17.1.1.3)
      "CAN",    \* CANCEL, CSeq 1, INVITE's branch                  (9.1)
      "ACK2",   \* ACK for the 2xx, a branch of its own             (13.2.2.4)
      "BYE",    \* the caller's BYE, CSeq 2                         (15.1.1)
      "RINV",   \* re-INVITE, CSeq 3                                (14.1)
      "RACK2",  \* ACK for the re-INVITE's 2xx                      (13.2.2.4)
      "RACKF",  \* ACK for the re-INVITE's non-2xx                  (17.1.1.3)
      "200Bc" } \* the caller's 200 to the callee's BYE             (15.1.2)

\* Sent by the callee.
CalleeTokens ==
    { "100",  "180",                     \* provisionals to the INVITE
      "200I", "487I", "486I", "302I",    \* finals to the INVITE
      "200C", "481C",                    \* answers to the CANCEL   (9.2)
      "200B", "481B",                    \* answers to the caller's BYE (15.1.2)
      "200R", "488R", "481R",            \* answers to the re-INVITE (14.2, 12.2.2)
      "BYEc" }                           \* the callee's BYE        (15)

Tokens == CallerTokens \cup CalleeTokens

InvFinals == {"200I", "487I", "486I", "302I"}

\* The top Via branch each token carries (8.1.1.7, 17.1.3, 17.2.3).  A
\* response carries its request's branch.  CANCEL and the ACK for a non-2xx
\* copy the INVITE's (9.1, 17.1.1.3); the ACK for a 2xx is a new request in
\* the dialog and gets a branch of its own (13.2.2.4, 8.1.1.7).
Branch(t) ==
    CASE t \in {"INV", "ACKF", "CAN", "100", "180", "200C", "481C"}
                \cup InvFinals                         -> "bI"
      [] t = "ACK2"                                    -> "bA"
      [] t \in {"BYE", "200B", "481B"}                 -> "bB"
      [] t \in {"RINV", "RACKF", "200R", "488R", "481R"} -> "bR"
      [] t = "RACK2"                                   -> "bRA"
      [] t \in {"BYEc", "200Bc"}                       -> "bC"

\* The retransmission that recovers a lost `t`: its own sender's timer for
\* a request or a retransmitted final; for an answer that is not resent on
\* its own (17.2.1 provisionals, 17.2.2 finals, an ACK) the timer of the
\* message it answers.
Stream(t) ==
    CASE t \in {"INV", "100", "180"}             -> "INV"
      [] t \in {"CAN", "200C", "481C"}            -> "CAN"
      [] t \in {"BYE", "200B", "481B"}            -> "BYE"
      [] t \in {"BYEc", "200Bc"}                  -> "BYEc"
      [] t \in InvFinals \cup {"ACKF", "ACK2"}    -> "FIN"
      [] t = "RINV"                               -> "RINV"
      [] t \in {"200R", "488R", "481R", "RACK2", "RACKF"} -> "RFIN"

Streams == {"INV", "CAN", "BYE", "BYEc", "FIN", "RINV", "RFIN"}

-----------------------------------------------------------------------------
(* What the RFC lets an observer conclude from a sequence of messages *)

Range(s) == {s[i] : i \in DOMAIN s}

\* Some s[i] = t, and no message of `before` comes earlier.
FirstBefore(s, t, before) ==
    \E i \in DOMAIN s : s[i] = t /\ \A j \in 1..(i - 1) : s[j] \notin before

\* Sequences the RFC forbids.  Each disjunct is a MUST or MUST NOT that an
\* observer on the path can check.
Forbidden(s) ==
    \* F1: one INVITE server transaction sends one final response: a 2xx
    \* ends it (17.2.1), and a non-2xx stops any session the INVITE could
    \* still create (15).
    \/ \E i, j \in DOMAIN s : s[i] \in InvFinals /\ s[j] \in InvFinals
                              /\ s[i] # s[j]
    \* F2: "If no provisional response has been received, the CANCEL
    \* request MUST NOT be sent" (9.1).
    \/ FirstBefore(s, "CAN", {"100", "180"})
    \* F3: the callee "MUST NOT send a BYE on early dialogs" (15).
    \/ FirstBefore(s, "BYEc", {"200I"})
    \* F4: "A UA MUST NOT send a BYE outside of a dialog" (15); only a
    \* 1xx with a To tag or a 2xx creates one (12.1).
    \/ FirstBefore(s, "BYE", {"180", "200I"})
    \* F5: the ACK with a branch of its own acknowledges a 2xx (13.2.2.4).
    \/ FirstBefore(s, "ACK2", {"200I"})
    \* F6: a re-INVITE is sent in an established dialog, never while the
    \* first INVITE transaction is still in progress (14.1).
    \/ FirstBefore(s, "RINV", {"200I"})

\* The final response the callee gave the INVITE, as the observer saw it,
\* or "none".  F1 makes it unique on any sequence that is not Forbidden.
FinalOf(s) ==
    IF \E i \in DOMAIN s : s[i] \in InvFinals
    THEN LET i == CHOOSE i \in DOMAIN s :
                      s[i] \in InvFinals
                      /\ \A j \in 1..(i - 1) : s[j] \notin InvFinals
         IN s[i]
    ELSE "none"

ByeSeen(s) == "BYE" \in Range(s) \/ "BYEc" \in Range(s)

\* The label of a sequence.  `ended` is TRUE once no user agent has
\* anything left to send: every timer the observer could also run has
\* fired.
Label(s, ended) ==
    IF Forbidden(s) THEN "Violation"
    ELSE CASE FinalOf(s) = "200I" ->
                  \* 13.3.1.4: the 2xx establishes the session, whatever
                  \* CANCEL crossed it (9.2, 15); a BYE ends it (15.1).
                  IF ByeSeen(s) THEN "Completed" ELSE "InCall"
           [] FinalOf(s) = "487I" -> "Canceled"     \* 9.2, 15.1.2
           [] FinalOf(s) = "486I" -> "Failed"       \* 21.4
           [] FinalOf(s) = "302I" -> "Redirected"   \* 21.3
           [] OTHER ->
                  IF ended
                  THEN \* 9.1: no final 64*T1 after a CANCEL means the
                       \* INVITE is canceled.  Otherwise timer B fired
                       \* (17.1.1.2), which 8.1.3.1 treats as a 408.
                       IF "CAN" \in Range(s) \/ "BYE" \in Range(s)
                       THEN "Canceled" ELSE "TimedOut"
                  ELSE IF "180" \in Range(s) THEN "Ringing" ELSE "Trying"

FinalLabels == {"Completed", "Canceled", "Failed", "Redirected", "TimedOut",
                "Violation"}
AllLabels == FinalLabels \cup {"Trying", "Ringing", "InCall"}

\* The label after each message of `s`, for the trace export.
Labels(s) == [i \in 1..Len(s) |-> Label(SubSeq(s, 1, i), FALSE)]

-----------------------------------------------------------------------------
VARIABLES
    net,                        \* [Tokens -> Nat], messages in flight
    obs,                        \* what the tap saw, in order
    losses, violation, rogueUsed, finished, endLabel,
    retx,                       \* spurious retransmissions so far
    lost,                       \* streams owed a retransmission by a loss
    \* caller
    ict, cDialog, canSt, rict,
    \* callee
    uasUp, invSrv, sProv, sFinal, sAcked, sCanResp, sByeResp, sDialog,
    reinvSrv, rFinal, rAcked,
    \* the one BYE of the dialog, from either side
    byeBy, byeSt

obsVars    == <<obs, losses, violation, rogueUsed, finished, endLabel>>
retxVars   == <<retx, lost>>
callerVars == <<ict, cDialog, canSt, rict>>
calleeVars == <<uasUp, invSrv, sProv, sFinal, sAcked, sCanResp, sByeResp,
                sDialog, reinvSrv, rFinal, rAcked>>
byeVars    == <<byeBy, byeSt>>
vars       == <<net, obsVars, retxVars, callerVars, calleeVars, byeVars>>

Add(n, S) == [x \in Tokens |-> IF x \in S THEN n[x] + 1 ELSE n[x]]
Send(S)   == net' = Add(net, S)
InFlight  == {t \in Tokens : net[t] > 0}

TypeOK ==
    /\ net \in [Tokens -> 0..(MaxRetx + MaxLoss + 4)]
    /\ obs \in Seq(Tokens)
    /\ losses \in 0..MaxLoss
    /\ violation \in BOOLEAN /\ rogueUsed \in BOOLEAN
    /\ finished \in BOOLEAN /\ endLabel \in AllLabels \cup {"none"}
    /\ retx \in 0..MaxRetx /\ lost \subseteq Streams
    /\ ict \in {"calling", "proceeding", "completed", "terminated"}
    /\ cDialog \in {"none", "early", "confirmed", "ended"}
    /\ canSt \in {"none", "trying", "done"}
    /\ rict \in {"none", "calling", "completed", "terminated"}
    /\ uasUp \in BOOLEAN
    /\ invSrv \in {"none", "proceeding", "completed", "confirmed", "terminated"}
    /\ sProv \in {"none", "100", "180"}
    /\ sFinal \in InvFinals \cup {"none"}
    /\ sAcked \in BOOLEAN
    /\ sCanResp \in {"none", "200C", "481C"}
    /\ sByeResp \in {"none", "200B", "481B"}
    /\ sDialog \in {"none", "early", "confirmed", "ended"}
    /\ reinvSrv \in {"none", "completed", "confirmed", "terminated"}
    /\ rFinal \in {"none", "200R", "488R", "481R"}
    /\ rAcked \in BOOLEAN
    /\ byeBy \in {"none", "caller", "callee"}
    /\ byeSt \in {"none", "trying", "done"}

Init ==
    /\ net = [t \in Tokens |-> IF t = "INV" THEN 1 ELSE 0]  \* 17.1.1.2
    /\ obs = <<>>
    /\ losses = 0 /\ violation = FALSE /\ rogueUsed = FALSE
    /\ finished = FALSE /\ endLabel = "none"
    /\ retx = 0 /\ lost = {}
    /\ ict = "calling" /\ cDialog = "none" /\ canSt = "none" /\ rict = "none"
    /\ uasUp \in BOOLEAN    \* FALSE: the callee never answers anything
    /\ invSrv = "none" /\ sProv = "none" /\ sFinal = "none"
    /\ sAcked = FALSE /\ sCanResp = "none" /\ sByeResp = "none"
    /\ sDialog = "none"
    /\ reinvSrv = "none" /\ rFinal = "none" /\ rAcked = FALSE
    /\ byeBy = "none" /\ byeSt = "none"

-----------------------------------------------------------------------------
(* The tap.  The label after each message is Label of that prefix, a      *)
(* function of obs; it is not kept as a variable, which would only        *)
(* enlarge the state.                                                      *)

Observe(t) == obs' = Append(obs, t)

-----------------------------------------------------------------------------
(* The caller receives `t`; `n` is the network once `t` left it. *)

CallerRecv(t, n) ==
    CASE t \in {"100", "180"} ->
            \* 17.1.1.2: a provisional moves Calling to Proceeding.  A 1xx
            \* with a To tag creates the early dialog (12.1); the 100 a
            \* server transaction sends carries none (17.2.1).
            /\ ict' = IF ict = "calling" THEN "proceeding" ELSE ict
            /\ cDialog' = IF t = "180" /\ cDialog = "none"
                             /\ ict \in {"calling", "proceeding"}
                          THEN "early" ELSE cDialog
            /\ net' = n
            /\ UNCHANGED <<canSt, rict, byeVars>>
      [] t = "200I" ->
            \* 17.1.1.2: a 2xx terminates the client transaction and goes
            \* to the core; 13.2.2.4: the core ACKs every 2xx it receives.
            /\ ict' = IF ict \in {"calling", "proceeding"} THEN "terminated" ELSE ict
            /\ cDialog' = IF cDialog = "ended" THEN "ended" ELSE "confirmed"
            /\ net' = Add(n, {"ACK2"})
            /\ UNCHANGED <<canSt, rict, byeVars>>
      [] t \in {"487I", "486I", "302I"} ->
            \* 17.1.1.2: 300-699 moves to Completed and sends the ACK; a
            \* retransmitted final in Completed is ACKed again.  A non-2xx
            \* ends the early dialog (15).
            /\ ict' = IF ict \in {"calling", "proceeding"} THEN "completed" ELSE ict
            /\ cDialog' = IF cDialog = "early" THEN "ended" ELSE cDialog
            /\ net' = IF ict \in {"calling", "proceeding", "completed"}
                      THEN Add(n, {"ACKF"}) ELSE n
            /\ UNCHANGED <<canSt, rict, byeVars>>
      [] t \in {"200C", "481C"} ->
            \* 17.1.2.2: a final completes the CANCEL client transaction.
            /\ canSt' = IF canSt = "trying" THEN "done" ELSE canSt
            /\ net' = n
            /\ UNCHANGED <<ict, cDialog, rict, byeVars>>
      [] t \in {"200B", "481B"} ->
            /\ byeSt' = IF byeBy = "caller" /\ byeSt = "trying" THEN "done" ELSE byeSt
            /\ net' = n
            /\ UNCHANGED <<callerVars, byeBy>>
      [] t = "200R" ->
            /\ rict' = IF rict = "calling" THEN "terminated" ELSE rict
            /\ net' = Add(n, {"RACK2"})                 \* 13.2.2.4
            /\ UNCHANGED <<ict, cDialog, canSt, byeVars>>
      [] t \in {"488R", "481R"} ->
            /\ rict' = IF rict = "calling" THEN "completed" ELSE rict
            \* 12.2.1.2: a 481 to a request in the dialog ends the dialog.
            /\ cDialog' = IF t = "481R" THEN "ended" ELSE cDialog
            /\ net' = IF rict \in {"calling", "completed"}
                      THEN Add(n, {"RACKF"}) ELSE n      \* 17.1.1.2
            /\ UNCHANGED <<ict, canSt, byeVars>>
      [] t = "BYEc" ->
            \* 15.1.2: the UAS of the BYE answers 2xx and ends the session;
            \* 17.2.2: a retransmitted BYE gets the same answer again.
            /\ cDialog' = "ended"
            /\ net' = Add(n, {"200Bc"})
            /\ UNCHANGED <<ict, canSt, rict, byeVars>>

(* The callee receives `t`. *)

\* An ACK is matched by its branch (17.2.3): the INVITE server transaction
\* takes the one carrying its own branch; any other goes to the core.
CalleeAck(t, n) ==
    IF Branch(t) = Branch("INV")
    THEN \* 17.2.1: an ACK in Completed moves to Confirmed.
         /\ invSrv' = IF invSrv = "completed" THEN "confirmed" ELSE invSrv
         /\ net' = n
         /\ UNCHANGED <<uasUp, sProv, sFinal, sAcked, sCanResp, sByeResp,
                        sDialog, reinvSrv, rFinal, rAcked, byeVars>>
    ELSE \* 13.3.1.4: the ACK for the 2xx stops the core retransmitting it.
         /\ sAcked' = (sAcked \/ sFinal = "200I")
         /\ net' = n
         /\ UNCHANGED <<uasUp, invSrv, sProv, sFinal, sCanResp, sByeResp,
                        sDialog, reinvSrv, rFinal, rAcked, byeVars>>

\* Send the final `f` to the INVITE (17.2.1, 13.3.1.4).
CalleeFinal(f, extra, n) ==
    /\ sFinal' = f
    /\ invSrv' = IF f = "200I" THEN "terminated" ELSE "completed"
    /\ sDialog' = IF f = "200I" THEN "confirmed" ELSE "ended"
    /\ net' = Add(n, {f} \cup extra)

CalleeRecv(t, n) ==
    CASE t = "INV" ->
            CASE invSrv = "none" ->
                    \* 17.2.1: a new server transaction starts in Proceeding
                    \* and sends a 100 unless the TU answers within 200 ms.
                    \E send100 \in BOOLEAN :
                        /\ invSrv' = "proceeding"
                        /\ sProv' = IF send100 THEN "100" ELSE "none"
                        /\ net' = IF send100 THEN Add(n, {"100"}) ELSE n
                        /\ UNCHANGED <<uasUp, sFinal, sAcked, sCanResp,
                                       sByeResp, sDialog, reinvSrv, rFinal,
                                       rAcked, byeVars>>
              [] invSrv = "proceeding" ->
                    \* 17.2.1: resend the latest provisional.
                    /\ net' = IF sProv # "none" THEN Add(n, {sProv}) ELSE n
                    /\ UNCHANGED <<calleeVars, byeVars>>
              [] invSrv = "completed" ->
                    \* 17.2.1: resend the final response.
                    /\ net' = Add(n, {sFinal})
                    /\ UNCHANGED <<calleeVars, byeVars>>
              [] OTHER ->
                    \* Confirmed absorbs it (17.2.1).  After a 2xx the
                    \* transaction is gone and the core is already resending
                    \* the 2xx (13.3.1.4); RFC 3261 names no other response.
                    /\ net' = n
                    /\ UNCHANGED <<calleeVars, byeVars>>
      [] t \in {"ACKF", "ACK2"} -> CalleeAck(t, n)
      [] t = "CAN" ->
            IF sCanResp # "none"
            THEN \* 17.2.2: a retransmitted request gets the same final.
                 /\ net' = Add(n, {sCanResp})
                 /\ UNCHANGED <<calleeVars, byeVars>>
            ELSE CASE invSrv = "proceeding" ->
                         \* 9.2: 200 to the CANCEL, 487 to the INVITE.
                         /\ sCanResp' = "200C"
                         /\ CalleeFinal("487I", {"200C"}, n)
                         /\ UNCHANGED <<uasUp, sProv, sAcked, sByeResp,
                                        reinvSrv, rFinal, rAcked, byeVars>>
                   [] invSrv \in {"completed", "confirmed"} ->
                         \* 9.2: the transaction exists but has its final:
                         \* 200, and no effect on anything else.
                         /\ sCanResp' = "200C"
                         /\ net' = Add(n, {"200C"})
                         /\ UNCHANGED <<uasUp, invSrv, sProv, sFinal, sAcked,
                                        sByeResp, sDialog, reinvSrv, rFinal,
                                        rAcked, byeVars>>
                   [] OTHER ->
                         \* 9.2: no matching transaction: 481.  A 2xx ended
                         \* the INVITE server transaction (17.2.1).
                         /\ sCanResp' = "481C"
                         /\ net' = Add(n, {"481C"})
                         /\ UNCHANGED <<uasUp, invSrv, sProv, sFinal, sAcked,
                                        sByeResp, sDialog, reinvSrv, rFinal,
                                        rAcked, byeVars>>
      [] t = "BYE" ->
            IF sByeResp # "none"
            THEN /\ net' = Add(n, {sByeResp})          \* 17.2.2
                 /\ UNCHANGED <<calleeVars, byeVars>>
            ELSE CASE sDialog = "confirmed" ->
                         \* 15.1.2: end the session, answer 2xx.
                         /\ sByeResp' = "200B"
                         /\ sDialog' = "ended"
                         /\ net' = Add(n, {"200B"})
                         /\ UNCHANGED <<uasUp, invSrv, sProv, sFinal, sAcked,
                                        sCanResp, reinvSrv, rFinal, rAcked, byeVars>>
                   [] sDialog = "early" /\ invSrv = "proceeding" ->
                         \* 15.1.2: answer the BYE and give the pending
                         \* INVITE the RECOMMENDED 487.
                         /\ sByeResp' = "200B"
                         /\ CalleeFinal("487I", {"200B"}, n)
                         /\ UNCHANGED <<uasUp, sProv, sAcked, sCanResp,
                                        reinvSrv, rFinal, rAcked, byeVars>>
                   [] OTHER ->
                         \* 15.1.2: no dialog matches: 481.
                         /\ sByeResp' = "481B"
                         /\ net' = Add(n, {"481B"})
                         /\ UNCHANGED <<uasUp, invSrv, sProv, sFinal, sAcked,
                                        sCanResp, sDialog, reinvSrv, rFinal,
                                        rAcked, byeVars>>
      [] t = "RINV" ->
            IF rFinal # "none"
            THEN /\ net' = IF reinvSrv = "completed" THEN Add(n, {rFinal}) ELSE n
                 /\ UNCHANGED <<calleeVars, byeVars>>
            ELSE \E f \in IF sDialog = "confirmed" THEN {"200R", "488R"}
                          ELSE {"481R"} :
                    \* 14.2 accepts or rejects; 12.2.2 answers 481 once the
                    \* dialog is gone.
                    /\ rFinal' = f
                    /\ reinvSrv' = IF f = "200R" THEN "terminated" ELSE "completed"
                    /\ net' = Add(n, {f})
                    /\ UNCHANGED <<uasUp, invSrv, sProv, sFinal, sAcked,
                                   sCanResp, sByeResp, sDialog, rAcked, byeVars>>
      [] t = "RACKF" ->
            /\ reinvSrv' = IF reinvSrv = "completed" THEN "confirmed" ELSE reinvSrv
            /\ net' = n
            /\ UNCHANGED <<uasUp, invSrv, sProv, sFinal, sAcked, sCanResp,
                           sByeResp, sDialog, rFinal, rAcked, byeVars>>
      [] t = "RACK2" ->
            /\ rAcked' = TRUE
            /\ net' = n
            /\ UNCHANGED <<uasUp, invSrv, sProv, sFinal, sAcked, sCanResp,
                           sByeResp, sDialog, reinvSrv, rFinal, byeVars>>
      [] t = "200Bc" ->
            /\ byeSt' = IF byeBy = "callee" /\ byeSt = "trying" THEN "done" ELSE byeSt
            /\ net' = n
            /\ UNCHANGED <<calleeVars, byeBy>>

-----------------------------------------------------------------------------
(* The network *)

Receive(t, n) ==
    IF t \in CallerTokens
    THEN IF uasUp
         THEN CalleeRecv(t, n) /\ UNCHANGED callerVars
         ELSE net' = n /\ UNCHANGED <<callerVars, calleeVars, byeVars>>
    ELSE CallerRecv(t, n) /\ UNCHANGED calleeVars

Deliver(t) ==
    /\ net[t] > 0
    /\ Observe(t)
    /\ Receive(t, [net EXCEPT ![t] = @ - 1])
    /\ UNCHANGED <<losses, violation, rogueUsed, finished, endLabel, retxVars>>

Lose(t) ==
    /\ net[t] > 0 /\ losses < MaxLoss
    /\ net' = [net EXCEPT ![t] = @ - 1]
    /\ losses' = losses + 1
    /\ lost' = lost \cup {Stream(t)}
    /\ UNCHANGED <<violation, rogueUsed, finished, endLabel, retx,
                   callerVars, calleeVars, byeVars>>

LoseBeforeTap(t) == Lose(t) /\ UNCHANGED obs
LoseAfterTap(t)  == Lose(t) /\ Observe(t)

-----------------------------------------------------------------------------
(* Retransmission timers.  `s` is the stream, `ok` the RFC state in which  *)
(* its timer runs, `t` the message resent.                                 *)

CanRetx(s) == retx < MaxRetx \/ s \in lost

Retransmit(s, ok, t) ==
    /\ ok /\ CanRetx(s)
    /\ IF s \in lost
       THEN lost' = lost \ {s} /\ retx' = retx
       ELSE retx' = retx + 1 /\ lost' = lost
    /\ Send({t})
    /\ UNCHANGED <<obsVars, callerVars, calleeVars, byeVars>>

Retransmissions ==
    \/ Retransmit("INV", ict = "calling", "INV")                 \* timer A
    \/ Retransmit("CAN", canSt = "trying", "CAN")                \* timer E
    \/ Retransmit("BYE", byeBy = "caller" /\ byeSt = "trying", "BYE")
    \/ Retransmit("BYEc", byeBy = "callee" /\ byeSt = "trying", "BYEc")
    \/ Retransmit("RINV", rict = "calling", "RINV")
    \* 17.2.1 timer G for a non-2xx; 13.3.1.4 the core for the 2xx.
    \/ Retransmit("FIN", uasUp /\ sFinal # "none"
                         /\ (invSrv = "completed" \/ (sFinal = "200I" /\ ~sAcked)),
                  sFinal)
    \/ Retransmit("RFIN", uasUp /\ rFinal # "none"
                          /\ (reinvSrv = "completed" \/ (rFinal = "200R" /\ ~rAcked)),
                   rFinal)

-----------------------------------------------------------------------------
(* Caller timers and choices *)

UnchangedCallerStep == UNCHANGED <<obsVars, retxVars, calleeVars>>

CTimerB ==      \* 17.1.1.2: timer B fires in Calling
    \* Timers here end a transaction only when no answer can still come:
    \* network delay and the callee's TU are assumed faster than 64*T1, so
    \* only a callee that never answers lets timer B fire.
    /\ ict = "calling" /\ ~uasUp
    /\ ict' = "terminated"
    /\ net' = net
    /\ UNCHANGED <<cDialog, canSt, rict, byeVars>>
    /\ UnchangedCallerStep

CCancel ==      \* 9.1: only after a provisional, never after a final
    /\ ict = "proceeding" /\ canSt = "none" /\ byeBy = "none"
    /\ canSt' = "trying" /\ Send({"CAN"})
    /\ UNCHANGED <<ict, cDialog, rict, byeVars>>
    /\ UnchangedCallerStep

\* The caller hangs up: a BYE in an early dialog (15: "The caller's UA MAY
\* send a BYE for either confirmed or early dialogs") or a confirmed one.
\* One BYE per behavior, from either side, is a bound of this model.
CBye ==
    /\ byeBy = "none"
    /\ \/ cDialog = "early" /\ ict = "proceeding" /\ canSt = "none"
       \/ cDialog = "confirmed" /\ rict # "calling"
    /\ byeBy' = "caller" /\ byeSt' = "trying"
    /\ cDialog' = "ended"           \* 15.1.1: ended once the BYE is sent
    /\ Send({"BYE"})
    /\ UNCHANGED <<ict, canSt, rict>>
    /\ UnchangedCallerStep

CReInvite ==    \* 14.1: one re-INVITE once the first INVITE is done
    /\ AllowReInvite
    /\ cDialog = "confirmed" /\ ict = "terminated" /\ rict = "none"
    /\ byeBy = "none"
    /\ rict' = "calling" /\ Send({"RINV"})
    /\ UNCHANGED <<ict, cDialog, canSt, byeVars>>
    /\ UnchangedCallerStep

-----------------------------------------------------------------------------
(* Callee timers and choices *)

UnchangedCalleeStep == UNCHANGED <<obsVars, retxVars, callerVars>>

S180 ==         \* the TU rings (17.2.1: any number of provisionals; one here)
    /\ uasUp /\ invSrv = "proceeding" /\ sProv # "180"
    /\ sProv' = "180" /\ sDialog' = "early" /\ Send({"180"})
    /\ UNCHANGED <<uasUp, invSrv, sFinal, sAcked, sCanResp, sByeResp,
                   reinvSrv, rFinal, rAcked, byeVars>>
    /\ UnchangedCalleeStep

SAnswer ==      \* the TU sends a final of its own choosing
    /\ uasUp /\ invSrv = "proceeding"
    /\ \E f \in {"200I", "486I", "302I"} : CalleeFinal(f, {}, net)
    /\ UNCHANGED <<uasUp, sProv, sAcked, sCanResp, sByeResp,
                   reinvSrv, rFinal, rAcked, byeVars>>
    /\ UnchangedCalleeStep

STimerI ==      \* 17.2.1: Confirmed ends after timer I
    /\ invSrv = "confirmed"
    /\ invSrv' = "terminated" /\ net' = net
    /\ UNCHANGED <<uasUp, sProv, sFinal, sAcked, sCanResp, sByeResp,
                   sDialog, reinvSrv, rFinal, rAcked, byeVars>>
    /\ UnchangedCalleeStep

\* 15: the callee hangs up once its 2xx is acknowledged, or once the 2xx
\* retransmissions have run out (13.3.1.4).  "Run out" is 64*T1 after the
\* first 2xx: no copy is still in flight by then, and none will be resent.
\* TLC found the first version of this guard, which lacked the in-flight
\* condition, reordering a BYE ahead of every 2xx.
SBye ==
    /\ uasUp /\ byeBy = "none" /\ sDialog = "confirmed"
    /\ sAcked \/ (net["200I"] = 0 /\ ~CanRetx("FIN"))
    /\ byeBy' = "callee" /\ byeSt' = "trying"
    /\ sDialog' = "ended" /\ Send({"BYEc"})
    /\ UNCHANGED <<uasUp, invSrv, sProv, sFinal, sAcked, sCanResp,
                   sByeResp, reinvSrv, rFinal, rAcked>>
    /\ UnchangedCalleeStep

-----------------------------------------------------------------------------
(* A misbehaving element: one message the RFC forbids appears on the wire.  *)
(* It is observed and reaches no one.                                       *)

RogueTokens == {"200I", "487I", "486I", "CAN", "BYE", "BYEc", "ACK2", "RINV"}

Rogue ==
    /\ AllowRogue /\ ~rogueUsed
    /\ \E t \in RogueTokens :
          /\ ~Forbidden(obs) /\ Forbidden(Append(obs, t))
          /\ Observe(t)
    /\ rogueUsed' = TRUE /\ violation' = TRUE
    /\ UNCHANGED <<net, losses, finished, endLabel, retxVars, callerVars,
                   calleeVars, byeVars>>

-----------------------------------------------------------------------------
AgentNext ==
    \/ \E t \in Tokens : Deliver(t) \/ LoseBeforeTap(t) \/ LoseAfterTap(t)
    \/ Retransmissions
    \/ CTimerB \/ CCancel \/ CBye \/ CReInvite
    \/ S180 \/ SAnswer \/ STimerI \/ SBye

\* No user agent can send or receive anything more.
Finish ==
    /\ ~ENABLED AgentNext
    /\ finished' = TRUE
    /\ endLabel' = Label(obs, TRUE)
    /\ UNCHANGED <<net, obs, losses, violation, rogueUsed, retxVars,
                   callerVars, calleeVars, byeVars>>

Next ==
    /\ ~finished
    /\ \/ AgentNext
       \/ Rogue
       \/ Finish

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Properties *)

CurLabel == IF finished THEN endLabel ELSE Label(obs, FALSE)

\* P1. Every behavior ends in exactly one final label, and a final label,
\* once reached, is never replaced (except by Violation).
EndsInFinalLabel == finished => endLabel \in FinalLabels

FinalLabelStep ==
    (CurLabel \in FinalLabels) => (CurLabel' \in {CurLabel, "Violation"})

FinalLabelStable == [][FinalLabelStep]_vars

\* P2. A 2xx and a CANCEL for the same INVITE, in either order: the 2xx
\* stands (9.2: the CANCEL "has no effect"; 15: "The UAC MAY continue").
RaceAnswered ==
    ("200I" \in Range(obs) /\ "CAN" \in Range(obs) /\ ~Forbidden(obs))
        => CurLabel \in {"InCall", "Completed"}

\* P3. A retransmission (a message the tap has already seen) never changes
\* the label.
Retransmitted == Len(obs') = Len(obs) + 1 /\ obs'[Len(obs')] \in Range(obs)

RetransmissionStep == Retransmitted => (Label(obs', FALSE) = Label(obs, FALSE))

RetransmissionKeepsLabel == [][RetransmissionStep]_vars

\* P4. The ACK for a 2xx is a transaction of its own: no other request
\* carries its branch, delivering it never touches the INVITE server
\* transaction, and it is what stops the 2xx retransmissions (13.2.2.4,
\* 13.3.1.4, 17.2.3).
AckBranchOwn ==
    \A t \in {"ACK2", "RACK2"} :
        \A u \in CallerTokens \ {t} : Branch(u) # Branch(t)

DeliveredAck2 ==
    /\ Len(obs') = Len(obs) + 1 /\ obs'[Len(obs')] = "ACK2"
    /\ losses' = losses /\ rogueUsed' = rogueUsed /\ uasUp

Ack2Step == DeliveredAck2 => (invSrv' = invSrv /\ sAcked')

Ack2IsOwnTransaction == [][Ack2Step]_vars

\* P5. The RFC-forbidden sequences are exactly the ones a misbehaving
\* element produced, and each is labeled Violation and nothing else.
ForbiddenIffRogue == Forbidden(obs) <=> violation
ViolationLabeled == Forbidden(obs) => CurLabel = "Violation"

\* Model hygiene: the end is reached only once every transaction is done.
SettledAtEnd ==
    finished =>
        /\ InFlight = {}
        /\ ict \in {"completed", "terminated"}
        /\ canSt \in {"none", "done"} /\ byeSt \in {"none", "done"}
        /\ rict \in {"none", "completed", "terminated"}
        /\ cDialog \in {"none", "ended"}
        /\ (uasUp => sDialog \in {"none", "ended"})

-----------------------------------------------------------------------------
(* Sanity canaries.  Each MUST be violated: a model in which one holds      *)
(* cannot reach the behavior it names.                                      *)

NothingEverHappens == Len(obs) = 0
NeverInCall      == CurLabel # "InCall"
NeverCompleted   == CurLabel # "Completed"
NeverCanceled    == CurLabel # "Canceled"
NeverFailed      == CurLabel # "Failed"
NeverRedirected  == CurLabel # "Redirected"
NeverTimedOut    == CurLabel # "TimedOut"
NeverViolation   == CurLabel # "Violation"
NeverRace        == ~("200I" \in Range(obs) /\ "CAN" \in Range(obs))
NeverEnds        == ~finished
=============================================================================
