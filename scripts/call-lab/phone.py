#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors
"""A SIP phone that does what its script says, and sends RTP as its SDP allows.

Usage: phone.py --ip A --sip PORT --rtp PORT [options] STEP...

Steps of a caller:  call:URI  wait:SECONDS  hold  resume  refer:URI  bye  cancel
Steps of a callee:  answer    wait:SECONDS  hold  resume  bye
A callee that reaches the end of its steps goes on until the other side ends.
Each phone writes what it did and what it heard as JSON to --log: the truth
the verdict is compared with.
"""
import argparse, json, random, re, socket, struct, threading, time

TONE = bytes(0xD5 ^ (0x20 if (i // 10) % 2 else 0x00) for i in range(160))


class Phone:
    def __init__(self, o):
        self.o, self.stop = o, False
        self.sip = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sip.bind((o.ip, o.sip))
        self.sip.settimeout(0.1)
        self.media = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.media.bind((o.ip, o.rtp))
        self.media.settimeout(0.02)
        self.tag = "%08x" % random.getrandbits(32)
        self.call_id, self.remote_tag, self.peer, self.target = None, "", None, None
        self.routes, self.cseq, self.version = [], 1, 1
        self.direction = "sendrecv"     # what this phone asks for
        self.remote = None              # (ip, port, direction) of the other side
        self.muted = False              # the made fault: it should send and does not
        self.answered = self.ended = None
        self.invite = self.invite_from = None
        self.final, self.early = None, False
        self.log = {"sent": [], "heard": [], "events": []}
        self.branch = None
        self.acked = threading.Event()

    def event(self, what):
        self.log["events"].append([round(time.time(), 3), what])

    # ── SDP ──────────────────────────────────────────────────────────
    def sdp(self, direction=None):
        self.version += 1
        d = direction or self.direction
        ip, port = self.o.sdp_ip or self.o.ip, self.o.rtp
        extra = ""
        if self.o.ice:
            extra = ("a=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\n"
                     "a=ice-options:trickle\r\n")
            ip, port = "0.0.0.0", 9
        return ("v=0\r\no=phone 1 %d IN IP4 %s\r\ns=-\r\nc=IN IP4 %s\r\nt=0 0\r\n"
                "m=audio %d RTP/AVP 0 13\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:13 CN/8000\r\n"
                "a=ptime:20\r\n%sa=%s\r\n" % (self.version, self.o.ip, ip, port, extra, d))

    def read_sdp(self, body):
        if "m=audio" not in body:
            return None
        ip = re.search(r"^c=IN IP4 (\S+)", body, re.M)[1]
        port = int(re.search(r"^m=audio (\d+)", body, re.M)[1])
        d = re.search(r"^a=(sendrecv|sendonly|recvonly|inactive)\s*$", body, re.M)
        d = d[1] if d else "sendrecv"
        old = self.remote
        self.remote = (ip, port, d)
        if ip == "0.0.0.0" and "ice-ufrag" in body:
            self.remote = (None, None, d) if not (old and old[0]) else (old[0], old[1], d)
        return d

    def answer_direction(self, offered):
        return {"sendonly": "recvonly", "inactive": "inactive", "recvonly": "sendonly"}.get(
            offered, self.direction)

    # ── SIP ──────────────────────────────────────────────────────────
    def send(self, text, to):
        self.sip.sendto(text.encode(), to)

    def request(self, method, body="", headers="", cseq=None, branch=None):
        o = self.o
        self.branch = branch or "z9hG4bK%08x" % random.getrandbits(32)
        me = "<sip:%s@%s>;tag=%s" % (o.user, o.ip, self.tag)
        you = "<%s>%s" % (self.uri, ";tag=" + self.remote_tag if self.remote_tag else "")
        routes = "".join("Route: %s\r\n" % r for r in self.routes)
        ctype = "Content-Type: application/sdp\r\n" if body else ""
        text = ("%s %s SIP/2.0\r\nVia: SIP/2.0/UDP %s:%d;branch=%s;rport\r\nMax-Forwards: 70\r\n"
                "%sFrom: %s\r\nTo: %s\r\nCall-ID: %s\r\nCSeq: %d %s\r\n"
                "Contact: <sip:%s@%s:%d>\r\n%s%sContent-Length: %d\r\n\r\n%s" % (
                    method, self.target, o.ip, o.sip, self.branch, routes, me, you, self.call_id,
                    cseq or self.cseq, method, o.user, o.ip, o.sip, headers, ctype, len(body), body))
        self.send(text, self.peer)

    def respond(self, req, code, reason, body="", to=None, contact=True):
        keep = [l for l in req.split("\r\n\r\n")[0].split("\r\n")[1:]
                if re.match(r"(via|from|call-id|cseq|record-route):", l, re.I)]
        you = re.search(r"^To: (.*)$", req, re.M | re.I)[1].strip()
        if "tag=" not in you and code > 100:
            you += ";tag=" + self.tag
        ctype = "Content-Type: application/sdp\r\n" if body else ""
        self.send("SIP/2.0 %d %s\r\n%s\r\nTo: %s\r\nContact: <sip:%s@%s:%d>\r\n%sContent-Length: %d\r\n\r\n%s"
                  % (code, reason, "\r\n".join(keep), you, self.o.user, self.o.ip, self.o.sip,
                     ctype, len(body), body), to)

    def learn_dialog(self, msg, caller):
        tag = re.search(r"^%s:.*;tag=([^;\s>]+)" % ("To" if caller else "From"), msg, re.M | re.I)
        if tag:
            self.remote_tag = tag[1]
        c = re.search(r"^Contact:\s*<([^>]+)>", msg, re.M | re.I)
        if c:
            self.target = c[1]
        rr = re.findall(r"^Record-Route:\s*(.*?)\s*$", msg, re.M | re.I)
        rr = [p.strip() for r in rr for p in r.split(",")]
        if rr:
            self.routes = rr[::-1] if caller else rr

    def listen(self):
        while not self.stop:
            try:
                data, frm = self.sip.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            msg = data.decode(errors="replace")
            if msg.startswith("SIP/2.0"):
                self.on_response(msg)
            elif msg.strip():
                self.on_request(msg, frm)

    def on_response(self, msg):
        code = int(msg.split()[1])
        number, method = re.search(r"^CSeq:\s*(\d+) (\w+)", msg, re.M | re.I).groups()
        body = msg.split("\r\n\r\n", 1)[1]
        if method != "INVITE":
            return
        if code < 200:
            if body and not self.answered:
                self.read_sdp(body)
                self.early = True
            return
        if code >= 300:
            save = self.target
            self.ack(int(number), msg, same_branch=True)
            self.target = save
            self.final = code
            self.event("refused %d" % code)
            if not self.answered:
                self.ended = time.time()
            return
        self.learn_dialog(msg, True)
        if getattr(self, "seen_200", None) == number:
            self.ack(int(number), msg)
            return
        self.seen_200 = number
        answer = ""
        if body:
            d = self.read_sdp(body)
            if self.late:
                answer, self.late = self.sdp(self.answer_direction(d)), False
        self.ack(int(number), msg, answer)
        if not self.answered:
            self.answered = time.time()
            self.event("answered")
        self.final = code

    def ack(self, number, msg, body="", same_branch=False):
        old = self.branch
        tag = re.search(r"^To:.*;tag=([^;\s>]+)", msg, re.M | re.I)
        if tag:
            self.remote_tag = tag[1]
        self.request("ACK", body, cseq=number, branch=old if same_branch else None)
        self.branch = old

    def on_request(self, msg, frm):
        method = msg.split()[0]
        body = msg.split("\r\n\r\n", 1)[1]
        if method == "INVITE":
            tagged = re.search(r"^To:.*;tag=", msg, re.M | re.I)
            if tagged:
                if body:
                    d = self.read_sdp(body)
                    self.respond(msg, 200, "OK", self.sdp(self.answer_direction(d)), frm)
                else:
                    self.respond(msg, 200, "OK", self.sdp(), frm)
                self.event("re-INVITE answered")
            elif self.invite is None:
                self.call_id = re.search(r"^Call-ID:\s*(\S+)", msg, re.M | re.I)[1]
                self.uri = re.search(r"^From:.*<([^>]+)>", msg, re.M | re.I)[1]
                self.peer, self.invite, self.invite_from = frm, msg, frm
                self.learn_dialog(msg, False)
                self.late = not body
                if body:
                    self.read_sdp(body)
                self.respond(msg, 100, "Trying", to=frm)
        elif method == "ACK":
            if body:
                self.read_sdp(body)
            self.acked.set()
        elif method == "CANCEL":
            self.respond(msg, 200, "OK", to=frm)
            if self.invite and not self.answered:
                self.respond(self.invite, 487, "Request Terminated", to=self.invite_from)
                self.event("canceled")
                self.ended = time.time()
        elif method == "BYE":
            self.respond(msg, 200, "OK", to=frm)
            self.event("BYE received")
            self.ended = time.time()
        else:
            self.respond(msg, 200, "OK", to=frm)

    # ── RTP ──────────────────────────────────────────────────────────
    def may_send(self):
        if self.ended or self.muted or not self.remote or not self.remote[0] or not self.remote[1]:
            return False
        if self.remote[0] == "0.0.0.0" or self.remote[2] in ("sendonly", "inactive"):
            return False
        if self.direction not in ("sendrecv", "sendonly"):
            return False
        return bool(self.answered) or self.o.early

    def talk(self):
        seq, stamp, ssrc = random.getrandbits(15), random.getrandbits(31), random.getrandbits(32)
        due, n, quiet = time.time(), 0, False
        while not self.stop:
            due += 0.02
            stamp = (stamp + 160) & 0xFFFFFFFF
            limit = self.o.stop_after
            over = limit and self.answered and time.time() - self.answered > limit
            if over and not quiet:
                self.event("stopped sending")
                quiet = True
            if self.may_send() and not over:
                n += 1
                if self.o.cn:
                    if n % 50 == 1:
                        self.out(13, seq, stamp, ssrc, b"\x40")
                        seq = (seq + 1) & 0xFFFF
                else:
                    self.out(0, seq, stamp, ssrc, TONE)
                    seq = (seq + 1) & 0xFFFF
            time.sleep(max(0, due - time.time()))

    def out(self, pt, seq, stamp, ssrc, payload):
        try:
            self.media.sendto(struct.pack("!BBHII", 0x80, pt, seq, stamp, ssrc) + payload,
                              (self.remote[0], self.remote[1]))
            self.span("sent")
        except OSError as e:
            self.event("send: %s" % e)

    def hear(self):
        while not self.stop:
            try:
                data, frm = self.media.recvfrom(2048)
            except (socket.timeout, ConnectionError):
                continue
            except OSError:
                return
            if len(data) >= 12:
                self.span("heard")
                # An ICE or symmetric peer: answer where the audio comes from.
                if self.o.latch or (self.remote and self.remote[0] is None):
                    self.remote = (frm[0], frm[1], self.remote[2] if self.remote else "sendrecv")

    def span(self, what):
        now, spans = time.time(), self.log[what]
        if spans and now - spans[-1][1] < 2.0:
            spans[-1][1], spans[-1][2] = now, spans[-1][2] + 1
        else:
            spans.append([now, now, 1])

    # ── the script ───────────────────────────────────────────────────
    def reinvite(self, direction):
        self.direction, self.final = direction, None
        self.cseq += 1
        self.late = False
        self.request("INVITE", self.sdp())
        end = time.time() + 5
        while self.final is None and time.time() < end:
            time.sleep(0.02)
        self.event("re-INVITE %s: %s" % (direction, self.final))

    def until(self, test, seconds):
        end = time.time() + seconds
        while not test() and not self.ended and time.time() < end:
            time.sleep(0.02)
        return test()

    def run(self):
        for f in (self.listen, self.talk, self.hear):
            threading.Thread(target=f, daemon=True).start()
        for step in self.o.step:
            if self.ended and not step.startswith("call"):
                break
            name, _, arg = step.partition(":")
            if name == "call":
                self.uri = self.target = arg
                host = re.search(r"@([0-9.]+)(?::(\d+))?", arg)
                self.peer = (host[1], int(host[2] or 5060))
                self.call_id = self.o.call_id or "%016x@lab" % random.getrandbits(64)
                self.late = self.o.late
                self.request("INVITE", "" if self.late else self.sdp())
                self.event("INVITE")
                if self.o.no_answer_wait:
                    continue
                self.until(lambda: self.answered, 30)
            elif name == "answer":
                self.until(lambda: self.invite, 60)
                if not self.invite:
                    break
                if self.o.early:
                    self.respond(self.invite, 183, "Session Progress", self.sdp(), self.peer)
                else:
                    self.respond(self.invite, 180, "Ringing", to=self.peer)
                self.until(lambda: False, self.o.ring)
                if self.ended:
                    break
                self.respond(self.invite, 200, "OK", self.sdp(), self.peer)
                self.answered = time.time()
                self.event("answered")
                self.until(self.acked.is_set, 5)
            elif name == "wait":
                self.until(lambda: False, float(arg))
            elif name == "hold":
                self.reinvite("sendonly")
            elif name == "resume":
                self.reinvite("sendrecv")
            elif name == "mute":
                self.muted = True
                self.event("muted: should send and does not")
            elif name == "refer":
                self.cseq += 1
                self.request("REFER", headers="Refer-To: <%s>\r\nReferred-By: <sip:%s@%s>\r\n"
                             % (arg, self.o.user, self.o.ip))
                self.event("REFER")
            elif name == "bye":
                self.cseq += 1
                self.request("BYE")
                self.event("BYE sent")
                self.ended = time.time()
            elif name == "cancel":
                branch = self.branch
                self.request("CANCEL", branch=branch)
                self.event("CANCEL")
                self.until(lambda: self.ended, 3)
        if "answer" in self.o.step:
            self.until(lambda: False, 120)
        time.sleep(0.5)
        self.stop = True
        time.sleep(0.1)
        if self.o.log:
            self.log["call_id"], self.log["rtp"] = self.call_id, [self.o.ip, self.o.rtp]
            json.dump(self.log, open(self.o.log, "w"), indent=1)


p = argparse.ArgumentParser()
p.add_argument("--ip", required=True)
p.add_argument("--sip", type=int, default=5060)
p.add_argument("--rtp", type=int, default=7000)
p.add_argument("--user", default="phone")
p.add_argument("--sdp-ip")
p.add_argument("--call-id")
p.add_argument("--log")
p.add_argument("--ring", type=float, default=1.0)
p.add_argument("--stop-after", type=float, help="stop sending this long after the answer")
p.add_argument("--direction", help="what this phone asks for in its SDP")
for flag in ("ice", "late", "early", "cn", "latch", "no-answer-wait"):
    p.add_argument("--" + flag, action="store_true")
p.add_argument("step", nargs="+")
o = p.parse_args()
phone = Phone(o)
if o.direction:
    phone.direction = o.direction
phone.run()
