// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! `--save-calls FILE`: the packets of the chosen calls, signaling and audio,
//! and no other packet; and the notice of a run that expects that of `-O`.
//!
//! The file is judged by its bytes: each captured frame is unique, so a frame
//! is in the file when its bytes are.
#![cfg(feature = "native")]

use std::path::Path;

type TestError = Box<dyn std::error::Error>;

#[path = "support/pcap_build.rs"]
mod pcap_build;
#[path = "support/run.rs"]
mod run_support;

use pcap_build::{tcp_frame, udp_frame, write_pcap};

const A: [u8; 4] = [10, 0, 0, 1];
const B: [u8; 4] = [10, 0, 0, 2];

/// One RTP packet of 20 ms.
fn rtp(payload_type: u8, seq: u16, ssrc: u32, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x80, payload_type];
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(&(u32::from(seq) * 160).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

/// An RTCP sender report of `ssrc` with no reception report.
fn sender_report(ssrc: u32) -> Vec<u8> {
    let mut packet = vec![0x80, 200, 0, 6];
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend_from_slice(&[0; 20]);
    packet
}

/// The SIP messages of a call from `user`, whose audio runs between port
/// `port` of A and `port + 1000` of B: INVITE, 200, ACK, then BYE and its 200.
fn messages(user: &str, port: u16) -> [String; 5] {
    let sdp = |ip: &str, port: u16| {
        format!(
            "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
             m=audio {port} RTP/AVP 0 97\r\na=rtpmap:0 PCMU/8000\r\n\
             a=rtpmap:97 telephone-event/8000\r\n"
        )
    };
    let (offer, answer) = (sdp("10.0.0.1", port), sdp("10.0.0.2", port + 1000));
    let head = format!(
        "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK{user}\r\nMax-Forwards: 70\r\n\
         From: <sip:{user}@10.0.0.1>;tag=f{user}\r\nCall-ID: {user}@save.example\r\n"
    );
    let with_sdp = |sdp: &str| {
        format!(
            "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
            sdp.len()
        )
    };
    let to = "To: <sip:b@10.0.0.2>";
    [
        format!(
            "INVITE sip:b@10.0.0.2 SIP/2.0\r\n{head}{to}\r\nCSeq: 1 INVITE\r\n\
             Contact: <sip:{user}@10.0.0.1>\r\n{}",
            with_sdp(&offer)
        ),
        format!(
            "SIP/2.0 200 OK\r\n{head}{to};tag=t{user}\r\nCSeq: 1 INVITE\r\n\
             Contact: <sip:b@10.0.0.2>\r\n{}",
            with_sdp(&answer)
        ),
        format!(
            "ACK sip:b@10.0.0.2 SIP/2.0\r\n{head}{to};tag=t{user}\r\nCSeq: 1 ACK\r\n\
             Content-Length: 0\r\n\r\n"
        ),
        format!(
            "BYE sip:b@10.0.0.2 SIP/2.0\r\n{head}{to};tag=t{user}\r\nCSeq: 2 BYE\r\n\
             Content-Length: 0\r\n\r\n"
        ),
        format!(
            "SIP/2.0 200 OK\r\n{head}{to};tag=t{user}\r\nCSeq: 2 BYE\r\n\
             Content-Length: 0\r\n\r\n"
        ),
    ]
}

/// Packets each direction of a call sends as audio.
const AUDIO: u16 = 20;
/// Telephone-event packets of a call, all from the caller.
const EVENTS: u16 = 3;

/// The media of such a call: audio both ways, one digit, and one sender
/// report each way, `(from A, to B)`.
fn media(port: u16, ssrc: u32) -> Vec<Vec<u8>> {
    let (a, b) = (port, port + 1000);
    let mut frames = Vec::new();
    for seq in 0..AUDIO {
        frames.push(udp_frame(A, B, a, b, &rtp(0, seq, ssrc, &[0xd5; 160])));
        frames.push(udp_frame(B, A, b, a, &rtp(0, seq, ssrc + 1, &[0x55; 160])));
    }
    for n in 0..EVENTS {
        let [high, low] = (160 * (n + 1)).to_be_bytes();
        let digit = rtp(97, AUDIO + n, ssrc, &[5, 0x0a, high, low]);
        frames.push(udp_frame(A, B, a, b, &digit));
    }
    frames.push(udp_frame(A, B, a + 1, b + 1, &sender_report(ssrc)));
    frames.push(udp_frame(B, A, b + 1, a + 1, &sender_report(ssrc + 1)));
    frames
}

/// One whole call over UDP.
fn call(user: &str, port: u16, ssrc: u32) -> Vec<Vec<u8>> {
    let sip = messages(user, port);
    let frame = |n: usize| {
        // Requests from A, answers from B.
        let (src, dst) = if n == 1 || n == 4 { (B, A) } else { (A, B) };
        udp_frame(src, dst, 5060, 5060, sip[n].as_bytes())
    };
    let mut frames = vec![frame(0), frame(1), frame(2)];
    frames.extend(media(port, ssrc));
    frames.extend([frame(3), frame(4)]);
    frames
}

/// `a` and `b`, one frame of each in turn.
fn interleaved(a: &[Vec<u8>], b: &[Vec<u8>]) -> Vec<Vec<u8>> {
    a.iter()
        .zip(b)
        .flat_map(|(a, b)| [a.clone(), b.clone()])
        .collect()
}

fn holds(file: &[u8], frame: &[u8]) -> bool {
    file.windows(frame.len()).any(|w| w == frame)
}

fn run(args: &[&str]) -> Result<(String, String, Option<i32>), TestError> {
    Ok(run_support::run(args, Some("warn"))?)
}

fn text(path: &Path) -> Result<&str, TestError> {
    Ok(path.to_str().ok_or("the path is UTF-8")?)
}

/// Two calls between the same two hosts at the same time, and a stream no
/// call claims: the file holds every packet of the chosen call and none of
/// the others', and the run says what it wrote and what it could not place.
#[test]
fn save_calls_writes_the_chosen_call_whole_and_nothing_else() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let (input, out) = (dir.path().join("in.pcap"), dir.path().join("out.pcapng"));
    let (anna, bert) = (call("anna", 20000, 0x1111), call("bert", 22000, 0x2222));
    let orphan: Vec<Vec<u8>> = (0..40)
        .map(|seq| udp_frame(A, B, 40000, 41000, &rtp(0, seq, 0x9999, &[0x7f; 160])))
        .collect();
    let mut frames = interleaved(&anna, &bert);
    frames.extend(orphan.iter().cloned());
    write_pcap(&input, &frames)?;

    let (_, stderr, code) = run(&[
        "-N",
        "--no-cli-print",
        "-I",
        text(&input)?,
        "--filter",
        "from.user == 'anna'",
        "--save-calls",
        text(&out)?,
    ])?;
    assert_eq!(code, Some(0), "{stderr}");
    let file = std::fs::read(&out)?;
    for (n, frame) in anna.iter().enumerate() {
        assert!(
            holds(&file, frame),
            "frame {n} of the chosen call is missing"
        );
    }
    for frame in bert.iter().chain(&orphan) {
        assert!(
            !holds(&file, frame),
            "a packet of another call is in the file"
        );
    }
    let rtp = 2 * AUDIO + EVENTS;
    let summary = format!(
        "5 SIP message(s), {rtp} RTP packet(s) ({EVENTS} telephone-event), 2 RTCP packet(s)"
    );
    assert!(stderr.contains("Saved 1 call(s) to"), "{stderr}");
    assert!(stderr.contains(&summary), "{stderr}");
    assert!(stderr.contains("1 RTP stream(s) with"), "{stderr}");
    assert!(stderr.contains("belong to no call"), "{stderr}");

    // sipnab reads the call back as it was, audio included.
    let report = ["-N", "--json-dialogs", "-I"];
    let (saved, _, _) = run(&[&report[..], &[text(&out)?]].concat())?;
    let saved: Vec<serde_json::Value> = saved
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert_eq!(saved.len(), 1, "one call: {saved:?}");
    assert_eq!(saved[0]["call_id"], "anna@save.example", "{saved:?}");
    Ok(())
}

/// A message in two TCP segments is no frame of its own: it is written as one
/// UDP packet, whole, and the summary says how many were.
#[test]
fn save_calls_rebuilds_a_message_that_was_no_single_udp_packet() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let (input, out) = (dir.path().join("in.pcap"), dir.path().join("out.pcapng"));
    let sip = messages("tina", 24000);
    let invite = sip[0].as_bytes();
    let (head, body) = invite.split_at(invite.len() / 2);
    let next = 1 + u32::try_from(head.len())?;
    let after = next + u32::try_from(body.len())?;
    let frames = vec![
        tcp_frame(A, B, 40001, 5060, 0, 0x02, b""),
        tcp_frame(A, B, 40001, 5060, 1, 0x10, head),
        tcp_frame(A, B, 40001, 5060, next, 0x18, body),
        tcp_frame(B, A, 5060, 40001, 1, 0x18, sip[1].as_bytes()),
        tcp_frame(A, B, 40001, 5060, after, 0x18, sip[2].as_bytes()),
    ];
    write_pcap(&input, &frames)?;
    let (_, stderr, code) = run(&[
        "--no-cli-print",
        "-I",
        text(&input)?,
        "--save-calls",
        text(&out)?,
    ])?;
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stderr.contains("3 message(s) rebuilt as UDP packets"),
        "{stderr}"
    );
    let file = std::fs::read(&out)?;
    for message in &sip[..3] {
        assert!(holds(&file, message.as_bytes()), "{message} is not whole");
    }
    assert!(holds(&file, b"rebuilt by sipnab"), "the interface says so");
    Ok(())
}

/// A UDP packet can hold a second message behind the first. Only the chosen
/// call's one is written then. Line ends and zero bytes behind a message are
/// no content, so such a packet is copied as it was.
#[test]
fn save_calls_leaves_out_what_follows_a_message_in_its_packet() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let (input, out) = (dir.path().join("in.pcap"), dir.path().join("out.pcapng"));
    let (anna, bert) = (messages("anna", 20000), messages("bert", 22000));
    let both = format!("{}{}", anna[0], bert[0]);
    let padded = format!("{}\r\n\0", anna[2]);
    let padded = udp_frame(A, B, 5060, 5060, padded.as_bytes());
    let frames = vec![
        udp_frame(A, B, 5060, 5060, both.as_bytes()),
        udp_frame(B, A, 5060, 5060, anna[1].as_bytes()),
        padded.clone(),
    ];
    write_pcap(&input, &frames)?;
    let (_, stderr, code) = run(&[
        "--no-cli-print",
        "-I",
        text(&input)?,
        "--filter",
        "from.user == 'anna'",
        "--save-calls",
        text(&out)?,
    ])?;
    assert_eq!(code, Some(0), "{stderr}");
    let file = std::fs::read(&out)?;
    assert!(holds(&file, anna[0].as_bytes()), "the chosen INVITE");
    assert!(!holds(&file, b"bert"), "the message of the other call");
    assert!(holds(&file, &padded), "the padded packet as it was");
    assert!(
        stderr.contains("3 SIP message(s)") && stderr.contains("; 1 message(s) rebuilt"),
        "{stderr}"
    );
    Ok(())
}

/// Two calls use the same sockets one after the other. A report of the second
/// that still names the first's stream has figures of both, so it stays out of
/// a file with one of them, and the run says so.
#[test]
fn save_calls_leaves_out_a_report_on_two_calls() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let (input, out) = (dir.path().join("in.pcap"), dir.path().join("out.pcapng"));
    let mut frames = call("anna", 20000, 0x1111);
    let own_reports = frames[frames.len() - 4..frames.len() - 2].to_vec();
    let mut report = sender_report(0x2222);
    // One report block, on the first call's stream.
    report[0] = 0x81;
    report[3] = 12;
    report.extend_from_slice(&0x1111u32.to_be_bytes());
    report.extend_from_slice(&[0; 20]);
    let report = udp_frame(A, B, 20001, 21001, &report);
    let mut second = call("bert", 20000, 0x2222);
    second.insert(second.len() - 2, report.clone());
    frames.extend(second);
    write_pcap(&input, &frames)?;
    let (_, stderr, code) = run(&[
        "--no-cli-print",
        "-I",
        text(&input)?,
        "--filter",
        "from.user == 'anna'",
        "--save-calls",
        text(&out)?,
    ])?;
    assert_eq!(code, Some(0), "{stderr}");
    let file = std::fs::read(&out)?;
    for own in &own_reports {
        assert!(holds(&file, own), "a report on the chosen call alone");
    }
    assert!(!holds(&file, &report), "the report on both calls");
    assert!(
        stderr.contains("1 RTCP packet(s) also report on a stream"),
        "{stderr}"
    );
    Ok(())
}

/// A choice no call meets writes no file and fails the run, so a script does
/// not go on to send an empty capture.
#[test]
fn save_calls_with_no_call_chosen_writes_nothing_and_exits_1() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let (input, out) = (dir.path().join("in.pcap"), dir.path().join("out.pcapng"));
    write_pcap(&input, &call("anna", 20000, 0x1111))?;
    let (_, stderr, code) = run(&[
        "--no-cli-print",
        "-I",
        text(&input)?,
        "--filter",
        "from.user == 'nobody'",
        "--save-calls",
        text(&out)?,
    ])?;
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("no call was chosen"), "{stderr}");
    assert!(!out.exists(), "no file for no call");
    Ok(())
}

/// What `--save-calls` cannot do is refused before the capture is read.
#[test]
fn save_calls_refuses_what_it_cannot_do() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let (input, out) = (dir.path().join("in.pcap"), dir.path().join("out.pcapng"));
    write_pcap(&input, &call("anna", 20000, 0x1111))?;
    let (input, out) = (text(&input)?, text(&out)?);
    for (args, why) in [
        (&["--save-calls", out][..], "needs -I <FILE>"),
        (
            &["-I", input, "--from", "anna", "--save-calls", out][..],
            "Choose the calls with --filter",
        ),
        (
            &["-I", input, "-O", out, "--save-calls", out][..],
            "name the same file",
        ),
        (&["-I", input, "--save-calls", input][..], "--save-calls"),
    ] {
        let (_, stderr, code) = run(args)?;
        assert_eq!(code, Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains(why), "{args:?}: {stderr}");
    }
    Ok(())
}

/// `-O` beside a choice of calls writes every packet, and says so, with `-q`
/// too, because the file may go to somebody else; without a choice there is
/// nothing to say.
#[test]
fn an_output_file_beside_a_choice_of_calls_says_it_holds_every_packet() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let (input, out) = (dir.path().join("in.pcap"), dir.path().join("out.pcap"));
    write_pcap(&input, &call("anna", 20000, 0x1111))?;
    let plain = [
        "-N",
        "--no-cli-print",
        "-I",
        text(&input)?,
        "-O",
        text(&out)?,
    ];
    for (choice, named) in [
        (&["--problems"][..], "--problems"),
        (&["--filter", "from.user == 'anna'"][..], "--filter"),
        (&["--from", "anna"][..], "--from"),
        (&["--problems", "-q"][..], "--problems"),
        (&[][..], ""),
    ] {
        let (_, stderr, code) = run(&[&plain[..], choice].concat())?;
        assert_eq!(code, Some(0), "{stderr}");
        let said = stderr.contains("-O writes every packet of the capture");
        assert_eq!(said, !choice.is_empty(), "{choice:?}: {stderr}");
        assert!(!said || stderr.contains(named), "{choice:?}: {stderr}");
    }
    Ok(())
}
