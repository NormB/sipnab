// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! A hold is not a loss.
//!
//! The capture is a call through Asterisk, built from its main branch, that
//! passes RTP on without touching it. Each phone wrote down what it sent and
//! heard: nothing was lost. Until 0.6.11 sipnab reported 38.5 % loss on both
//! legs, because the PBX keeps the sender's sequence numbers and did not pass
//! on the 502 packets of the hold.

use std::error::Error;
use std::process::Command;

/// Every stream of the call is without loss, `--problems` does not list the
/// call, and the packets of the hold are told as what they are.
#[test]
fn a_hold_through_a_pbx_is_not_counted_as_loss() -> Result<(), Box<dyn Error>> {
    let capture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/call-lab/05-hold-and-resume.pcap.gz"
    );
    let sipnab = |args: &[&str]| -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
        let out = Command::new(env!("CARGO_BIN_EXE_sipnab"))
            .args(["-N", "--no-config", "--json-dialogs", "-I", capture])
            .args(args)
            .output()?;
        String::from_utf8(out.stdout)?
            .lines()
            .map(|line| Ok(serde_json::from_str(line)?))
            .collect()
    };
    let calls = sipnab(&[])?;
    assert_eq!(calls.len(), 2, "the two legs: {calls:#?}");
    let streams: Vec<_> = calls
        .iter()
        .flat_map(|call| call["streams"].as_array().into_iter().flatten())
        .collect();
    assert_eq!(streams.len(), 5, "two each way, and the tone of the hold");
    for stream in streams {
        assert_eq!(stream["loss_pct"], 0.0, "nothing was lost: {stream:#}");
    }
    let told: Vec<_> = calls
        .iter()
        .flat_map(|call| call["streams"].as_array().into_iter().flatten())
        .filter_map(|stream| stream.get("not_forwarded"))
        .collect();
    assert_eq!(told.len(), 2, "once on each leg: {told:#?}");
    for hold in told {
        assert_eq!(hold["packets"], 502, "{hold:#}");
        let seconds = hold["pauses"][0]["seconds"].as_f64().ok_or("seconds")?;
        assert!((10.0..10.2).contains(&seconds), "{hold:#}");
    }
    let problems = sipnab(&["--problems"])?;
    assert!(problems.is_empty(), "nothing was wrong: {problems:#?}");
    Ok(())
}
