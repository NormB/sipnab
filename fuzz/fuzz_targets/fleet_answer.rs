// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Fuzz what the fleet commands read from members and from disk besides
//! records: a member's HTTP answer to `GET /v1/inventory` (status line,
//! headers, a body by length or chunked) that `sipnab fleet inventory`
//! reads, the `Retry-After` of a center's answer that a member waits by,
//! and the hosts file (`--hosts`). Any input must be read or refused
//! cleanly, never panic.
#![no_main]
use libfuzzer_sys::fuzz_target;

use chrono::{DateTime, Utc};
use sipnab::app::fleet::{parse_hosts, read_inventory};
use sipnab::app::https_client::retry_after;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            let _ = read_inventory(&mut std::io::Cursor::new(rest));
        }
        1 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                let now = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap_or_default();
                let _ = retry_after(text, now);
            }
        }
        _ => {
            if let Ok(text) = std::str::from_utf8(rest) {
                let _ = parse_hosts(text);
            }
        }
    }
});
