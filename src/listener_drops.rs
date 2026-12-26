// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The connections a listener of this process closed on its own account.
//!
//! A listener closes a connection past its cap, one that does not send its
//! request in time, and one that does not take its answer in time. None of
//! them reaches a handler, so no request log and no status code tells of
//! them. They are counted here, by listener and by reason, and read by the
//! scrape (`sipnab_listener_connections_dropped_total`) and the run's closing
//! lines.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::output::prometheus::ListenerDrops;

/// A listener of this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Listener {
    /// The REST API.
    #[cfg(feature = "api")]
    Api = 0,
    /// MCP over HTTP.
    #[cfg(feature = "mcp-http")]
    Mcp = 1,
    /// The fleet center.
    #[cfg(feature = "api")]
    Fleet = 2,
    /// The metrics endpoint.
    #[cfg(feature = "metrics")]
    Metrics = 3,
}

/// The label of each [`Listener`], by its number.
const LISTENERS: [&str; 4] = ["api", "mcp", "fleet", "metrics"];

impl Listener {
    /// The listener's name in log lines about its TLS.
    #[cfg(feature = "api")]
    pub(crate) fn tls_surface(self) -> &'static str {
        match self {
            #[cfg(feature = "mcp-http")]
            Self::Mcp => "MCP TLS",
            #[cfg(feature = "metrics")]
            Self::Metrics => "metrics TLS",
            Self::Api | Self::Fleet => "API TLS",
        }
    }
}

/// Why a listener closed a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    /// The listener was at its cap of connections or of TLS handshakes.
    Full = 0,
    /// The TLS handshake or the first request did not arrive in time.
    Slow = 1,
    /// The client took nothing of what was sent to it for too long.
    Stalled = 2,
}

/// The label of each [`Reason`], by its number.
const REASONS: [&str; 3] = ["full", "slow", "stalled"];

/// The counts of this process, by listener and reason.
static DROPS: [[AtomicU64; REASONS.len()]; LISTENERS.len()] =
    [const { [const { AtomicU64::new(0) }; REASONS.len()] }; LISTENERS.len()];

/// Count one connection `listener` closed for `reason`.
pub(crate) fn note(listener: Listener, reason: Reason) {
    DROPS[listener as usize][reason as usize].fetch_add(1, Ordering::Relaxed);
}

/// Every count above zero.
pub(crate) fn rows() -> Vec<ListenerDrops> {
    let mut rows = Vec::new();
    for (&listener, counts) in LISTENERS.iter().zip(&DROPS) {
        for (&reason, count) in REASONS.iter().zip(counts) {
            let count = count.load(Ordering::Relaxed);
            if count > 0 {
                rows.push(ListenerDrops {
                    listener,
                    reason,
                    count,
                });
            }
        }
    }
    rows
}
