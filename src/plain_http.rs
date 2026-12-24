// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors
//! When a listener may serve plain HTTP.
//!
//! One rule for every listener that answers HTTP: the REST API with its web
//! console, MCP over HTTP, the metrics endpoint and the fleet center. On an
//! address that is not loopback, a listener without a certificate does not
//! start, because tokens and call data would cross the network in clear text.
//! `--insecure-plain-http-on-network` (with the listener's prefix) allows it
//! for a TLS proxy in front, as in a container, and logs a warning at each
//! start.

use std::net::SocketAddr;

/// A listener that answers HTTP, for what the messages call it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HttpListener {
    /// The REST API and the web console (`--api`).
    #[default]
    RestApi,
    /// MCP over HTTP (`--mcp-transport http`).
    Mcp,
    /// The metrics endpoint (`--metrics`).
    Metrics,
    /// `sipnab fleet serve`.
    FleetCenter,
}

/// What an operator types and reads for one [`HttpListener`].
struct Words {
    /// Its name at the start of a message.
    name: &'static str,
    /// The flag that takes its address.
    address: &'static str,
    /// The flags of its HTTPS pair. Neutral names, because CodeQL's
    /// cleartext-logging query reads a value named for a key as that key.
    pair: (&'static str, &'static str),
    /// The flag that allows plain HTTP on any address.
    on_network: &'static str,
}

impl HttpListener {
    /// The flags and the name of this listener.
    const fn words(self) -> Words {
        match self {
            Self::RestApi => Words {
                name: "REST API",
                address: "--api",
                pair: crate::cli::API_TLS_FLAGS,
                on_network: "--api-insecure-plain-http-on-network",
            },
            Self::Mcp => Words {
                name: "MCP HTTP",
                address: "--mcp-bind",
                pair: crate::cli::MCP_TLS_FLAGS,
                on_network: "--mcp-insecure-plain-http-on-network",
            },
            Self::Metrics => Words {
                name: "metrics server",
                address: "--metrics",
                pair: crate::cli::METRICS_TLS_FLAGS,
                on_network: "--metrics-insecure-plain-http-on-network",
            },
            Self::FleetCenter => Words {
                name: "fleet center",
                address: "--listen",
                pair: ("--tls-cert", "--tls-key"),
                on_network: "--insecure-plain-http-on-network",
            },
        }
    }
}

/// The plain HTTP one listener was allowed to serve. Default: none beyond
/// loopback.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlainHttp {
    /// `--insecure-plain-http-on-network`: on any address.
    pub on_network: bool,
}

/// [`PlainHttp`] of each listener one run can start, resolved by
/// [`crate::cli::Cli::plain_http`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlainHttpListeners {
    /// The REST API's.
    pub api: PlainHttp,
    /// MCP over HTTP's.
    pub mcp: PlainHttp,
    /// The metrics endpoint's.
    pub metrics: PlainHttp,
}

impl PlainHttp {
    /// Why `listener` may not start on `bind`, or `None` when it may.
    ///
    /// The refusal names both ways out with the flags to type: a certificate,
    /// or the option that allows plain HTTP.
    #[must_use]
    pub fn refusal(self, listener: HttpListener, bind: SocketAddr, tls: bool) -> Option<String> {
        if tls || self.on_network || is_loopback(bind) {
            return None;
        }
        let Words {
            name,
            address,
            pair: (first, second),
            on_network,
        } = listener.words();
        Some(format!(
            "{name} refuses to start: {address} {bind} is not a loopback address and has no \
             certificate, so tokens and call data would cross the network in plain HTTP. \
             To serve HTTPS, use: {address} {bind} {first} cert.pem {second} key.pem. \
             To serve plain HTTP behind a TLS proxy, as in a container, use: \
             {address} {bind} {on_network}"
        ))
    }

    /// Refuse `listener` as [`Self::refusal`] does, or warn when it is about
    /// to serve plain HTTP off loopback. Called once, when the listener
    /// starts.
    ///
    /// # Errors
    ///
    /// The refusal.
    ///
    /// # Side effects
    ///
    /// Logs the warning.
    pub fn check(self, listener: HttpListener, bind: SocketAddr, tls: bool) -> Result<(), String> {
        if let Some(refusal) = self.refusal(listener, bind, tls) {
            return Err(refusal);
        }
        if !tls && !is_loopback(bind) {
            let Words {
                name, on_network, ..
            } = listener.words();
            tracing::warn!(
                "INSECURE: {name} serves plain HTTP on {bind} ({on_network}). Anyone on the \
                 network path can read the tokens and the call data. Let only the TLS proxy \
                 in front reach this port"
            );
        }
        Ok(())
    }
}

/// Whether `bind` is loopback: `127.0.0.0/8`, `::1`, or an IPv4 loopback
/// address written as IPv6 (`::ffff:127.0.0.1`).
fn is_loopback(bind: SocketAddr) -> bool {
    bind.ip().to_canonical().is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestError = Box<dyn std::error::Error + Send + Sync>;

    const LISTENERS: [HttpListener; 4] = [
        HttpListener::RestApi,
        HttpListener::Mcp,
        HttpListener::Metrics,
        HttpListener::FleetCenter,
    ];

    /// Off loopback a listener needs a certificate or the option; on
    /// loopback it needs neither.
    #[test]
    fn plain_http_off_loopback_needs_the_option() -> Result<(), TestError> {
        for (bind, loopback) in [
            ("127.0.0.1:8080", true),
            ("127.0.0.2:8080", true),
            ("[::1]:8080", true),
            ("[::ffff:127.0.0.1]:8080", true),
            ("120.0.0.1:8080", false),
            ("10.0.0.1:8080", false),
            ("0.0.0.0:8080", false),
            ("[::]:8080", false),
            ("[::ffff:10.0.0.1]:8080", false),
        ] {
            let addr: SocketAddr = bind.parse()?;
            for listener in LISTENERS {
                let refused =
                    |on_network, tls| PlainHttp { on_network }.check(listener, addr, tls).is_err();
                assert_eq!(refused(false, false), !loopback, "{listener:?} {bind}");
                assert!(!refused(true, false), "{listener:?} {bind} with the option");
                assert!(!refused(false, true), "{listener:?} {bind} with TLS");
            }
        }
        Ok(())
    }

    /// The refusal holds both commands, each with the address the operator
    /// typed.
    #[test]
    fn the_refusal_names_both_ways_out() -> Result<(), TestError> {
        let bind: SocketAddr = "0.0.0.0:9000".parse()?;
        for (listener, commands) in [
            (
                HttpListener::RestApi,
                [
                    "--api 0.0.0.0:9000 --api-tls-cert cert.pem --api-tls-key key.pem",
                    "--api 0.0.0.0:9000 --api-insecure-plain-http-on-network",
                ],
            ),
            (
                HttpListener::Mcp,
                [
                    "--mcp-bind 0.0.0.0:9000 --mcp-tls-cert cert.pem --mcp-tls-key key.pem",
                    "--mcp-bind 0.0.0.0:9000 --mcp-insecure-plain-http-on-network",
                ],
            ),
            (
                HttpListener::Metrics,
                [
                    "--metrics 0.0.0.0:9000 --metrics-tls-cert cert.pem --metrics-tls-key key.pem",
                    "--metrics 0.0.0.0:9000 --metrics-insecure-plain-http-on-network",
                ],
            ),
            (
                HttpListener::FleetCenter,
                [
                    "--listen 0.0.0.0:9000 --tls-cert cert.pem --tls-key key.pem",
                    "--listen 0.0.0.0:9000 --insecure-plain-http-on-network",
                ],
            ),
        ] {
            let refusal = PlainHttp::default()
                .refusal(listener, bind, false)
                .ok_or("plain HTTP off loopback was accepted")?;
            for command in commands {
                assert!(refusal.contains(command), "missing {command:?}: {refusal}");
            }
        }
        Ok(())
    }
}
