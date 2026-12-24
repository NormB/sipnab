// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors
//! When a listener may serve plain HTTP.
//!
//! One rule for every listener that answers HTTP: the REST API with its web
//! console, MCP over HTTP, the metrics endpoint and the fleet center. A
//! listener without a certificate does not start, on this machine too: while
//! sipnab is down, any local program can take its port and answer in its
//! place, and a container network or an SSH tunnel can make another machine
//! look like this one.
//!
//! Two options allow plain HTTP, each with the listener's prefix and a
//! warning at each start: `--plain-http` on a loopback address, and
//! `--insecure-plain-http-on-network` on any address.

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
    /// What an answer carries, beside the token of its request.
    data: &'static str,
    /// The flag that allows plain HTTP on a loopback address.
    on_loopback: &'static str,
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
                data: "call data",
                on_loopback: "--api-plain-http",
                on_network: "--api-insecure-plain-http-on-network",
            },
            Self::Mcp => Words {
                name: "MCP HTTP",
                address: "--mcp-bind",
                pair: crate::cli::MCP_TLS_FLAGS,
                data: "call data",
                on_loopback: "--mcp-plain-http",
                on_network: "--mcp-insecure-plain-http-on-network",
            },
            Self::Metrics => Words {
                name: "metrics server",
                address: "--metrics",
                pair: crate::cli::METRICS_TLS_FLAGS,
                data: "counts",
                on_loopback: "--metrics-plain-http",
                on_network: "--metrics-insecure-plain-http-on-network",
            },
            Self::FleetCenter => Words {
                name: "fleet center",
                address: "--listen",
                pair: ("--tls-cert", "--tls-key"),
                data: "call data",
                on_loopback: "--plain-http",
                on_network: "--insecure-plain-http-on-network",
            },
        }
    }
}

/// The plain HTTP one listener was allowed to serve. Default: none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlainHttp {
    /// `--plain-http`: on a loopback address.
    pub on_loopback: bool,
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
    /// The refusal names both ways out with the commands to type: a
    /// certificate, or the option that allows plain HTTP.
    #[must_use]
    pub fn refusal(self, listener: HttpListener, bind: SocketAddr, tls: bool) -> Option<String> {
        let loopback = crate::net::is_loopback(bind.ip());
        if tls || self.on_network || (self.on_loopback && loopback) {
            return None;
        }
        let Words {
            name,
            address,
            pair: (first, second),
            data,
            on_loopback,
            on_network,
        } = listener.words();
        let https = format!("{address} {bind} {first} tls/cert.pem {second} tls/key.pem");
        let refusal = if loopback {
            format!(
                "{name} refuses to start: {address} {bind} has no certificate, and plain HTTP is \
                 off by default, on this machine too: while sipnab is down, any local program can \
                 take the port and answer in its place. \
                 To serve HTTPS, make a certificate once with: sipnab cert create --dir tls; \
                 then use: {https}. \
                 To serve plain HTTP on this machine, use: {address} {bind} {on_loopback}"
            )
        } else {
            format!(
                "{name} refuses to start: {address} {bind} is not a loopback address and has no \
                 certificate, so tokens and {data} would cross the network in plain HTTP. \
                 To serve HTTPS, make a certificate once with: sipnab cert create --dir tls \
                 --name NAME (the host name or address that clients use); then use: {https}. \
                 To serve plain HTTP behind a TLS proxy, as in a container, use: \
                 {address} {bind} {on_network}"
            )
        };
        Some(refusal + for_cnsa2())
    }

    /// Refuse `listener` as [`Self::refusal`] does, or warn when it is about
    /// to serve plain HTTP. Called once, when the listener starts.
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
        let Words {
            name,
            data,
            on_loopback,
            on_network,
            ..
        } = listener.words();
        let option = if self.on_network {
            on_network
        } else {
            on_loopback
        };
        if tls {
            if self.on_loopback || self.on_network {
                tracing::warn!(
                    "{name} serves HTTPS on {bind}; {option} has no effect beside a certificate"
                );
            }
            return Ok(());
        }
        if crate::net::is_loopback(bind.ip()) {
            tracing::warn!(
                "{name} serves plain HTTP on {bind} ({option}). While sipnab is down, any \
                 local program can take this port and read the tokens clients send"
            );
        } else {
            tracing::warn!(
                "INSECURE: {name} serves plain HTTP on {bind} ({option}). Anyone on the \
                 network path can read the tokens and the {data}. Let only the TLS proxy \
                 in front reach this port"
            );
        }
        Ok(())
    }
}

/// What the refusal adds under `--tls-profile cnsa2`, whose certificates
/// `sipnab cert create` does not make.
fn for_cnsa2() -> &'static str {
    #[cfg(any(feature = "api", feature = "metrics"))]
    if crate::tls_files::active_rules().profile == crate::config::TlsProfile::Cnsa2 {
        return ". --tls-profile cnsa2 does not take a certificate of sipnab cert create: give it \
                one with an ML-DSA-87 key from your own CA";
    }
    ""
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

    /// Without a certificate a listener needs an option on every address, and
    /// `--plain-http` counts on loopback only.
    #[test]
    fn plain_http_needs_the_option_of_its_address() -> Result<(), TestError> {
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
                let refused = |on_loopback, on_network, tls| {
                    PlainHttp {
                        on_loopback,
                        on_network,
                    }
                    .check(listener, addr, tls)
                    .is_err()
                };
                assert!(refused(false, false, false), "{listener:?} {bind}");
                assert_eq!(
                    refused(true, false, false),
                    !loopback,
                    "{listener:?} {bind}"
                );
                assert!(
                    !refused(false, true, false),
                    "{listener:?} {bind} on network"
                );
                assert!(!refused(false, false, true), "{listener:?} {bind} with TLS");
            }
        }
        Ok(())
    }

    /// An option for plain HTTP beside a certificate is no error, and the log
    /// says that it does nothing; plain HTTP names the option in force.
    #[test]
    fn the_log_names_the_option_that_was_given() -> Result<(), TestError> {
        let addr: SocketAddr = "127.0.0.1:8080".parse()?;
        for (on_loopback, on_network, option) in [
            (true, false, Some("--api-plain-http")),
            (false, true, Some("--api-insecure-plain-http-on-network")),
            (false, false, None),
        ] {
            let plain = PlainHttp {
                on_loopback,
                on_network,
            };
            for tls in [true, false] {
                let said = crate::test_utils::capture_logs(tracing::Level::WARN, || {
                    let _ = plain.check(HttpListener::RestApi, addr, tls);
                });
                match option {
                    Some(option) => {
                        assert!(said.contains(option), "tls {tls}: {said}");
                        assert_eq!(said.contains("has no effect"), tls, "{said}");
                    }
                    None => assert_eq!(said, "", "tls {tls}"),
                }
            }
        }
        Ok(())
    }

    /// The refusal holds both commands, each with the address the operator
    /// typed.
    #[test]
    fn the_refusal_names_both_ways_out() -> Result<(), TestError> {
        for bind in ["0.0.0.0:9000", "127.0.0.1:9000"] {
            let addr: SocketAddr = bind.parse()?;
            for (listener, address, prefix) in [
                (HttpListener::RestApi, "--api", "--api-"),
                (HttpListener::Mcp, "--mcp-bind", "--mcp-"),
                (HttpListener::Metrics, "--metrics", "--metrics-"),
                (HttpListener::FleetCenter, "--listen", "--"),
            ] {
                let refusal = PlainHttp::default()
                    .refusal(listener, addr, false)
                    .ok_or("plain HTTP was accepted")?;
                let option = if addr.ip().is_loopback() {
                    "plain-http"
                } else {
                    "insecure-plain-http-on-network"
                };
                for command in [
                    "sipnab cert create --dir tls".to_string(),
                    format!(
                        "{address} {bind} {prefix}tls-cert tls/cert.pem {prefix}tls-key \
                         tls/key.pem"
                    ),
                    format!("{address} {bind} {prefix}{option}"),
                ] {
                    assert!(refusal.contains(&command), "missing {command:?}: {refusal}");
                }
            }
        }
        Ok(())
    }
}
