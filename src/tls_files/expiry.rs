// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! When the certificates of this run's TLS listeners expire.
//!
//! [`serving`] keeps the dates of what a listener serves, both of two
//! certificates, and warns of one near its end. The accept loop of each
//! listener then calls [`check`], which warns once a day. The scrape has the
//! seconds that are left ([`left`]).

use std::path::{Path, PathBuf};

use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use parking_lot::Mutex;
use rustls::pki_types::CertificateDer;

use crate::output::prometheus::TlsCertificateExpiry;

/// How long before a certificate expires the warnings begin.
const WARN_BEFORE: TimeDelta = TimeDelta::days(14);

/// How often a listener that waits for connections calls [`check`]: often
/// enough that the first warning of a day comes early in it.
#[cfg(any(feature = "hep", feature = "api"))]
pub(crate) const LOOK_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

/// One certificate a listener serves.
#[derive(Debug)]
struct Served {
    /// What a message calls it, before the name of its file.
    which: &'static str,
    /// Its validity period.
    from: DateTime<Utc>,
    /// The last moment of it.
    until: DateTime<Utc>,
    /// The day of the last warning.
    warned_on: Option<NaiveDate>,
}

/// What one listener serves.
#[derive(Debug)]
struct Listener {
    /// The listener, as the log names it (`"API TLS"`).
    surface: String,
    /// The certificate file.
    file: PathBuf,
    /// One certificate, or two.
    certificates: Vec<Served>,
}

/// The TLS listeners of this run.
static LISTENERS: Mutex<Vec<Listener>> = Mutex::new(Vec::new());

impl Listener {
    /// `leaves` as `surface` serves them from `file`. One with a date that
    /// does not parse is left out: rustls reads it next, and refuses it.
    fn new(surface: &str, file: &Path, leaves: &[(&'static str, &CertificateDer<'_>)]) -> Self {
        let at = |secs: u64| DateTime::from_timestamp(i64::try_from(secs).ok()?, 0);
        Self {
            surface: surface.to_owned(),
            file: file.to_owned(),
            certificates: leaves
                .iter()
                .filter_map(|&(which, leaf)| {
                    let (from, until) = super::certificate_validity(leaf).ok()?;
                    Some(Served {
                        which,
                        from: at(from)?,
                        until: at(until)?,
                        warned_on: None,
                    })
                })
                .collect(),
        }
    }

    /// The warnings due at `now`: one a day for each certificate that has
    /// expired, is not valid yet, or expires within [`WARN_BEFORE`]. Clients
    /// refuse it outside its validity period, and their message names
    /// neither the file nor this host.
    fn warnings(&mut self, now: DateTime<Utc>) -> Vec<String> {
        let (surface, file) = (&self.surface, self.file.display());
        self.certificates
            .iter_mut()
            .filter_map(|one| {
                let when = if now < one.from {
                    format!("is not valid before {}", one.from)
                } else if one.until < now {
                    format!("expired at {}", one.until)
                } else if one.until - now <= WARN_BEFORE {
                    format!("expires at {}", one.until)
                } else {
                    return None;
                };
                let today = Some(now.date_naive());
                if one.warned_on == today {
                    return None;
                }
                one.warned_on = today;
                Some(format!(
                    "{surface}: {} {file} {when}, and clients refuse it outside its validity \
                     period. Renew it and restart sipnab",
                    one.which
                ))
            })
            .collect()
    }

    /// The seconds from `now` until the first certificate expires, negative
    /// once it has.
    fn seconds_left(&self, now: DateTime<Utc>) -> Option<i64> {
        let first = self.certificates.iter().map(|one| one.until).min()?;
        Some((first - now).num_seconds())
    }
}

/// Keeps the dates of the certificates `surface` is about to serve from
/// `file`, in place of any it served before.
///
/// # Side effects
///
/// Logs the warnings due now.
pub(super) fn serving(surface: &str, file: &Path, leaves: &[(&'static str, &CertificateDer<'_>)]) {
    let mut listener = Listener::new(surface, file, leaves);
    for line in listener.warnings(Utc::now()) {
        tracing::warn!("{line}");
    }
    let mut all = LISTENERS.lock();
    all.retain(|other| other.surface != surface);
    all.push(listener);
}

/// Warns of the certificates of `surface` that are near their end at `now`,
/// once a day each.
pub(crate) fn check(surface: &str, now: DateTime<Utc>) {
    let due: Vec<String> = LISTENERS
        .lock()
        .iter_mut()
        .filter(|listener| listener.surface == surface)
        .flat_map(|listener| listener.warnings(now))
        .collect();
    for line in due {
        tracing::warn!("{line}");
    }
}

/// The seconds each listener has at `now` until its first certificate
/// expires, for the scrape.
pub(crate) fn left(now: DateTime<Utc>) -> Vec<TlsCertificateExpiry> {
    LISTENERS
        .lock()
        .iter()
        .filter_map(|listener| {
            Some(TlsCertificateExpiry {
                listener: listener.surface.trim_end_matches(" TLS").to_lowercase(),
                seconds: listener.seconds_left(now)?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::capture_logs;

    type TestError = Box<dyn std::error::Error>;

    /// A certificate valid from 2027 to the first day of `until`.
    fn certificate(until: i32) -> Result<CertificateDer<'static>, TestError> {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])?;
        params.not_before = rcgen::date_time_ymd(2027, 1, 1);
        params.not_after = rcgen::date_time_ymd(until, 1, 1);
        Ok(params.self_signed(&rcgen::KeyPair::generate()?)?.into())
    }

    /// A moment in RFC 3339.
    fn at(text: &str) -> Result<DateTime<Utc>, TestError> {
        Ok(text.parse()?)
    }

    /// A certificate that has expired, is not valid yet or expires within 14
    /// days is warned of once a day, and no other is.
    #[test]
    fn a_certificate_near_its_end_is_warned_of_once_a_day() -> Result<(), TestError> {
        let leaf = certificate(2028)?;
        let file = Path::new("tls/cert.pem");
        let mut listener = Listener::new("API TLS", file, &[("the certificate", &leaf)]);
        for (now, said) in [
            (
                "2026-12-31T23:59:59Z",
                Some("is not valid before 2027-01-01"),
            ),
            ("2027-01-01T00:00:00Z", None),
            ("2027-12-17T23:59:59Z", None),
            ("2027-12-18T00:00:00Z", Some("expires at 2028-01-01")),
            ("2027-12-18T23:59:59Z", None),
            ("2027-12-19T00:00:00Z", Some("expires at 2028-01-01")),
            ("2028-01-01T00:00:00Z", Some("expires at 2028-01-01")),
            ("2028-01-01T00:00:01Z", None),
            ("2028-01-02T00:00:00Z", Some("expired at 2028-01-01")),
        ] {
            let got = listener.warnings(at(now)?);
            assert_eq!(got.len(), usize::from(said.is_some()), "{now}: {got:?}");
            if let (Some(line), Some(said)) = (got.first(), said) {
                assert!(
                    line.starts_with("API TLS: the certificate tls/cert.pem ")
                        && line.contains(said),
                    "{now}: {line}"
                );
            }
        }
        Ok(())
    }

    /// Of two certificates each has its own daily warning, and the scrape
    /// counts down to the one that expires first, past zero.
    #[test]
    fn two_certificates_are_both_watched_while_the_listener_runs() -> Result<(), TestError> {
        let (first, second) = (certificate(2090)?, certificate(2091)?);
        for leaves in [[&first, &second], [&second, &first]] {
            let [a, b] = leaves;
            let file = Path::new("tls/cert.pem");
            serving("two TLS", file, &[("the one in", a), ("the other in", b)]);
            let said = |now| capture_logs(tracing::Level::WARN, || check("two TLS", now));
            let day = at("2089-12-31T00:00:00Z")?;
            assert_eq!(said(day).lines().count(), 1, "the first alone");
            assert_eq!(said(day), "", "once that day");
            let day = at("2090-12-31T00:00:00Z")?;
            let both = said(day);
            assert!(
                both.contains("the one in tls/cert.pem")
                    && both.contains("the other in tls/cert.pem"),
                "{both}"
            );
            let of = |now| {
                left(now)
                    .into_iter()
                    .filter(|one| one.listener == "two")
                    .map(|one| one.seconds)
                    .collect::<Vec<_>>()
            };
            assert_eq!(of(at("2089-12-31T00:00:00Z")?), [86_400], "a day is left");
            assert_eq!(of(at("2090-01-01T00:00:05Z")?), [-5], "it has expired");
        }
        Ok(())
    }
}
