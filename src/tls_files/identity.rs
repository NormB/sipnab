// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! The certificate a sipnab HTTPS client presents to a server that asks for
//! one: a fleet center with `--tls-client-auth required`, or a vCon store
//! behind mutual TLS.
//!
//! The certificate and its key are files, held to the rules of every other
//! certificate and secret file, and read again when they are renewed: each
//! handshake asks [`Identity`] for the pair, and it looks whether either file
//! changed. A renewal writes two files, so a pair that does not go together
//! is a renewal under way: the pair in use stays until the files do.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use rustls::AlertDescription;
use rustls::sign::CertifiedKey;

use super::TlsRules;
use crate::secret_files::FileStamp;

/// How long before a certificate expires its client starts to warn, once a
/// day.
const WARN_BEFORE: chrono::TimeDelta = chrono::TimeDelta::days(7);

/// The two settings that name a client's certificate and its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CertNames {
    /// The certificate's (`--vcon-forward-client-cert`).
    pub cert: &'static str,
    /// The key's (`--vcon-forward-client-key`).
    pub key: &'static str,
}

/// The files one client's settings name, before they are read.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CertFiles<'a> {
    /// The PEM certificate chain, the client's own certificate first.
    pub cert: Option<&'a Path>,
    /// The PEM private key of the first certificate.
    pub key: Option<&'a Path>,
    /// The settings that name them.
    pub names: CertNames,
}

/// A client's certificate and key, as they are in use.
pub(crate) struct Identity {
    /// The certificate file.
    cert: PathBuf,
    /// The key file.
    key: PathBuf,
    /// The settings that named them.
    names: CertNames,
    /// The TLS rules the pair must meet.
    rules: TlsRules,
    /// What is in use, and what was said about it.
    state: parking_lot::Mutex<State>,
}

/// What changes in an [`Identity`].
struct State {
    /// The pair in use.
    pair: Arc<CertifiedKey>,
    /// `notBefore` and `notAfter` of the certificate in use.
    validity: (DateTime<Utc>, DateTime<Utc>),
    /// Both files as they were when `pair` was read.
    stamps: Option<(FileStamp, FileStamp)>,
    /// How many times a new pair was taken into use.
    renewals: u64,
    /// Why the changed files were last not taken into use: logged once.
    refused: Option<String>,
    /// The day (UTC) the expiry warning was last logged.
    warned_on: Option<chrono::NaiveDate>,
    /// The last server asked for signatures the key cannot make, so it was
    /// sent no certificate.
    unusable: bool,
}

impl std::fmt::Debug for Identity {
    /// The files alone: the key is never shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("cert", &self.cert)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// Both files' stamps now; `None` while either cannot be read.
fn stamps(cert: &Path, key: &Path) -> Option<(FileStamp, FileStamp)> {
    Some((FileStamp::of(cert)?, FileStamp::of(key)?))
}

/// `at`, as a message shows it.
fn shown(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

impl Identity {
    /// The certificate and key `files` names, read as the run's other secret
    /// files are; `None` when it names neither.
    ///
    /// # Errors
    ///
    /// Only one of the two is named, a file cannot be read, holds no
    /// certificate or key, the key file is one other users can read, the two
    /// do not go together, or `rules` do not allow them. The message
    /// names the setting and the file.
    ///
    /// A certificate that has expired is no error: it is warned about, and
    /// the server's refusal says it again. A run must not stop capturing
    /// because a certificate ran out.
    pub(crate) fn load(
        rules: impl Into<TlsRules>,
        files: CertFiles<'_>,
    ) -> Result<Option<Self>, String> {
        let rules = rules.into();
        let CertFiles { cert, key, names } = files;
        let (cert, key) = match (cert, key) {
            (None, None) => return Ok(None),
            (Some(cert), Some(key)) => (cert, key),
            (Some(_), None) => {
                return Err(format!(
                    "{} needs {}: the certificate's private key",
                    names.cert, names.key
                ));
            }
            (None, Some(_)) => {
                return Err(format!(
                    "{} needs {}: the certificate the key belongs to",
                    names.key, names.cert
                ));
            }
        };
        let stamps = stamps(cert, key);
        let (pair, validity) = certified(
            rules,
            (cert, crate::secret_files::read(cert)),
            (key, crate::secret_files::read_private(key)),
            names,
        )?;
        Ok(Some(Self {
            cert: cert.to_path_buf(),
            key: key.to_path_buf(),
            names,
            rules,
            state: parking_lot::Mutex::new(State {
                pair: Arc::new(pair),
                validity,
                stamps,
                renewals: 0,
                refused: None,
                warned_on: None,
                unusable: false,
            }),
        }))
    }

    /// Take renewed files into use, and warn of a certificate about to
    /// expire. Returns how many times a new pair was taken into use: a
    /// connection opened under a smaller number was opened with an old
    /// certificate.
    pub(crate) fn refresh(&self, now: DateTime<Utc>) -> u64 {
        let mut state = self.state.lock();
        if let Some(line) = self.reread(&mut state) {
            match &state.refused {
                Some(_) => tracing::warn!("{line}"),
                None => tracing::info!("{line}"),
            }
        }
        if let Some(line) = self.expiry_warning(&mut state, now) {
            tracing::warn!("{line}");
        }
        state.renewals
    }

    /// Read both files again when either changed since the pair was read,
    /// and use the new pair from then on. Files that are refused leave the
    /// pair in use, and the reason is said once. Returns the line to log.
    fn reread(&self, state: &mut State) -> Option<String> {
        // Taken before the files are read: a write after this changes them
        // again, and the next look reads that one.
        let Some(stamps) = stamps(&self.cert, &self.key) else {
            let e = [&self.cert, &self.key].into_iter().find_map(|file| {
                let e = std::fs::metadata(file).err()?;
                Some(format!("'{}': {e}", file.display()))
            })?;
            return self.not_taken(state, "cannot be looked at", e);
        };
        if state.stamps == Some(stamps) {
            state.refused = None;
            return None;
        }
        let read = certified(
            self.rules,
            (&self.cert, std::fs::read(&self.cert)),
            (&self.key, crate::secret_files::read_private_now(&self.key)),
            self.names,
        );
        match read {
            Ok((pair, validity)) => {
                state.stamps = Some(stamps);
                state.refused = None;
                if pair.cert == state.pair.cert {
                    return None;
                }
                state.pair = Arc::new(pair);
                state.validity = validity;
                state.warned_on = None;
                state.renewals += 1;
                Some(format!(
                    "the client certificate {} changed; it is used from now on (valid until {})",
                    self.named(),
                    shown(validity.1)
                ))
            }
            Err(why) => self.not_taken(state, "changed but was not taken into use", why),
        }
    }

    /// The line for a pair this look did not take, for `why`; `None` when the
    /// last look said the same.
    fn not_taken(&self, state: &mut State, what: &str, why: String) -> Option<String> {
        if state.refused.as_deref() == Some(why.as_str()) {
            return None;
        }
        let user = crate::privilege::dropped_to().map_or_else(String::new, |user| {
            format!(
                "; this run reads it as user '{user}' now, so give that user both files \
                 (the key with mode 0600)"
            )
        });
        let line = format!(
            "the client certificate {} or its key {what}: {why}{user}; the certificate read \
             before stays in use",
            self.named()
        );
        state.refused = Some(why);
        Some(line)
    }

    /// The day's warning when the certificate in use is not valid at `now`
    /// or expires within [`WARN_BEFORE`]; `None` when it was given that day.
    fn expiry_warning(&self, state: &mut State, now: DateTime<Utc>) -> Option<String> {
        let (from, until) = state.validity;
        let when = if now < from {
            format!("is not valid before {}", shown(from))
        } else if until < now {
            format!("expired at {}", shown(until))
        } else if until - now <= WARN_BEFORE {
            format!("expires at {}", shown(until))
        } else {
            return None;
        };
        let today = now.date_naive();
        if state.warned_on == Some(today) {
            return None;
        }
        state.warned_on = Some(today);
        Some(format!(
            "the client certificate {} {when}; a server that requires one refuses it outside \
             its validity period. Renew both files: they are read again without a restart when the user \
             this run is can read them",
            self.named()
        ))
    }

    /// The certificate file, behind the setting that names it.
    fn named(&self) -> String {
        format!("{} '{}'", self.names.cert, self.cert.display())
    }

    /// Why a server that answered this client's certificate with `alert`
    /// refused it, and what to do; `None` for an alert that is not about a
    /// certificate.
    fn refusal(&self, alert: AlertDescription) -> Option<String> {
        use AlertDescription as Alert;
        let state = self.state.lock();
        let why = match alert {
            Alert::CertificateRequired if state.unusable => {
                return Some(format!(
                    "the server requires a client certificate and accepts no signature the key of \
                     {} makes, so none was sent; use a key type the server accepts",
                    self.names.key
                ));
            }
            Alert::CertificateExpired => format!(
                "it is valid from {} until {}, and the server's clock says it is not that time",
                shown(state.validity.0),
                shown(state.validity.1)
            ),
            Alert::UnknownCA => "no CA the server accepts client certificates from issued it; \
                 name one that such a CA issued, with any intermediate certificates after it in \
                 the file"
                .to_string(),
            Alert::UnsupportedCertificate => {
                "it is not a certificate for a client: its extended key usage must name clientAuth"
                    .to_string()
            }
            Alert::CertificateRevoked => "it is revoked".to_string(),
            Alert::CertificateRequired
            | Alert::BadCertificate
            | Alert::CertificateUnknown
            | Alert::AccessDenied
            | Alert::DecryptError => "the server gave no other reason".to_string(),
            _ => return None,
        };
        Some(format!(
            "the server refused the client certificate {}: {why}",
            self.named()
        ))
    }
}

impl rustls::client::ResolvesClientCert for Identity {
    /// The pair in use, the files read again first when they changed.
    ///
    /// Returned even when the key makes none of `schemes`: rustls then sends
    /// no certificate, and [`Identity::refusal`] says why.
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        schemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.refresh(Utc::now());
        let mut state = self.state.lock();
        state.unusable = state.pair.key.choose_scheme(schemes).is_none();
        Some(Arc::clone(&state.pair))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// What the server's `alert` says about the certificate a client presented:
/// `identity`, or none, with the settings `names` that would name one, when
/// the client has such settings. `None` for any other alert.
pub(crate) fn refusal(
    alert: AlertDescription,
    identity: Option<&Identity>,
    names: Option<CertNames>,
) -> Option<String> {
    match (identity, names) {
        (Some(identity), _) => identity.refusal(alert),
        (None, _) if alert != AlertDescription::CertificateRequired => None,
        (None, Some(names)) => Some(format!(
            "the server requires a client certificate; name one with {} and its key with {}",
            names.cert, names.key
        )),
        (None, None) => Some(
            "the server requires a client certificate, and sipnab presents none to this kind of \
             server"
                .to_string(),
        ),
    }
}

/// A file and what reading it gave.
type FileRead<'a> = (&'a Path, std::io::Result<Vec<u8>>);

/// A certificate with its key, and its `notBefore` and `notAfter`.
type Certified = (CertifiedKey, (DateTime<Utc>, DateTime<Utc>));

/// The pair in the files `cert` and `key`, checked against `rules` and
/// against each other, with the certificate's validity period.
///
/// # Errors
///
/// As [`Identity::load`].
fn certified(
    rules: TlsRules,
    cert: FileRead<'_>,
    key: FileRead<'_>,
    names: CertNames,
) -> Result<Certified, String> {
    let cert_error = |e: &anyhow::Error| super::named_by(names.cert, e).to_string();
    let chain = super::certificates_in(cert.0, cert.1).map_err(|e| cert_error(&e))?;
    let private = super::private_keys_in(key.0, "client certificate", key.1)
        .map_err(|e| super::named_by(names.key, &e).to_string())?
        .into_iter()
        .next()
        .ok_or_else(|| format!("{}: {}: no private key", names.key, key.0.display()))?;
    super::check_own_chain(rules.profile, &chain)
        .map_err(|e| cert_error(&e.context(cert.0.display().to_string())))?;
    let validity = chain
        .first()
        .ok_or_else(|| "it holds no certificate".to_string())
        .and_then(|leaf| super::certificate_validity(leaf))
        .and_then(|(from, until)| Ok((moment(from)?, moment(until)?)))
        .map_err(|e| format!("{}: {}: {e}", names.cert, cert.0.display()))?;
    let pair = CertifiedKey::from_der(chain, private, &super::provider_for(rules)).map_err(
        |e| match e {
            rustls::Error::InconsistentKeys(_) => format!(
                "{} '{}' does not go with {} '{}': the key is not the certificate's",
                names.cert,
                cert.0.display(),
                names.key,
                key.0.display()
            ),
            rustls::Error::InvalidCertificate(why) => {
                format!("{}: {}: {why}", names.cert, cert.0.display())
            }
            // A profile's refusal of the key is a `General` error, whose
            // Display adds "unexpected error: "; it is expected.
            rustls::Error::General(why) => {
                format!("{}: {}: {why}", names.key, key.0.display())
            }
            other => format!("{}: {}: {other}", names.key, key.0.display()),
        },
    )?;
    Ok((pair, validity))
}

/// `secs` after the Unix epoch.
///
/// # Errors
///
/// A time past what a calendar date can say.
fn moment(secs: u64) -> Result<DateTime<Utc>, String> {
    i64::try_from(secs)
        .ok()
        .and_then(|secs| DateTime::from_timestamp(secs, 0))
        .ok_or_else(|| "a certificate time is out of range".to_string())
}

#[cfg(all(test, unix, feature = "api"))]
mod tests {
    use super::*;
    use crate::tls_files::TlsProfile;
    use crate::tls_files::tls_pki::{ClientCert, Validity, client_ca, client_ca_with};
    use std::os::unix::fs::PermissionsExt as _;

    type TestError = Box<dyn std::error::Error>;

    const NAMES: CertNames = CertNames {
        cert: "--test-client-cert",
        key: "--test-client-key",
    };

    /// Load `cert` and `key` under `profile`.
    fn load(
        profile: TlsProfile,
        cert: Option<&str>,
        key: Option<&str>,
    ) -> Result<Option<Identity>, String> {
        Identity::load(
            profile,
            CertFiles {
                cert: cert.map(Path::new),
                key: key.map(Path::new),
                names: NAMES,
            },
        )
    }

    /// The identity of `issued`, loaded from its files.
    fn identity(issued: &ClientCert) -> Result<Identity, TestError> {
        Ok(load(
            TlsProfile::Hybrid,
            Some(&issued.cert_file),
            Some(&issued.key_file),
        )?
        .ok_or("both files are named")?)
    }

    /// Put `new`'s file in the place of `old`, as a renewal does.
    fn replace(old: &str, new: &str) -> std::io::Result<()> {
        let staged = format!("{old}.new");
        std::fs::copy(new, &staged)?;
        std::fs::rename(staged, old)
    }

    /// Neither file is no certificate; one without the other, a key of
    /// another certificate, a key others can read and a file that is no
    /// certificate are each refused, naming the setting and the file.
    #[test]
    fn a_pair_that_cannot_be_used_is_refused_by_setting_and_file() -> Result<(), TestError> {
        let ca = client_ca("identity")?;
        let one = ca.issue("one", Validity::Current)?;
        let other = ca.issue("other", Validity::Current)?;
        let open = ca.issue("open", Validity::Current)?;
        std::fs::set_permissions(&open.key_file, std::fs::Permissions::from_mode(0o644))?;
        let (cert, key) = (one.cert_file.as_str(), one.key_file.as_str());
        assert!(
            load(TlsProfile::Hybrid, None, None)?.is_none(),
            "neither file named is no certificate"
        );
        let cases: [(Option<&str>, Option<&str>, &[&str]); 6] = [
            (
                Some(cert),
                None,
                &["--test-client-cert needs --test-client-key"],
            ),
            (
                None,
                Some(key),
                &["--test-client-key needs --test-client-cert"],
            ),
            (
                Some(cert),
                Some(&other.key_file),
                &["does not go with", cert, &other.key_file],
            ),
            (
                Some(&open.cert_file),
                Some(&open.key_file),
                &[
                    "--test-client-key",
                    &open.key_file,
                    "can be read by every user",
                ],
            ),
            (
                Some(key),
                Some(key),
                &["--test-client-cert", key, "no certificate in this file"],
            ),
            (
                Some("/nonexistent/c.pem"),
                Some(key),
                &["--test-client-cert", "/nonexistent/c.pem"],
            ),
        ];
        for (cert, key, wants) in cases {
            let why = load(TlsProfile::Hybrid, cert, key)
                .err()
                .ok_or_else(|| format!("{cert:?} with {key:?} was accepted"))?;
            for want in wants {
                assert!(why.contains(want), "{why} does not say {want}");
            }
        }
        Ok(())
    }

    /// Every key type the TLS library signs with loads; under `cnsa2` only
    /// ML-DSA-87 does, and the refusal names the profile.
    #[test]
    fn the_key_types_follow_the_profile() -> Result<(), TestError> {
        let kinds = [
            ("p256", &rcgen::PKCS_ECDSA_P256_SHA256),
            ("p384", &rcgen::PKCS_ECDSA_P384_SHA384),
            ("ed25519", &rcgen::PKCS_ED25519),
            ("mldsa44", &rcgen::PKCS_ML_DSA_44),
            ("mldsa65", &rcgen::PKCS_ML_DSA_65),
            ("mldsa87", &rcgen::PKCS_ML_DSA_87),
        ];
        for (name, alg) in kinds {
            let ca = client_ca_with(name, alg)?;
            let issued = ca.issue(name, Validity::Current)?;
            let (cert, key) = (Some(&*issued.cert_file), Some(&*issued.key_file));
            assert!(
                load(TlsProfile::Hybrid, cert, key).is_ok(),
                "{name}: {:?}",
                load(TlsProfile::Hybrid, cert, key).err()
            );
            let strict = load(TlsProfile::Cnsa2, cert, key).err();
            assert_eq!(strict.is_none(), name == "mldsa87", "{name}: {strict:?}");
            assert!(
                strict.is_none_or(|why| why.contains("cnsa2")),
                "{name}: the refusal names the profile"
            );
        }
        Ok(())
    }

    /// An RSA pair loads too.
    #[test]
    fn an_rsa_pair_loads() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let pem = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/tls_rsa/key.pem"
        ))?;
        let own =
            rcgen::CertificateParams::default().self_signed(&rcgen::KeyPair::from_pem(&pem)?)?;
        let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        std::fs::write(&cert, own.pem())?;
        std::fs::write(&key, pem)?;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
        let got = load(TlsProfile::Hybrid, cert.to_str(), key.to_str());
        assert!(matches!(got, Ok(Some(_))), "{got:?}");
        Ok(())
    }

    /// A renewal is taken into use once both files are there. The moment
    /// between the two keeps the old pair and says why once, and an
    /// untouched pair is not read again.
    #[test]
    fn a_renewal_is_used_once_both_files_are_there() -> Result<(), TestError> {
        let ca = client_ca("renewal")?;
        let used = ca.issue("used", Validity::Current)?;
        let next = ca.issue("next", Validity::Current)?;
        let id = identity(&used)?;
        let reread = || id.reread(&mut id.state.lock());
        let presented = || id.state.lock().pair.cert.clone();
        assert_eq!(reread(), None, "unchanged files");

        replace(&used.cert_file, &next.cert_file)?;
        let line = reread().ok_or("half a renewal is said")?;
        assert!(
            line.contains("does not go with") && line.contains("stays in use"),
            "{line}"
        );
        assert_eq!(reread(), None, "and said once");
        assert_eq!(presented(), used.chain, "the old pair stays");
        assert_eq!(id.refresh(Utc::now()), 0, "no renewal is counted");

        replace(&used.key_file, &next.key_file)?;
        let line = reread().ok_or("the renewal is said")?;
        assert!(line.contains("used from now on"), "{line}");
        assert_eq!(presented(), next.chain, "the new pair is in use");
        assert_eq!(id.refresh(Utc::now()), 1, "a connection can tell");
        Ok(())
    }

    /// A file that cannot be looked at is said once each time it goes, and
    /// the pair read before stays in use.
    #[test]
    fn a_file_that_is_gone_is_said_once() -> Result<(), TestError> {
        let ca = client_ca("gone")?;
        let used = ca.issue("used", Validity::Current)?;
        let id = identity(&used)?;
        let reread = || id.reread(&mut id.state.lock());
        for file in [&used.key_file, &used.cert_file] {
            let away = format!("{file}.away");
            std::fs::rename(file, &away)?;
            let line = reread().ok_or("a missing file is said")?;
            assert!(
                line.contains("cannot be looked at")
                    && line.contains(&format!("'{file}'"))
                    && line.contains("stays in use"),
                "{line}"
            );
            assert_eq!(reread(), None, "and said once");
            std::fs::rename(&away, file)?;
            assert_eq!(reread(), None, "back as it was");
        }
        assert_eq!(id.refresh(Utc::now()), 0, "no renewal is counted");
        Ok(())
    }

    /// A certificate that runs out within a week, has run out or is not
    /// valid yet is warned about once a day; a longer one is not.
    #[test]
    fn an_expiring_certificate_is_warned_about_once_a_day() -> Result<(), TestError> {
        let ca = client_ca("expiry")?;
        let end = std::time::SystemTime::now() + std::time::Duration::from_secs(30 * 86_400);
        let id = identity(&ca.issue("edge", Validity::Until(end))?)?;
        let end = DateTime::<Utc>::from(end);
        let warned = |at: DateTime<Utc>| id.expiry_warning(&mut id.state.lock(), at);
        let day = chrono::TimeDelta::days(1);
        assert_eq!(warned(end - day * 8), None, "eight days left");
        let line = warned(end - day * 6).ok_or("six days left")?;
        assert!(
            line.contains("expires at") && line.contains("--test-client-cert"),
            "{line}"
        );
        assert_eq!(warned(end - day * 6), None, "once that day");
        assert!(warned(end - day * 5).is_some(), "again the next");
        assert!(
            warned(end + day).is_some_and(|l| l.contains("expired at")),
            "after its end it has expired"
        );
        let early = identity(&ca.issue("early", Validity::NotYetValid)?)?;
        let line = early.expiry_warning(&mut early.state.lock(), Utc::now());
        assert!(
            line.is_some_and(|l| l.contains("is not valid before")),
            "before its start it is not valid yet"
        );
        Ok(())
    }

    /// Each alert a server refuses a certificate with becomes its reason; a
    /// client without a certificate is told how to name one; an alert about
    /// something else gets no such text.
    #[test]
    fn a_refusal_says_what_is_wrong_with_the_certificate() -> Result<(), TestError> {
        use AlertDescription as Alert;
        let ca = client_ca("refusal")?;
        let issued = ca.issue("edge", Validity::Expired)?;
        let id = identity(&issued)?;
        for (alert, want) in [
            (Alert::CertificateExpired, "until 2021-01-01T00:00:00Z"),
            (Alert::UnknownCA, "no CA the server accepts"),
            (Alert::UnsupportedCertificate, "clientAuth"),
            (Alert::CertificateRevoked, "revoked"),
            (Alert::AccessDenied, "no other reason"),
        ] {
            let why = refusal(alert, Some(&id), Some(NAMES)).ok_or("a reason")?;
            assert!(why.contains(want), "{alert:?}: {why}");
            assert!(why.contains(&issued.cert_file), "names the file: {why}");
        }
        assert_eq!(
            refusal(Alert::HandshakeFailure, Some(&id), Some(NAMES)),
            None,
            "an alert about something else"
        );
        assert_eq!(
            refusal(Alert::UnknownCA, None, Some(NAMES)),
            None,
            "no certificate was sent to refuse"
        );
        let why = refusal(Alert::CertificateRequired, None, Some(NAMES)).ok_or("a reason")?;
        assert!(
            why.contains("name one with --test-client-cert and its key with --test-client-key"),
            "{why}"
        );
        assert!(
            refusal(Alert::CertificateRequired, None, None).is_some(),
            "a client with no such setting says so"
        );
        // A server that takes no signature this key makes was sent nothing.
        use rustls::client::ResolvesClientCert as _;
        assert!(
            id.resolve(&[], &[rustls::SignatureScheme::ED25519])
                .is_some(),
            "the pair is offered; rustls sends none"
        );
        let why = refusal(Alert::CertificateRequired, Some(&id), Some(NAMES)).ok_or("a reason")?;
        assert!(why.contains("accepts no signature"), "{why}");
        Ok(())
    }
}
