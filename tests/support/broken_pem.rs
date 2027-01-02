// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors
//! PEM files that cannot be read, and what a message about one may hold: the
//! name of the file and the kind of fault, not its content.

/// Made-up text, which is base64 and no key.
const LINES: [&str; 3] = [
    "TWFkZSB1cCwgbGluZSBvbmUh",
    "Tm8ga2V5IGF0IGFsbCwgdHdv",
    "Tm90aGluZyBoZXJlLCAzcmQh",
];

/// Files of this label, each with its fault.
pub fn unreadable(label: &str) -> Vec<(&'static str, String)> {
    let (begin, end) = (
        format!("-----BEGIN {label}-----"),
        format!("-----END {label}-----"),
    );
    let body = LINES.join("\n");
    vec![
        ("no line breaks", format!("{begin}{}{end}", LINES.concat())),
        (
            "spaces for line breaks",
            format!("{begin} {} {end}\n", LINES.join(" ")),
        ),
        (
            "text after the first label",
            format!("{begin}{body}\n{end}\n"),
        ),
        (
            "a first label cut short",
            format!("{}\n{body}\n{end}\n", &begin[..begin.len() - 1]),
        ),
        ("no last label", format!("{begin}\n{body}\n")),
        (
            "text before the last label",
            format!("{begin}\n{body}{end}\n"),
        ),
        ("no base64", format!("{begin}\n{body}!*!\n{end}\n")),
    ]
}

/// The message has nothing of the text in [`unreadable`], as text or as numbers.
pub fn assert_no_content(message: &str, fault: &str) {
    for part in LINES.iter().flat_map(|line| line.as_bytes().windows(6)) {
        let text = String::from_utf8_lossy(part);
        let numbers = format!("{part:?}");
        let numbers = numbers.trim_matches(['[', ']']);
        assert!(
            !message.contains(&*text) && !message.contains(numbers),
            "{fault}: {message}"
        );
    }
}
