//! M8: privacy gateway baseline. Sensitive spans leave as placeholders; the map stays on device.
//! Regexes are a baseline only. Names and free text need the local redactor model (see booklet).

use regex::Regex;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;
use zeroize::Zeroizing;

/// Order matters: most specific first.
static PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    [
        ("EMAIL", r"[\w.+-]+@[\w-]+\.[\w.]+"),
        ("ACCT", r"\b\d{9,17}\b"),
        ("PHONE", r"\+?\d[\d\s().-]{8,}\d"),
    ]
    .into_iter()
    .map(|(k, p)| (k, Regex::new(p).expect("static pattern")))
    .collect()
});

/// Never Serialize, never Debug: values are zeroized on drop.
pub struct TokenMap(Vec<(String, Zeroizing<String>)>);

pub struct Redacted {
    pub text: String,
    /// SHA-256 of the outbound text. The audit log stores this, never the text itself.
    pub payload_hash: String,
}

pub fn redact(input: &str) -> (Redacted, TokenMap) {
    let mut out = input.to_owned();
    let mut map = Vec::new();
    for (kind, re) in PATTERNS.iter() {
        let mut found: Vec<String> = Vec::new();
        for m in re.find_iter(&out) {
            if !found.iter().any(|f| f == m.as_str()) {
                found.push(m.as_str().to_owned());
            }
        }
        for (i, value) in found.into_iter().enumerate() {
            let token = format!("<{kind}_{i}>");
            out = out.replace(&value, &token);
            map.push((token, Zeroizing::new(value)));
        }
    }
    let payload_hash = hex::encode(Sha256::digest(out.as_bytes()));
    (
        Redacted {
            text: out,
            payload_hash,
        },
        TokenMap(map),
    )
}

pub fn rehydrate(output: &str, map: &TokenMap) -> String {
    map.0.iter().fold(output.to_owned(), |acc, (tok, val)| {
        acc.replace(tok.as_str(), val.as_str())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_and_rehydrates() {
        let src = "Mail a@b.com about account 123456789012 or call +91 98765 43210";
        let (red, map) = redact(src);
        assert_eq!(
            red.text,
            "Mail <EMAIL_0> about account <ACCT_0> or call <PHONE_0>"
        );
        assert_eq!(rehydrate(&red.text, &map), src);
    }
}
