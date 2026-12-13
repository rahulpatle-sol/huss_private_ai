//! M4: one identity anchored on phone and email. Union-find merges accounts that share an anchor.
use std::collections::HashMap;

pub fn norm_email(raw: &str) -> String {
    raw.trim().to_lowercase()
}

/// Light E.164 normalisation. Ten digits with no country code default to India (+91).
pub fn norm_phone(raw: &str) -> String {
    let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
    if raw.trim_start().starts_with('+') {
        format!("+{digits}")
    } else if digits.len() == 10 {
        format!("+91{digits}")
    } else {
        format!("+{digits}")
    }
}

pub fn normalize(anchor: &str) -> String {
    if anchor.contains('@') {
        norm_email(anchor)
    } else {
        norm_phone(anchor)
    }
}

#[derive(Default)]
pub struct Identities {
    parent: HashMap<String, String>,
}

impl Identities {
    pub fn find(&mut self, a: &str) -> String {
        let a = normalize(a);
        self.parent.entry(a.clone()).or_insert_with(|| a.clone());
        let mut root = a.clone();
        while self.parent[&root] != root {
            root = self.parent[&root].clone();
        }
        let mut cur = a;
        while cur != root {
            let next = self.parent[&cur].clone();
            self.parent.insert(cur, root.clone());
            cur = next;
        }
        root
    }

    pub fn link(&mut self, a: &str, b: &str) {
        let (ra, rb) = (self.find(a), self.find(b));
        self.parent.insert(ra, rb);
    }
}
