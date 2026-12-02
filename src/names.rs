//! Host label rules shared by the zones and the peer aliases.

/// A single lowercase DNS label: 1 to 63 of `a-z`, `0-9` and `-`, neither
/// starting nor ending with `-`.
pub fn is_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let allowed = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-';
    match (bytes.first(), bytes.last()) {
        (Some(first), Some(last)) => {
            bytes.len() <= 63 && *first != b'-' && *last != b'-' && bytes.iter().all(allowed)
        }
        _ => false,
    }
}

/// Ephemeral CI runners are never published, matching the Cloudflare sync.
pub fn is_excluded(host: &str) -> bool {
    host.contains("github-runner")
}

/// Strips `-<digits>` suffixes that follow a digit, repeatedly: the meshes
/// rename a re-registered `rofl-10` to `rofl-10-1`, and `rofl-10-1-2` after
/// that. `rofl-10` itself is left alone because `-10` follows a letter.
pub fn normalize_alias(name: &str) -> &str {
    let mut alias = name;
    while let Some((head, tail)) = alias.rsplit_once('-') {
        let numbered = !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit());
        if numbered && head.as_bytes().last().is_some_and(u8::is_ascii_digit) {
            alias = head;
        } else {
            break;
        }
    }
    alias
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        assert!(is_label("a"));
        assert!(is_label("rofl-10"));
        assert!(is_label(&"a".repeat(63)));
        assert!(!is_label(&"a".repeat(64)));
        assert!(!is_label(""));
        assert!(!is_label("-a"));
        assert!(!is_label("a-"));
        assert!(!is_label("A"));
        assert!(!is_label("a_b"));
    }

    #[test]
    fn aliases() {
        assert_eq!(normalize_alias("rofl-10"), "rofl-10");
        assert_eq!(normalize_alias("rofl-10-1"), "rofl-10");
        assert_eq!(normalize_alias("rofl-10-1-2"), "rofl-10");
        assert_eq!(normalize_alias("gk4-3"), "gk4");
        assert_eq!(normalize_alias("turris-2"), "turris-2");
        assert_eq!(normalize_alias("a-"), "a-");
        assert_eq!(normalize_alias("1-2"), "1");
    }
}
