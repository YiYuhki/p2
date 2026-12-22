//! Shared mailbox-address validation.
//!
//! Addresses must be ASCII (SMTPUTF8 is not offered). `%` and `!` in the
//! local part are rejected everywhere: they are source-routing hacks
//! ("percent hack", UUCP bang paths) that some MTAs still honour, which
//! would let `attacker%evil.org@example.com` be rerouted off-site.

/// `local@domain` as accepted by the SMTP listener (RFC 5321 Mailbox, with a
/// quoted local part allowed), or the bare `postmaster` recipient.
pub fn valid_mailbox(addr: &str) -> bool {
    if addr.eq_ignore_ascii_case("postmaster") {
        return true;
    }
    if !addr.is_ascii() || addr.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return false;
    }
    let Some((local, domain)) = addr.rsplit_once('@') else {
        return false;
    };
    if local.contains(['%', '!']) {
        return false;
    }
    if local.is_empty() || local.len() > 64 || domain.is_empty() || domain.len() > 255 {
        return false;
    }
    let quoted = local.len() >= 2 && local.starts_with('"') && local.ends_with('"');
    if !quoted && (local.contains('@') || local.contains('"')) {
        return false;
    }
    if let Some(lit) = domain.strip_prefix('[') {
        return lit.ends_with(']') && lit.len() > 1;
    }
    valid_domain(domain)
}

/// A plain `dot-atom@domain` address: exactly one `@`, no quoting, no
/// source routes (`@a:`), no `%`/`!`, no address literals, no control
/// characters, ASCII only, local part <= 64 and whole address <= 254 bytes.
/// Used for addresses we originate mail to (portal login codes).
pub fn valid_plain_mailbox(addr: &str) -> bool {
    if addr.len() > 254 || !valid_mailbox(addr) {
        return false;
    }
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    if domain.contains('@') || domain.starts_with('[') || !domain.contains('.') {
        return false;
    }
    local.split('.').all(|atom| {
        !atom.is_empty()
            && atom
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"#$&'*+-/=?^_`{|}~".contains(&b))
    })
}

fn valid_domain(domain: &str) -> bool {
    !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smtp_mailbox() {
        assert!(valid_mailbox("a@example.com"));
        assert!(valid_mailbox("Postmaster"));
        assert!(valid_mailbox("\"a@b\"@example.com"));
        assert!(valid_mailbox("a@[192.0.2.1]"));
        assert!(!valid_mailbox("a%evil.org@example.com"));
        assert!(!valid_mailbox("evil.org!a@example.com"));
        assert!(!valid_mailbox("a@evil.org@example.com"));
        assert!(!valid_mailbox("a\r\n@example.com"));
        assert!(!valid_mailbox("a b@example.com"));
        assert!(!valid_mailbox("é@example.com"));
        assert!(!valid_mailbox("a@exa_mple.com"));
    }

    #[test]
    fn plain_mailbox() {
        for ok in [
            "a@b.c",
            "first.last+tag@mail.example.com",
            "o'neil@example.org",
        ] {
            assert!(valid_plain_mailbox(ok), "{ok}");
        }
        for bad in [
            "attacker@evil.org@example.com",
            "attacker%evil.org@example.com",
            "evil.org!attacker@example.com",
            "\"a@evil.org\"@example.com",
            "@relay.example:a@example.com",
            "a:b@example.com",
            "postmaster",
            "a@[192.0.2.1]",
            "a@b",
            "@b.c",
            "a.@b.c",
            "a..b@b.c",
            "a b@c.d",
            "a@b.c>",
            "a\u{0}@b.c",
            "\u{e9}@example.com",
        ] {
            assert!(!valid_plain_mailbox(bad), "{bad:?}");
        }
        let long = format!("{}@example.com", "a".repeat(65));
        assert!(!valid_plain_mailbox(&long));
        let long = format!("a@{}.com", "b".repeat(260));
        assert!(!valid_plain_mailbox(&long));
    }
}
