//! Mailbox addresses: what the SMTP listeners accept in an envelope, and the
//! stricter form of the addresses we send mail of our own to.
//!
//! `%` and `!` in a recipient's local part are refused everywhere: they are
//! source-routing hacks ("percent hack", UUCP bang paths) that some MTAs still
//! honour, which would let `attacker%evil.org@example.com` be rerouted
//! off-site. In a sender they are harmless and occur (bounces of rewritten
//! mail, VERP).

/// An address read off an SMTP command line.
#[derive(Debug, PartialEq, Eq)]
pub struct Mailbox<'a> {
    /// As written: a quoted local part keeps its quotes.
    pub addr: &'a str,
    local: &'a str,
    domain: &'a str,
}

/// Splits the mailbox off the start of `s`, as the Go gateway's SMTP library
/// reads one (RFC 5321 dot-string or quoted-string, "@", and a domain up to
/// white space or ">"), or None. Lengths are left to the next mail server;
/// control characters are never accepted. Returns the rest of `s` too.
pub fn split_mailbox(s: &str) -> Option<(Mailbox<'_>, &str)> {
    let at = if let Some(q) = s.strip_prefix('"') {
        let mut esc = false;
        let end = q.char_indices().find_map(|(i, c)| match c {
            _ if esc => {
                esc = false;
                None
            }
            '\\' => {
                esc = true;
                None
            }
            '"' => Some(i),
            _ => None,
        })?;
        // The quotes around it; an empty one is no local part.
        if end == 0 || !q[end + 1..].starts_with('@') {
            return None;
        }
        end + 2
    } else {
        let at = s.find('@')?;
        if at == 0
            || s[..at].contains([
                '(', ')', '<', '>', '[', ']', ':', ';', '\\', ',', '"', ' ', '\t',
            ])
        {
            return None;
        }
        at
    };
    let end = s[at..].find([' ', '\t', '>']).map_or(s.len(), |i| at + i);
    let (addr, rest) = s.split_at(end);
    let domain = &addr[at + 1..];
    if domain.is_empty() || addr.chars().any(char::is_control) {
        return None;
    }
    let local = &addr[..at];
    Some((
        Mailbox {
            addr,
            local,
            domain,
        },
        rest,
    ))
}

impl Mailbox<'_> {
    /// Whether mail may be addressed to it: no `%`/`!` routing, a single
    /// domain (`a@evil.org@example.com` has two) that is a name or an address
    /// literal.
    pub fn deliverable(&self) -> bool {
        !self.local.contains(['%', '!']) && valid_domain(self.domain)
    }
}

fn valid_domain(domain: &str) -> bool {
    if let Some(lit) = domain.strip_prefix('[') {
        return lit.len() > 1 && lit.ends_with(']') && !lit.contains(['[', '@']);
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || !c.is_ascii())
    })
}

/// A plain ASCII mailbox `local@domain`: exactly one `@`, a dot-atom local
/// part without `%` or `!` and without quotes, an LDH domain name (no address
/// literal, no source route), at most 64/254 octets. What mail we originate
/// (notices, login codes) may be sent to.
pub fn valid_mailbox(addr: &str) -> bool {
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    addr.len() <= 254
        && local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"#$&'*+-/=?^_`{|}~".contains(&b))
        })
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// [`valid_mailbox`] with a domain of at least two labels (portal login).
pub fn valid_plain_mailbox(addr: &str) -> bool {
    valid_mailbox(addr) && addr.split_once('@').is_some_and(|(_, d)| d.contains('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(s: &str) -> Option<(&str, bool, &str)> {
        split_mailbox(s).map(|(m, rest)| (m.addr, m.deliverable(), rest))
    }

    #[test]
    fn envelope_mailboxes() {
        for ok in [
            "a@example.com",
            "a@exa_mple.com",
            "\"a@b\"@example.com",
            "\"a b\\\"c\"@example.com",
            "a@[192.0.2.1]",
            "é@example.com",
            "u@회사.kr",
        ] {
            assert_eq!(split(ok), Some((ok, true, "")), "{ok}");
        }
        let verp = format!("bounce-{}=corp.test@list.example", "x".repeat(200));
        assert_eq!(split(&verp), Some((&*verp, true, "")));
        // Fine for a sender, never routed to.
        for ok in [
            "a%evil.org@example.com",
            "evil.org!a@example.com",
            "a@evil.org@example.com",
            "a@example..com",
            "\"a%evil.org\"@example.com",
        ] {
            assert_eq!(split(ok), Some((ok, false, "")), "{ok}");
        }
        assert_eq!(split("a@b.c> SIZE=1"), Some(("a@b.c", true, "> SIZE=1")));
        assert_eq!(split("\"a>b\"@b.c>"), Some(("\"a>b\"@b.c", true, ">")));
        for bad in [
            "",
            "a",
            "@b.c",
            "a@",
            "a@>",
            "a b@c.d",
            "a<b@c.d",
            "a,b@c.d",
            "a\r\n@b.c",
            "a@b\u{0}.c",
            "\"a@b.c",
            "\"\"@b.c",
            "\"a\"b@c.d",
        ] {
            assert_eq!(split(bad), None, "{bad:?}");
        }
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
        assert!(valid_mailbox("root@localhost") && !valid_plain_mailbox("root@localhost"));
        for bad in [
            "attacker@evil.org@example.com",
            "attacker%evil.org@example.com",
            "evil.org!attacker@example.com",
            "\"a@evil.org\"@example.com",
            "@relay.example:a@example.com",
            "a:b@example.com",
            "postmaster",
            "a@[192.0.2.1]",
            "a@b_c.d",
            "a@-b.c",
            "@b.c",
            "a.@b.c",
            "a..b@b.c",
            "a b@c.d",
            "a@b.c>",
            "a\u{0}@b.c",
            "\u{e9}@example.com",
        ] {
            assert!(!valid_mailbox(bad), "{bad:?}");
        }
        assert!(!valid_mailbox(&format!("{}@example.com", "a".repeat(65))));
        assert!(!valid_mailbox(&format!("a@{}.com", "b".repeat(64))));
        assert!(!valid_mailbox(&format!("a@{}com", "b.".repeat(130))));
    }
}
