//! The one place where names a sender chose (the DKIM d=, MAIL FROM and HELO
//! domains, the From domain) become properties of an Authentication-Results
//! or ARC-Authentication-Results field.

/// " name=value" for the domain name or address literal `domain`, or nothing
/// when it is neither: an unclosed "(" or a quote in it would hide the
/// results after it from whoever parses the field, and a "dmarc=pass" would
/// be found by whoever searches it. Names in other scripts are written in
/// ASCII ("xn--..."), literals quoted (RFC 8601 section 2.2).
pub fn property(name: &str, domain: &str) -> String {
    value(domain).map_or_else(String::new, |v| format!(" {name}={v}"))
}

fn value(domain: &str) -> Option<String> {
    let domain = domain.trim();
    if let Some(ip) = literal_ip(domain) {
        return Some(format!("\"[{ip}]\""));
    }
    let name = crate::dns::to_ascii(domain)?;
    let clean = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    (!name.is_empty() && name.len() <= 255 && name.bytes().all(clean)).then_some(name)
}

/// What is in the brackets of an address literal ("[192.0.2.1]",
/// "[IPv6:2001:db8::1]"); None when it is no address.
pub fn literal_ip(domain: &str) -> Option<&str> {
    let inner = domain.strip_prefix('[')?.strip_suffix(']')?;
    let tagged = inner
        .get(..5)
        .is_some_and(|t| t.eq_ignore_ascii_case("ipv6:"));
    let ip = if tagged { &inner[5..] } else { inner };
    ip.parse::<std::net::IpAddr>().ok().map(|_| inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_names_and_addresses_are_written() {
        for (domain, want) in [
            ("Example.com", " d=example.com"),
            ("a_b.x-y.example.", " d=a_b.x-y.example."),
            ("회사.kr", " d=xn--vf4b131b.kr"),
            ("[192.0.2.1]", " d=\"[192.0.2.1]\""),
            ("[IPv6:2001:db8::1]", " d=\"[IPv6:2001:db8::1]\""),
        ] {
            assert_eq!(property("d", domain), want);
        }
        for bad in [
            "",
            "x(",
            "x)",
            "x\"",
            "x\\",
            "dmarc=pass",
            "evil.com; dmarc=pass",
            "a b",
            "a\tb",
            "a\r\nX: y",
            "a\u{7f}",
            "[(]",
            "[victim.com]",
            "x,y",
            "<x>",
            "\u{fffd}",
        ] {
            assert_eq!(property("d", bad), "", "{bad:?}");
        }
    }
}
