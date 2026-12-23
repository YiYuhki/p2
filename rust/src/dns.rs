//! Async DNS abstraction shared by the SPF, DKIM and DMARC verifiers. The real
//! implementation uses hickory-resolver (system configuration); tests use the
//! in-memory [`Static`] resolver.

use std::collections::HashMap;
use std::net::IpAddr;

use async_trait::async_trait;

/// DNS lookup outcome classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsError {
    /// NXDOMAIN or an empty answer.
    NotFound,
    /// A transient failure (timeout, SERVFAIL, network).
    Temp(String),
}

impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsError::NotFound => write!(f, "dns: not found"),
            DnsError::Temp(e) => write!(f, "dns: {e}"),
        }
    }
}
impl std::error::Error for DnsError {}

pub type Result<T> = std::result::Result<T, DnsError>;

/// The DNS surface the authentication verifiers need.
#[async_trait]
pub trait Resolver: Send + Sync {
    /// TXT records, each with its character-strings concatenated.
    async fn txt(&self, name: &str) -> Result<Vec<String>>;
    /// A and AAAA addresses.
    async fn ip(&self, name: &str) -> Result<Vec<IpAddr>>;
    /// MX exchange host names (preference order).
    async fn mx(&self, name: &str) -> Result<Vec<String>>;
    /// Names of an address (PTR records).
    async fn ptr(&self, ip: IpAddr) -> Result<Vec<String>>;
}

#[async_trait]
impl<T: Resolver + ?Sized> Resolver for std::sync::Arc<T> {
    async fn txt(&self, name: &str) -> Result<Vec<String>> {
        (**self).txt(name).await
    }
    async fn ip(&self, name: &str) -> Result<Vec<IpAddr>> {
        (**self).ip(name).await
    }
    async fn mx(&self, name: &str) -> Result<Vec<String>> {
        (**self).mx(name).await
    }
    async fn ptr(&self, ip: IpAddr) -> Result<Vec<String>> {
        (**self).ptr(ip).await
    }
}

/// `name` in ASCII (IDNA for labels with other letters); None when it is no
/// domain name.
pub fn to_ascii(name: &str) -> Option<String> {
    let name = name.trim();
    if name.is_ascii() {
        return Some(name.to_ascii_lowercase());
    }
    let n = hickory_resolver::proto::rr::Name::from_utf8(name).ok()?;
    Some(n.to_ascii().to_ascii_lowercase())
}

/// Whether a name can exist in the DNS, by the rules of Go's resolver: labels
/// of 1 to 63 letters, digits, "-" and "_", not starting or ending with "-",
/// 253 characters in all, and not only digits.
pub(crate) fn is_domain_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.len() <= 253
        && name.bytes().any(|b| !b.is_ascii_digit() && b != b'.')
        && name.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// The name to ask for. One that cannot exist is not found, never a temporary
/// failure: names come from the mail being checked, and a sender could
/// otherwise turn a DMARC failure into a "try again later" at will.
fn lookup_name(name: &str) -> Result<hickory_resolver::proto::rr::Name> {
    let ascii = to_ascii(name)
        .filter(|n| is_domain_name(n))
        .ok_or(DnsError::NotFound)?;
    let mut n =
        hickory_resolver::proto::rr::Name::from_ascii(&ascii).map_err(|_| DnsError::NotFound)?;
    n.set_fqdn(true);
    Ok(n)
}

/// hickory-resolver backed implementation using the system configuration
/// (falling back to the library defaults when /etc/resolv.conf is unusable).
pub struct Hickory {
    inner: hickory_resolver::TokioResolver,
}

impl Hickory {
    pub fn new() -> Self {
        let builder = match hickory_resolver::TokioResolver::builder_tokio() {
            Ok(b) => b,
            Err(_) => hickory_resolver::TokioResolver::builder_with_config(
                hickory_resolver::config::ResolverConfig::default(),
                hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
            ),
        };
        Hickory {
            inner: builder.build().expect("dns resolver"),
        }
    }
}

impl Default for Hickory {
    fn default() -> Self {
        Self::new()
    }
}

fn classify(e: hickory_resolver::net::NetError) -> DnsError {
    if e.is_nx_domain() || e.is_no_records_found() {
        DnsError::NotFound
    } else {
        DnsError::Temp(e.to_string())
    }
}

#[async_trait]
impl Resolver for Hickory {
    async fn txt(&self, name: &str) -> Result<Vec<String>> {
        use hickory_resolver::proto::rr::RData;
        let l = self
            .inner
            .txt_lookup(lookup_name(name)?)
            .await
            .map_err(classify)?;
        let out: Vec<String> = l
            .answers()
            .iter()
            .filter_map(|r| match &r.data {
                RData::TXT(t) => Some(
                    t.txt_data
                        .iter()
                        .map(|s| String::from_utf8_lossy(s).into_owned())
                        .collect::<String>(),
                ),
                _ => None,
            })
            .collect();
        if out.is_empty() {
            return Err(DnsError::NotFound);
        }
        Ok(out)
    }

    async fn ip(&self, name: &str) -> Result<Vec<IpAddr>> {
        let l = self
            .inner
            .lookup_ip(lookup_name(name)?)
            .await
            .map_err(classify)?;
        Ok(l.iter().collect())
    }

    async fn mx(&self, name: &str) -> Result<Vec<String>> {
        use hickory_resolver::proto::rr::RData;
        let l = self
            .inner
            .mx_lookup(lookup_name(name)?)
            .await
            .map_err(classify)?;
        let mut v: Vec<(u16, String)> = l
            .answers()
            .iter()
            .filter_map(|r| match &r.data {
                RData::MX(m) => Some((
                    m.preference,
                    m.exchange.to_utf8().trim_end_matches('.').to_string(),
                )),
                _ => None,
            })
            .collect();
        if v.is_empty() {
            return Err(DnsError::NotFound);
        }
        v.sort();
        Ok(v.into_iter().map(|(_, h)| h).collect())
    }

    async fn ptr(&self, ip: IpAddr) -> Result<Vec<String>> {
        use hickory_resolver::proto::rr::RData;
        let l = self.inner.reverse_lookup(ip).await.map_err(classify)?;
        let out: Vec<String> = l
            .answers()
            .iter()
            .filter_map(|r| match &r.data {
                RData::PTR(p) => Some(p.0.to_utf8()),
                _ => None,
            })
            .collect();
        if out.is_empty() {
            return Err(DnsError::NotFound);
        }
        Ok(out)
    }
}

/// In-memory resolver for tests and static configurations. Names are matched
/// case-insensitively without a trailing dot. Names listed in `temp` fail with
/// a temporary error.
#[derive(Clone, Debug, Default)]
pub struct Static {
    pub txt: HashMap<String, Vec<String>>,
    pub ip: HashMap<String, Vec<IpAddr>>,
    pub mx: HashMap<String, Vec<String>>,
    pub ptr: HashMap<IpAddr, Vec<String>>,
    pub temp: Vec<String>,
}

impl Static {
    fn key(name: &str) -> String {
        name.trim().trim_end_matches('.').to_ascii_lowercase()
    }
    /// The key of a name asked for.
    fn asked(name: &str) -> Result<String> {
        Ok(Self::key(&lookup_name(name)?.to_ascii()))
    }
    fn check_temp(&self, k: &str) -> Result<()> {
        if self.temp.iter().any(|t| Self::key(t) == k) {
            return Err(DnsError::Temp("servfail".into()));
        }
        Ok(())
    }
    pub fn with_txt(mut self, name: &str, recs: &[&str]) -> Self {
        self.txt.insert(
            Self::key(name),
            recs.iter().map(|s| s.to_string()).collect(),
        );
        self
    }
    pub fn with_ip(mut self, name: &str, ips: &[&str]) -> Self {
        self.ip.insert(
            Self::key(name),
            ips.iter().map(|s| s.parse().expect("ip")).collect(),
        );
        self
    }
    pub fn with_mx(mut self, name: &str, hosts: &[&str]) -> Self {
        self.mx.insert(
            Self::key(name),
            hosts.iter().map(|s| s.to_string()).collect(),
        );
        self
    }
    pub fn with_ptr(mut self, ip: &str, names: &[&str]) -> Self {
        self.ptr.insert(
            ip.parse().expect("ip"),
            names.iter().map(|s| s.to_string()).collect(),
        );
        self
    }
    pub fn with_temp(mut self, name: &str) -> Self {
        self.temp.push(name.to_string());
        self
    }
}

fn found<T: Clone>(m: &HashMap<String, Vec<T>>, k: &str) -> Result<Vec<T>> {
    match m.get(k) {
        Some(v) if !v.is_empty() => Ok(v.clone()),
        _ => Err(DnsError::NotFound),
    }
}

#[async_trait]
impl Resolver for Static {
    async fn txt(&self, name: &str) -> Result<Vec<String>> {
        let k = Self::asked(name)?;
        self.check_temp(&k)?;
        found(&self.txt, &k)
    }
    async fn ip(&self, name: &str) -> Result<Vec<IpAddr>> {
        let k = Self::asked(name)?;
        self.check_temp(&k)?;
        found(&self.ip, &k)
    }
    async fn mx(&self, name: &str) -> Result<Vec<String>> {
        let k = Self::asked(name)?;
        self.check_temp(&k)?;
        found(&self.mx, &k)
    }
    async fn ptr(&self, ip: IpAddr) -> Result<Vec<String>> {
        self.check_temp(&ip.to_string())?;
        match self.ptr.get(&ip) {
            Some(v) if !v.is_empty() => Ok(v.clone()),
            _ => Err(DnsError::NotFound),
        }
    }
}

/// The organizational (registrable) domain per the Public Suffix List, or ""
/// when the name is itself a public suffix or invalid.
pub fn org_domain(domain: &str) -> String {
    let d = to_ascii(domain).unwrap_or_else(|| domain.trim().to_ascii_lowercase());
    let d = d.trim_end_matches('.');
    psl::domain_str(d).map(str::to_string).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn impossible_names_are_not_found() {
        use super::*;
        let long = "a".repeat(64);
        let total = format!("{}victim.com", "abcdefg.".repeat(31));
        let bad = [
            "",
            ".",
            "a..victim.com",
            ".victim.com",
            &format!("{long}.victim.com"),
            &format!("{long}._domainkey.victim.com"),
            &total,
            "a\\._domainkey.victim.com",
            "a\\9.victim.com",
            "a b.victim.com",
            "-a.victim.com",
            "a-.victim.com",
            "1.2.3.4",
            "a\u{0}.victim.com",
        ];
        for n in bad {
            assert_eq!(lookup_name(n), Err(DnsError::NotFound), "{n:?}");
            let r = Static::default().with_temp(n);
            assert_eq!(r.txt(n).await, Err(DnsError::NotFound), "{n:?}");
        }
        for (n, want) in [
            (
                "Sel_1._domainkey.Victim.com",
                "sel_1._domainkey.victim.com.",
            ),
            ("_dmarc.\u{d68c}\u{c0ac}.kr", "_dmarc.xn--vf4b131b.kr."),
            ("1.2.0.192.zen.example.", "1.2.0.192.zen.example."),
        ] {
            assert_eq!(lookup_name(n).unwrap().to_ascii(), want);
        }
        for (d, org) in [
            ("a..victim.com", "victim.com"),
            (".victim.com", "victim.com"),
            (&format!("{long}.victim.com"), "victim.com"),
            ("\u{ff56}ictim.com", "victim.com"),
        ] {
            assert_eq!(org_domain(d), org, "{d:?}");
        }
    }

    use super::*;

    #[test]
    fn org_domains() {
        assert_eq!(org_domain("mail.example.com"), "example.com");
        assert_eq!(org_domain("a.b.example.co.uk."), "example.co.uk");
        assert_eq!(org_domain("com"), "");
    }

    #[tokio::test]
    async fn static_resolver() {
        let r = Static::default()
            .with_txt("Example.com.", &["v=spf1 -all"])
            .with_temp("bad.example");
        assert_eq!(r.txt("example.com").await.unwrap(), vec!["v=spf1 -all"]);
        assert_eq!(r.txt("none.example").await, Err(DnsError::NotFound));
        assert!(matches!(r.txt("bad.example").await, Err(DnsError::Temp(_))));
    }
}
