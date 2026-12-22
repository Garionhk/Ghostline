//! The proxy some networks require. Not sent to anyone; it is here because
//! storage and networking both need it.

use std::{fmt, net::Ipv6Addr};

use serde::{Deserialize, Serialize};

/// Kind of proxy. Stored by position, so only append.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    /// SOCKS version 5.
    Socks5,
    /// HTTP with the `CONNECT` method.
    Http,
}

/// A proxy to reach the internet through.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proxy {
    /// What it speaks.
    pub kind: ProxyKind,
    /// Name or IP address.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// User name, empty if it wants none.
    pub user: String,
    /// Password, empty if it wants none.
    pub password: String,
}

impl Proxy {
    /// Whether it can be used, and cannot smuggle anything into tor's settings.
    pub fn is_valid(&self) -> bool {
        let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
        let host = !self.host.is_empty()
            && self.host.len() <= 253
            && (self.host.chars().all(name) || self.host.parse::<Ipv6Addr>().is_ok());
        let secret = |s: &str| s.len() <= 200 && !s.chars().any(char::is_control);
        host && self.port != 0
            && secret(&self.user)
            && secret(&self.password)
            // Tor wants both or neither.
            && self.user.is_empty() == self.password.is_empty()
            && !(self.kind == ProxyKind::Http && self.user.contains(':'))
    }
}

/// Without the password, so that it cannot end up in a log.
impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} proxy {}:{}", self.kind, self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_usable_proxies_are_valid() {
        let good = Proxy {
            kind: ProxyKind::Http,
            host: "proxy.example".into(),
            port: 8080,
            user: "ann".into(),
            password: "p\"a\\s#s: 密".into(),
        };
        assert!(good.is_valid());
        assert!(!format!("{good:?}").contains("ann"));
        let with = |change: fn(&mut Proxy)| {
            let mut proxy = good.clone();
            change(&mut proxy);
            proxy.is_valid()
        };
        assert!(with(|p| p.host = "::1".into()));
        assert!(with(|p| (p.user, p.password) = Default::default()));
        assert!(!with(|p| p.host = String::new()));
        assert!(!with(|p| p.host = "http://proxy".into()));
        assert!(!with(|p| p.host = "a\nSocksPort 1".into()));
        assert!(!with(|p| p.port = 0));
        assert!(!with(|p| p.password = "a\nb".into()));
        assert!(!with(|p| p.password = String::new()));
        assert!(!with(|p| p.user = "a:b".into()));
    }
}
