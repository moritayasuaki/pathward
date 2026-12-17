use std::net::{IpAddr, SocketAddr};

/// A fixed dial address and a separate WebPKI identity. No resolver or
/// client-provided authority participates in either decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpsUpstream<'a> {
    name: &'a str,
    address: SocketAddr,
}
impl<'a> HttpsUpstream<'a> {
    pub(crate) fn parse(name: &'a str, literal: &str) -> Option<Self> {
        let address = literal.parse::<SocketAddr>().ok()?;
        if !super::valid_host(name)
            || !name.contains('.')
            || !name
                .rsplit('.')
                .next()?
                .bytes()
                .any(|b| b.is_ascii_lowercase())
            || address.to_string() != literal
            || !Self::address_allowed(address)
        {
            return None;
        }
        Some(Self { name, address })
    }
    pub fn address_allowed(address: SocketAddr) -> bool {
        address.port() != 0
            && SocketAddr::new(address.ip(), address.port()) == address
            && match address.ip() {
                IpAddr::V4(ip) => {
                    ip.octets()[0] != 0
                        && ip.octets()[0] < 224
                        && !ip.is_link_local()
                        && (!ip.is_loopback() || ip == std::net::Ipv4Addr::LOCALHOST)
                }
                IpAddr::V6(ip) => {
                    ip.is_loopback()
                        || ((ip.segments()[0] & 0xe000 == 0x2000 || ip.is_unique_local())
                            && !ip.is_unicast_link_local())
                }
            }
    }
    pub fn address(self) -> SocketAddr {
        self.address
    }
    pub fn name(self) -> &'a str {
        self.name
    }
}

#[derive(Clone, Debug)]
pub struct ProxyRoute<'a> {
    pub prefix: &'a str,
    /// Positive widths discover a hex resource. A zero width selects a fixed endpoint or a pool.
    pub width: usize,
    pub candidates: Vec<SocketAddr>,
    pub health_path: Option<&'a str>,
    pub drained: Vec<SocketAddr>,
}
pub(crate) fn prefix(s: &str) -> bool {
    pathward::valid_path(s.as_bytes()) && (s == "/" || !s.ends_with('/'))
}
impl<'a> ProxyRoute<'a> {
    pub(crate) fn parse(v: &[&'a str], kind: &str) -> Option<Self> {
        let resource = kind == "proxy-resource";
        let pool = kind == "proxy-pool";
        if !prefix(v[0]) || (resource && v[0] == "/") {
            return None;
        }
        let width = if resource {
            let n: usize = v[1].parse().ok()?;
            if n == 0 || n > 64 || n.to_string() != v[1] {
                return None;
            }
            n
        } else {
            0
        };
        let candidates = endpoints(v[if resource || pool { 2 } else { 1 }])?;
        if (!resource && !pool && candidates.len() != 1)
            || (pool
                && (!pathward::valid_path(v[1].as_bytes())
                    || candidates
                        .iter()
                        .any(|a| SocketAddr::new(a.ip(), a.port()) != *a)))
        {
            return None;
        }
        Some(Self {
            prefix: v[0],
            width,
            candidates,
            health_path: pool.then_some(v[1]),
            drained: Vec::new(),
        })
    }
}

pub(crate) fn endpoints(value: &str) -> Option<Vec<SocketAddr>> {
    let mut result = Vec::new();
    for endpoint in value.split(',') {
        let addr: SocketAddr = endpoint.parse().ok()?;
        if addr.to_string() != endpoint
            || !pathward::proxy::endpoint_allowed(addr.ip().to_string().as_bytes(), addr.port())
            || result.contains(&addr)
            || result.len() == 32
        {
            return None;
        }
        result.push(addr);
    }
    Some(result)
}
