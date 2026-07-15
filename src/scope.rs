//! Crawl scope: which URLs the crawler is allowed to fetch (CRAWL-03).
//!
//! Scope is keyed on the URL **authority** (`host:port`, using the effective port). The seed's
//! authority is always allowed. Additional host specs match host-only when they carry no port, or
//! the exact authority when they include one — so a same-host different-port listener is off-scope
//! by default, which is precisely the cross-origin boundary SEC-01 must enforce.
//!
//! On top of the authority check, optional `include`/`exclude` substring patterns further constrain
//! scope: if any include patterns are set the URL must contain at least one; it must contain no
//! exclude pattern.

use url::Url;

/// A configured allowed-host specifier.
#[derive(Debug, Clone)]
enum HostSpec {
    /// Match any port on this host.
    Host(String),
    /// Match this exact `host:port` authority.
    Authority(String),
}

/// The resolved crawl scope.
#[derive(Debug, Clone)]
pub struct Scope {
    allowed: Vec<HostSpec>,
    includes: Vec<String>,
    excludes: Vec<String>,
}

/// Effective `host:port` authority of a URL (default ports made explicit), or `None` if hostless.
pub fn authority(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    Some(format!("{host}:{port}"))
}

impl Scope {
    /// Build a scope from the seed URL plus configured extra hosts and include/exclude patterns.
    /// The seed's authority is always allowed.
    pub fn new(seed: &Url, hosts: &[String], includes: &[String], excludes: &[String]) -> Self {
        let mut allowed = Vec::new();
        if let Some(auth) = authority(seed) {
            allowed.push(HostSpec::Authority(auth));
        }
        for h in hosts {
            let h = h.trim();
            if h.is_empty() {
                continue;
            }
            if h.contains(':') {
                allowed.push(HostSpec::Authority(h.to_string()));
            } else {
                allowed.push(HostSpec::Host(h.to_string()));
            }
        }
        Self {
            allowed,
            includes: includes.iter().filter(|p| !p.is_empty()).cloned().collect(),
            excludes: excludes.iter().filter(|p| !p.is_empty()).cloned().collect(),
        }
    }

    /// The configured allowed host / `host:port` authority specs as plain strings — for handing the
    /// scope to the out-of-process Tier-5 sidecar so IT can enforce scope client-side via CDP
    /// interception (P19, criterion 3). Include/exclude substring patterns are applied by the core
    /// crawler on the URLs the sidecar surfaces, so only the authority allowlist crosses the wire.
    pub fn allowed_specs(&self) -> Vec<String> {
        self.allowed
            .iter()
            .map(|s| match s {
                HostSpec::Host(h) => h.clone(),
                HostSpec::Authority(a) => a.clone(),
            })
            .collect()
    }

    /// Is `url` within scope — allowed authority AND include-any (if any) AND exclude-none?
    pub fn in_scope(&self, url: &Url) -> bool {
        if !matches!(url.scheme(), "http" | "https") {
            return false;
        }
        let Some(host) = url.host_str() else {
            return false;
        };
        let Some(auth) = authority(url) else {
            return false;
        };
        let host_ok = self.allowed.iter().any(|spec| match spec {
            HostSpec::Host(h) => h.eq_ignore_ascii_case(host),
            HostSpec::Authority(a) => a.eq_ignore_ascii_case(&auth),
        });
        if !host_ok {
            return false;
        }

        let s = url.as_str();
        if !self.includes.is_empty() && !self.includes.iter().any(|p| s.contains(p.as_str())) {
            return false;
        }
        if self.excludes.iter().any(|p| s.contains(p.as_str())) {
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn seed_authority_is_in_scope_but_other_ports_are_not() {
        let scope = Scope::new(&u("http://127.0.0.1:8080/"), &[], &[], &[]);
        assert!(scope.in_scope(&u("http://127.0.0.1:8080/a")));
        // same host, different port → off-scope (cross-origin boundary).
        assert!(!scope.in_scope(&u("http://127.0.0.1:9090/a")));
        // different host → off-scope.
        assert!(!scope.in_scope(&u("http://evil.com/")));
    }

    #[test]
    fn host_only_spec_matches_any_port() {
        let scope = Scope::new(&u("http://a.com/"), &["b.com".to_string()], &[], &[]);
        assert!(scope.in_scope(&u("http://b.com:1234/x")));
        assert!(scope.in_scope(&u("http://a.com/")));
    }

    #[test]
    fn include_exclude_patterns() {
        let scope = Scope::new(
            &u("http://a.com/"),
            &[],
            &["/app/".to_string()],
            &["/admin".to_string()],
        );
        assert!(scope.in_scope(&u("http://a.com/app/page")));
        assert!(!scope.in_scope(&u("http://a.com/other"))); // fails include
        assert!(!scope.in_scope(&u("http://a.com/app/admin"))); // hits exclude
    }
}
