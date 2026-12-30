//! Which web pages may talk to the HTTP server.
//!
//! A browser names the page that sends a request in `Origin`. Without this check any
//! website could reach a server on the visitor's own machine through DNS rebinding.
//! Programs other than browsers send no `Origin` and aren't affected.

use crate::mcp::McpResult;
use std::sync::Arc;
use url::{Host, Url};

/// Pages on `localhost` or a loopback address, and any origins that the operator listed.
#[derive(Clone, Debug, Default)]
pub(super) struct AllowedOrigins(Arc<[String]>);

impl AllowedOrigins {
    pub(super) fn new(origins: &[String]) -> McpResult<Self> {
        let origins = origins
            .iter()
            .map(|origin| {
                let url = Url::parse(origin)
                    .map_err(|error| anyhow::anyhow!("Invalid allowed origin {origin}: {error}"))?;
                let bare = url.path() == "/" && url.query().is_none() && url.fragment().is_none();
                if !matches!(url.scheme(), "http" | "https") || !bare {
                    anyhow::bail!("An allowed origin looks like https://app.example.com: {origin}");
                }
                Ok(url.origin().ascii_serialization())
            })
            .collect::<McpResult<Vec<_>>>()?;
        Ok(Self(origins.into()))
    }

    /// Whether the operator listed this origin.
    pub(super) fn lists(&self, origin: &[u8]) -> bool {
        parse(origin).is_some_and(|url| self.0.contains(&url.origin().ascii_serialization()))
    }

    /// Whether the operator listed this origin or it is `localhost` or a loopback address.
    pub(super) fn allows(&self, origin: &[u8]) -> bool {
        let Some(url) = parse(origin) else {
            return false;
        };
        let loopback = match url.host() {
            Some(Host::Domain(domain)) => domain == "localhost",
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        };
        loopback || self.lists(origin)
    }
}

fn parse(origin: &[u8]) -> Option<Url> {
    let url = Url::parse(std::str::from_utf8(origin).ok()?).ok()?;
    matches!(url.scheme(), "http" | "https").then_some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_and_listed_pages_are_allowed() {
        let listed = AllowedOrigins::new(&["https://app.example.com/".to_string()]).unwrap();
        for origin in [
            "http://localhost:6274",
            "http://127.0.0.1:3000",
            "https://[::1]",
            "https://app.example.com",
            "https://app.example.com:443",
        ] {
            assert!(listed.allows(origin.as_bytes()), "{origin}");
            let local = !origin.contains("example.com");
            assert_eq!(listed.lists(origin.as_bytes()), !local, "{origin}");
        }
        for origin in [
            "null",
            "",
            "https://evil.example",
            "http://app.example.com",
            "https://app.example.com:8443",
            "https://app.example.com.evil.example",
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
            "http://192.168.1.10",
            "file:///etc/passwd",
        ] {
            assert!(!listed.allows(origin.as_bytes()), "{origin}");
        }
        assert!(!listed.allows(b"\xff"));
        assert!(!AllowedOrigins::default().allows(b"https://app.example.com"));
    }

    #[test]
    fn a_wildcard_or_page_address_is_not_an_origin() {
        for origin in [
            "*",
            "app.example.com",
            "https://app.example.com/page",
            "file:///",
        ] {
            assert!(
                AllowedOrigins::new(&[origin.to_string()]).is_err(),
                "{origin}"
            );
        }
    }
}
