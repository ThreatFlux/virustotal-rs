//! Where requests that carry the API key may go, at first and after a redirect.
//!
//! VirusTotal answers some downloads with a redirect to a signed address on a storage
//! host. `reqwest` drops `Authorization` when the host changes, but it doesn't know that
//! `x-apikey` is a credential, so the host change is handled here.

use super::{Client, same_origin};
use crate::error::{Error, Result};
use reqwest::header::{ACCEPT, LOCATION, USER_AGENT};
use reqwest::redirect::Policy;
use reqwest::{Client as ReqwestClient, Method, Request, RequestBuilder, Response};
use std::sync::OnceLock;
use std::time::Instant;
use url::Url;

const MAX_REDIRECTS: usize = 10;

/// HTTP clients that are built when they are first needed.
#[derive(Default)]
pub(super) struct Transports {
    /// Uploads, see [`Client::upload_client`]
    pub(super) upload: OnceLock<ReqwestClient>,
    /// Reads with the API key, whose redirects are followed one by one
    reads: OnceLock<ReqwestClient>,
    /// Writes with the API key, refuses a redirect to another host
    writes: OnceLock<ReqwestClient>,
    /// Reads on another host, without the API key or custom headers. Only the user agent
    /// goes along, also one that the caller chose.
    keyless: OnceLock<ReqwestClient>,
}

impl Client {
    /// Start a request that carries the API key. An endpoint can be a whole address, so
    /// one outside the configured service is refused before the key is attached.
    pub(super) fn keyed_request(&self, method: Method, endpoint: &str) -> Result<RequestBuilder> {
        let url = self
            .base_url
            .join(endpoint)
            .map_err(|e| Error::bad_request(format!("Invalid endpoint: {e}")))?;
        if !keeps_key(&url, &self.base_url) {
            return Err(Error::bad_request(
                "Endpoint is not on the configured service",
            ));
        }
        Ok(self
            .keyed_client(&method)?
            .request(method, url)
            .header("x-apikey", self.api_key_header.clone()))
    }

    /// The client for requests that carry the API key.
    fn keyed_client(&self, method: &Method) -> Result<ReqwestClient> {
        if !self.follow_redirects {
            return Ok(self.http_client.clone());
        }
        if method == Method::GET {
            return cached(&self.transports.reads, || {
                self.http_client_builder().redirect(Policy::none())
            });
        }
        // The body of a write can hold a password, and another host's answer says
        // nothing about whether the write went through.
        cached(&self.transports.writes, || {
            let redirects = Policy::custom(|attempt| {
                if attempt.previous().len() > MAX_REDIRECTS {
                    attempt.error("too many redirects")
                } else if write_may_follow(attempt.url(), attempt.previous()) {
                    attempt.follow()
                } else {
                    attempt.error("write redirected to another host")
                }
            });
            self.http_client_builder().redirect(redirects)
        })
    }

    /// The client for another host. It never had the API key or the custom headers, but it
    /// keeps the user agent, so a name that the caller put there is sent to that host.
    fn keyless_client(&self) -> Result<ReqwestClient> {
        cached(&self.transports.keyless, || {
            let builder = ReqwestClient::builder().redirect(Policy::none());
            match self.headers.get(USER_AGENT) {
                Some(agent) => builder.user_agent(agent.clone()),
                None => builder.user_agent(super::USER_AGENT_NAME),
            }
        })
    }

    /// Send a request that carries the API key.
    pub(super) async fn send_keyed(&self, request: RequestBuilder) -> Result<Response> {
        let (client, request) = request.build_split();
        let request = request?;
        if self.follow_redirects && request.method() == Method::GET {
            self.read(client, request).await
        } else {
            Ok(client.execute(request).await?)
        }
    }

    /// Read an address that the API handed out, such as a signed download URL. The API key
    /// is never sent. Custom headers go only to the configured service, apart from the user
    /// agent, which goes along to any host.
    pub(crate) async fn read_address(&self, address: &str) -> Result<Response> {
        let url = Url::parse(address)
            .map_err(|_| Error::bad_request("The service sent an invalid address"))?;
        let client = if keeps_key(&url, &self.base_url) {
            self.keyed_client(&Method::GET)?
        } else {
            self.keyless_client()?
        };
        let request = client.get(url).timeout(self.timeout).build()?;
        self.read(client, request).await
    }

    /// Follow the redirects of a read. Once the host changes, leave the key and the custom
    /// headers behind for good, apart from the user agent. The redirect limit and the
    /// timeout cover all hosts together.
    async fn read(&self, mut client: ReqwestClient, mut request: Request) -> Result<Response> {
        let started = Instant::now();
        for _ in 0..=MAX_REDIRECTS {
            let mut next = Request::new(Method::GET, request.url().clone());
            *next.headers_mut() = request.headers().clone();
            let response = client.execute(request).await?;
            let Some(url) = redirect_target(&response) else {
                return Ok(response);
            };
            if !keeps_key(&url, next.url()) {
                client = self.keyless_client()?;
                let accept = next.headers_mut().remove(ACCEPT);
                *next.headers_mut() = accept.map(|value| (ACCEPT, value)).into_iter().collect();
            }
            *next.url_mut() = url;
            *next.timeout_mut() = Some(self.timeout.saturating_sub(started.elapsed()));
            request = next;
        }
        Err(Error::bad_request("Too many redirects"))
    }
}

pub(super) fn cached(
    cell: &OnceLock<ReqwestClient>,
    builder: impl FnOnce() -> reqwest::ClientBuilder,
) -> Result<ReqwestClient> {
    if let Some(client) = cell.get() {
        return Ok(client.clone());
    }
    let client = builder().build()?;
    Ok(cell.get_or_init(|| client).clone())
}

/// Whether an address stays on the host that the key was meant for. Another port is
/// another service, except when a host moves from plain HTTP to HTTPS.
fn keeps_key(next: &Url, from: &Url) -> bool {
    let upgrade = from.scheme() == "http"
        && next.scheme() == "https"
        && from.port().is_none()
        && next.port().is_none()
        && from.host() == next.host();
    same_origin(next, from) || upgrade
}

/// Whether a write goes on to `next`. Like a read, it is judged by the hop just before.
fn write_may_follow(next: &Url, previous: &[Url]) -> bool {
    previous.last().is_some_and(|from| keeps_key(next, from))
}

/// Where a reply points, if it is a redirect.
fn redirect_target(response: &Response) -> Option<Url> {
    if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = response.headers().get(LOCATION)?;
    let location = std::str::from_utf8(location.as_bytes()).ok()?;
    response.url().join(location).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_stays_on_its_host() {
        let kept = |next: &str, first: &str| {
            keeps_key(&Url::parse(next).unwrap(), &Url::parse(first).unwrap())
        };
        let api = "https://www.virustotal.com/api/v3/feeds/files/1";
        assert!(kept("https://www.virustotal.com/moved", api));
        assert!(kept("https://www.virustotal.com:443/moved", api));
        assert!(kept("https://proxy.test/a", "http://proxy.test/a"));
        assert!(!kept("http://www.virustotal.com/moved", api));
        assert!(!kept("https://www.virustotal.com:8443/moved", api));
        assert!(!kept("https://virustotal.com/moved", api));
        assert!(!kept("https://www.virustotal.com.other.test/", api));
        assert!(!kept("https://www.virustotal.com@other.test/", api));
        assert!(!kept("https://storage.googleapis.com/signed", api));
        assert!(!kept("https://proxy.test/a", "http://proxy.test:8080/a"));
    }

    #[test]
    fn a_write_never_goes_back_from_https_to_http() {
        let urls = |hops: &[&str]| -> Vec<Url> {
            let parsed = hops.iter().map(|hop| Url::parse(hop).unwrap());
            parsed.collect()
        };
        let follows =
            |hops: &[&str], next: &str| write_may_follow(&Url::parse(next).unwrap(), &urls(hops));
        let (http, https) = ("http://proxy.test/a", "https://proxy.test/a");
        assert!(follows(&[http], "http://proxy.test/b"));
        assert!(follows(&[http], https));
        assert!(follows(&[http, https], "https://proxy.test/b"));
        assert!(!follows(&[http, https], "http://proxy.test/b"));
        assert!(!follows(&[https], http));
        assert!(!follows(&[http], "https://other.test/a"));
        assert!(!follows(&[], https));
    }
}
