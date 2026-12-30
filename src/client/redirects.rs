//! Redirects of requests that carry the API key.
//!
//! VirusTotal answers some downloads with a redirect to a signed address on a storage
//! host. `reqwest` drops `Authorization` when the host changes, but it doesn't know that
//! `x-apikey` is a credential, so the host change is handled here.

use super::{Client, same_origin};
use crate::error::{Error, Result};
use reqwest::header::{ACCEPT, HeaderValue, LOCATION, USER_AGENT};
use reqwest::redirect::Policy;
use reqwest::{Client as ReqwestClient, Method, RequestBuilder, Response};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use url::Url;

const MAX_REDIRECTS: usize = 10;

/// HTTP clients that are built when they are first needed.
#[derive(Default)]
pub(super) struct Transports {
    /// Uploads, see [`Client::upload_client`]
    pub(super) upload: OnceLock<ReqwestClient>,
    /// Requests with the API key, stops before a redirect to another host
    keyed: OnceLock<ReqwestClient>,
    /// Continues such a redirect without the API key or any custom header
    keyless: OnceLock<ReqwestClient>,
}

impl Client {
    /// The client for requests that carry the API key.
    pub(super) fn keyed_client(&self) -> Result<ReqwestClient> {
        if !self.follow_redirects {
            return Ok(self.http_client.clone());
        }
        cached(&self.transports.keyed, || {
            let redirects = Policy::custom(|attempt| {
                if attempt.previous().len() > MAX_REDIRECTS {
                    attempt.error("too many redirects")
                } else if keeps_key(attempt.url(), &attempt.previous()[0]) {
                    attempt.follow()
                } else {
                    attempt.stop()
                }
            });
            self.http_client_builder().redirect(redirects)
        })
    }

    fn keyless_client(&self) -> Result<ReqwestClient> {
        cached(&self.transports.keyless, || {
            let builder = ReqwestClient::builder()
                .referer(false)
                .redirect(Policy::limited(MAX_REDIRECTS));
            match self.headers.get(USER_AGENT) {
                Some(agent) => builder.user_agent(agent.clone()),
                None => builder.user_agent(super::USER_AGENT_NAME),
            }
        })
    }

    /// Send a request that carries the API key. A redirect to another host is followed
    /// without the key when it is a read. A write is refused there: its body can hold a
    /// password, and the other host's answer says nothing about whether it went through.
    pub(super) async fn send_keyed(&self, request: RequestBuilder) -> Result<Response> {
        let (client, request) = request.build_split();
        let request = request?;
        let read = request.method() == Method::GET;
        let accept = request.headers().get(ACCEPT).cloned();
        let started = Instant::now();
        let response = client.execute(request).await?;
        if !self.follow_redirects {
            return Ok(response);
        }
        match redirect_target(&response) {
            None => Ok(response),
            Some(url) if read => {
                // Both requests share the caller's timeout.
                let left = self.timeout.saturating_sub(started.elapsed());
                self.get_without_key(url, accept, left).await
            }
            Some(_) => Err(Error::bad_request("Request redirected to another host")),
        }
    }

    async fn get_without_key(
        &self,
        url: Url,
        accept: Option<HeaderValue>,
        timeout: Duration,
    ) -> Result<Response> {
        let mut request = self.keyless_client()?.get(url).timeout(timeout);
        if let Some(accept) = accept {
            request = request.header(ACCEPT, accept);
        }
        Ok(request.send().await?)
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

/// Whether a redirect stays on the host that the key was meant for. Another port is
/// another service, except when a host moves from plain HTTP to HTTPS.
fn keeps_key(next: &Url, first: &Url) -> bool {
    let upgrade = first.scheme() == "http"
        && next.scheme() == "https"
        && first.port().is_none()
        && next.port().is_none()
        && first.host() == next.host();
    same_origin(next, first) || upgrade
}

/// Where a reply points that the keyed client did not follow.
fn redirect_target(response: &Response) -> Option<Url> {
    if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = response.headers().get(LOCATION)?.to_str().ok()?;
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
}
