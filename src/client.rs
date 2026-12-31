use crate::auth::{ApiKey, ApiTier};
use crate::error::{ApiErrorResponse, Error, Result};
use crate::objects::{Collection, unwrap_object};
use crate::rate_limit::RateLimiter;
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::redirect::Policy;
use reqwest::{Client as ReqwestClient, Method, RequestBuilder, Response};
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;
use std::time::Duration;
use url::Url;

mod redirects;

use redirects::{Transports, cached};

const BASE_URL: &str = "https://www.virustotal.com/api/v3/";
const USER_AGENT_NAME: &str = concat!("virustotal-rs/", env!("CARGO_PKG_VERSION"));
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const LARGE_UPLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);

#[derive(Clone)]
pub struct Client {
    http_client: ReqwestClient,
    api_key: ApiKey,
    rate_limiter: RateLimiter,
    base_url: Url,
    timeout: Duration,
    /// Whether the caller chose the timeout
    explicit_timeout: bool,
    /// Clients that treat redirects differently, built when first needed
    transports: Arc<Transports>,
    /// Off for the GTI client, which reads its redirects itself
    follow_redirects: bool,
    headers: HeaderMap,
    api_key_header: HeaderValue,
}

impl Client {
    pub fn new(api_key: ApiKey, tier: ApiTier) -> Result<Self> {
        let mut api_key_header = HeaderValue::from_str(api_key.as_str())
            .map_err(|_| Error::bad_request("API key is not a valid HTTP header value"))?;
        api_key_header.set_sensitive(true);
        let http_client = ReqwestClient::builder()
            // An address can hold an archive password or a signature.
            .referer(false)
            .timeout(DEFAULT_TIMEOUT)
            .user_agent(USER_AGENT_NAME)
            .build()
            .map_err(Error::from)?;

        let base_url = Url::parse(BASE_URL).expect("Invalid base URL");
        let rate_limiter = RateLimiter::new(tier);

        Ok(Self {
            http_client,
            api_key,
            rate_limiter,
            base_url,
            timeout: DEFAULT_TIMEOUT,
            explicit_timeout: false,
            transports: Arc::default(),
            follow_redirects: true,
            headers: HeaderMap::new(),
            api_key_header,
        })
    }

    /// Name your integration on every request, as a name and version such as "MyTIP/1.0".
    ///
    /// Google Threat Intelligence adds its verdict (`gti_assessment`) to file, URL,
    /// domain, and IP address reports only for requests that name a tool.
    pub fn with_tool(mut self, tool: &str) -> Result<Self> {
        self.headers.insert("x-tool", tool_header(tool)?);
        self.rebuild_http_client()?;
        Ok(self)
    }

    /// Build a GTI client with an integration identifier such as "MyTIP/1.0".
    #[cfg(feature = "gti")]
    pub fn gti(&self, tool: &str) -> Result<crate::gti::GtiClient> {
        let mut client = self.clone();
        client.headers.insert("x-tool", tool_header(tool)?);
        client.http_client = ReqwestClient::builder()
            // An address can hold an archive password or a signature.
            .referer(false)
            .user_agent(USER_AGENT_NAME)
            .redirect(reqwest::redirect::Policy::none())
            .default_headers(client.headers.clone())
            .connect_timeout(self.timeout)
            .build()?;
        client.follow_redirects = false;
        Ok(crate::gti::GtiClient(client))
    }

    #[cfg(feature = "gti")]
    pub(crate) async fn gti_page(&self, endpoint: &str) -> Result<Response> {
        let request = self.prepare_raw_request(Method::GET, endpoint).await?;
        Self::check_gti_response(request.timeout(self.timeout).send().await?)
    }

    #[cfg(feature = "gti")]
    pub(crate) async fn gti_delta(&self, endpoint: &str) -> Result<(Response, Duration)> {
        // Start the header deadline after rate limiting. The body is timed per chunk.
        let request = self.prepare_raw_request(Method::GET, endpoint).await?;
        let response = tokio::time::timeout(self.timeout, request.send())
            .await
            .map_err(|_| Error::TransientError)??;
        Ok((Self::check_gti_response(response)?, self.timeout))
    }

    #[cfg(feature = "gti")]
    fn check_gti_response(response: Response) -> Result<Response> {
        match response.status().as_u16() {
            200 => Ok(response),
            401 => Err(Error::WrongCredentials),
            403 => Err(Error::Forbidden),
            404 => Err(Error::NotFound),
            429 => Err(Error::TooManyRequests),
            500..=599 => Err(Error::TransientError),
            status => Err(Error::bad_request(format!("GTI HTTP {status}"))),
        }
    }

    /// The HTTP client for addresses outside the API, such as a signed download URL.
    /// Its requests don't carry the API key, but they do carry your custom headers.
    pub fn http_client(&self) -> &ReqwestClient {
        &self.http_client
    }

    pub fn api_key(&self) -> &str {
        self.api_key.as_str()
    }

    pub fn base_url(&self) -> &str {
        self.base_url.as_str()
    }

    #[cfg(feature = "gti")]
    pub(crate) fn request_timeout(&self) -> Duration {
        self.timeout
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Result<Self> {
        self.timeout = timeout;
        self.explicit_timeout = true;
        self.rebuild_http_client()?;
        Ok(self)
    }

    pub(crate) fn with_headers(mut self, headers: HeaderMap) -> Result<Self> {
        if headers.keys().any(|name| {
            matches!(
                name.as_str(),
                "x-apikey" | "authorization" | "host" | "content-length"
            )
        }) {
            return Err(Error::bad_request(
                "Custom headers cannot override credentials, host, or content length",
            ));
        }
        self.headers = headers;
        self.rebuild_http_client()?;
        Ok(self)
    }

    fn rebuild_http_client(&mut self) -> Result<()> {
        self.http_client = self.http_client_builder().build()?;
        self.transports = Arc::default();
        Ok(())
    }

    fn http_client_builder(&self) -> reqwest::ClientBuilder {
        ReqwestClient::builder()
            // An address can hold an archive password or a signature.
            .referer(false)
            .timeout(self.timeout)
            .user_agent(USER_AGENT_NAME)
            .default_headers(self.headers.clone())
    }

    pub fn with_base_url(mut self, base_url: &str) -> Result<Self> {
        self.base_url = Url::parse(base_url)
            .map_err(|e| Error::bad_request(format!("Invalid base URL: {}", e)))?;
        self.transports = Arc::default();
        Ok(self)
    }

    pub async fn get<T>(&self, endpoint: &str) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let response = self.request(Method::GET, endpoint, None::<()>).await?;
        self.parse_response(response).await
    }

    pub async fn post<B, T>(&self, endpoint: &str, body: &B) -> Result<T>
    where
        B: Serialize,
        T: DeserializeOwned,
    {
        let response = self.request(Method::POST, endpoint, Some(body)).await?;
        self.parse_response(response).await
    }

    pub async fn post_form<T>(
        &self,
        endpoint: &str,
        form: &std::collections::HashMap<&str, &str>,
    ) -> Result<T>
    where
        T: DeserializeOwned,
    {
        self.rate_limiter.check_rate_limit().await?;

        let url = self
            .base_url
            .join(endpoint)
            .map_err(|e| Error::bad_request(format!("Invalid endpoint: {}", e)))?;

        let request = self
            .keyed_client(&Method::POST)?
            .request(Method::POST, url)
            .header("x-apikey", self.api_key_header.clone())
            .header("Accept", "application/json")
            .form(form);

        let response = self.send_keyed(request).await?;
        self.parse_response(response).await
    }

    pub async fn put<B, T>(&self, endpoint: &str, body: &B) -> Result<T>
    where
        B: Serialize,
        T: DeserializeOwned,
    {
        let response = self.request(Method::PUT, endpoint, Some(body)).await?;
        self.parse_response(response).await
    }

    /// Get one object and take it out of its `data` envelope.
    pub(crate) async fn get_object<T>(&self, endpoint: &str) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let reply = self.get(endpoint).await?;
        Ok(serde_json::from_value(unwrap_object(reply))?)
    }

    /// Get the objects of a relationship. A relationship to one object holds that object
    /// instead of a list, or `null`.
    pub(crate) async fn get_related<T>(&self, endpoint: &str) -> Result<Collection<T>>
    where
        T: DeserializeOwned,
    {
        let mut reply: serde_json::Value = self.get(endpoint).await?;
        if let Some(data) = reply.get_mut("data") {
            *data = match data.take() {
                serde_json::Value::Null => serde_json::json!([]),
                one @ serde_json::Value::Object(_) => serde_json::json!([one]),
                many => many,
            };
        }
        Ok(serde_json::from_value(reply)?)
    }

    /// Post a body and take the object in the reply out of its `data` envelope.
    pub(crate) async fn post_object<B, T>(&self, endpoint: &str, body: &B) -> Result<T>
    where
        B: Serialize,
        T: DeserializeOwned,
    {
        let reply = self.post(endpoint, body).await?;
        Ok(serde_json::from_value(unwrap_object(reply))?)
    }

    /// Patch an object and take the updated one out of its `data` envelope.
    pub(crate) async fn patch_object<B, T>(&self, endpoint: &str, body: &B) -> Result<T>
    where
        B: Serialize,
        T: DeserializeOwned,
    {
        let reply = self.patch(endpoint, body).await?;
        Ok(serde_json::from_value(unwrap_object(reply))?)
    }

    /// Patch where only success matters. See [`Self::post_no_content`].
    pub(crate) async fn patch_no_content<B>(&self, endpoint: &str, body: &B) -> Result<()>
    where
        B: Serialize,
    {
        let response = self.request(Method::PATCH, endpoint, Some(body)).await?;
        if response.status().is_success() {
            Ok(())
        } else {
            self.handle_error_response(response).await
        }
    }

    /// Post a body where only success matters. The API answers such writes with an
    /// empty body, `{}` or the changed objects, so the reply isn't decoded: a write
    /// that went through must not be reported as a failure.
    pub(crate) async fn post_no_content<B>(&self, endpoint: &str, body: &B) -> Result<()>
    where
        B: Serialize,
    {
        let response = self.request(Method::POST, endpoint, Some(body)).await?;
        if response.status().is_success() {
            Ok(())
        } else {
            self.handle_error_response(response).await
        }
    }

    pub async fn delete(&self, endpoint: &str) -> Result<()> {
        let response = self.request(Method::DELETE, endpoint, None::<()>).await?;
        if response.status().is_success() {
            Ok(())
        } else {
            self.handle_error_response(response).await
        }
    }

    pub async fn delete_with_header(
        &self,
        endpoint: &str,
        header_name: &str,
        header_value: &str,
    ) -> Result<()> {
        let response = self
            .send_delete_with_header(endpoint, header_name, header_value)
            .await?;
        if response.status().is_success() {
            Ok(())
        } else {
            self.handle_error_response(response).await
        }
    }

    /// Delete with an extra header and read the object that the API answers with, if any.
    pub(crate) async fn delete_object_with_header<T>(
        &self,
        endpoint: &str,
        header_name: &str,
        header_value: &str,
    ) -> Result<Option<T>>
    where
        T: DeserializeOwned,
    {
        let response = self
            .send_delete_with_header(endpoint, header_name, header_value)
            .await?;
        if !response.status().is_success() {
            return self.handle_error_response(response).await;
        }
        let text = response.text().await?;
        if text.trim().is_empty() {
            return Ok(None);
        }
        let reply = serde_json::from_str(&text)?;
        Ok(Some(serde_json::from_value(unwrap_object(reply))?))
    }

    async fn send_delete_with_header(
        &self,
        endpoint: &str,
        header_name: &str,
        header_value: &str,
    ) -> Result<Response> {
        if matches!(
            header_name.to_ascii_lowercase().as_str(),
            "x-apikey" | "authorization" | "host" | "content-length"
        ) {
            return Err(Error::bad_request(
                "Request headers cannot override credentials, host, or content length",
            ));
        }
        self.rate_limiter.check_rate_limit().await?;

        let url = self
            .base_url
            .join(endpoint)
            .map_err(|e| Error::bad_request(format!("Invalid endpoint: {}", e)))?;

        let request = self
            .keyed_client(&Method::DELETE)?
            .request(Method::DELETE, url)
            .header("x-apikey", self.api_key_header.clone())
            .header("Accept", "application/json")
            .header(header_name, header_value);

        self.send_keyed(request).await
    }

    pub async fn patch<B, T>(&self, endpoint: &str, body: &B) -> Result<T>
    where
        B: Serialize,
        T: DeserializeOwned,
    {
        let response = self.request(Method::PATCH, endpoint, Some(body)).await?;
        self.parse_response(response).await
    }

    pub async fn delete_with_body<B>(&self, endpoint: &str, body: &B) -> Result<()>
    where
        B: Serialize,
    {
        let response = self.request(Method::DELETE, endpoint, Some(body)).await?;
        if response.status().is_success() {
            Ok(())
        } else {
            self.handle_error_response(response).await
        }
    }

    pub async fn get_raw(&self, endpoint: &str) -> Result<String> {
        let response = self.request_raw(Method::GET, endpoint).await?;
        if response.status().is_success() {
            response.text().await.map_err(Error::from)
        } else {
            self.handle_error_response(response).await
        }
    }

    pub async fn get_bytes(&self, endpoint: &str) -> Result<Vec<u8>> {
        let response = self.request_raw(Method::GET, endpoint).await?;
        if response.status().is_success() {
            response
                .bytes()
                .await
                .map_err(Error::from)
                .map(|b| b.to_vec())
        } else {
            self.handle_error_response(response).await
        }
    }

    pub async fn post_multipart<T>(
        &self,
        endpoint: &str,
        form: reqwest::multipart::Form,
    ) -> Result<T>
    where
        T: DeserializeOwned,
    {
        self.send_multipart(endpoint, form, self.timeout).await
    }

    /// Upload to a one-time URL for files over 32 MB. The default timeout covers the
    /// whole transfer and is too short for these, so it is raised here. A timeout the
    /// caller chose is kept.
    pub(crate) async fn post_large_multipart<T>(
        &self,
        upload_url: &str,
        form: reqwest::multipart::Form,
    ) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let timeout = self.large_upload_timeout();
        self.send_multipart(upload_url, form, timeout).await
    }

    fn large_upload_timeout(&self) -> Duration {
        if self.explicit_timeout {
            self.timeout
        } else {
            LARGE_UPLOAD_TIMEOUT
        }
    }

    /// Resolve an upload address, and refuse one that isn't VirusTotal's or the
    /// configured service: the request carries the API key and the file.
    fn upload_destination(&self, endpoint: &str) -> Result<Url> {
        let mut url = self
            .base_url
            .join(endpoint)
            .map_err(|e| Error::bad_request(format!("Invalid endpoint: {}", e)))?;
        // The reference shows upload addresses that start with http.
        if url.scheme() == "http" && is_virustotal(&url) && !same_origin(&url, &self.base_url) {
            url.set_scheme("https")
                .map_err(|()| Error::bad_request("Invalid upload address"))?;
        }
        if trusted_upload(&url, &self.base_url) {
            Ok(url)
        } else {
            Err(Error::bad_request(
                "Upload address is not on VirusTotal or the configured service",
            ))
        }
    }

    /// Ask for a one-time upload address. The request can hold an archive password, so
    /// it follows the same rules as the upload itself.
    pub(crate) async fn get_upload_url<T>(&self, endpoint: &str) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let url = self.upload_destination(endpoint)?;
        self.rate_limiter.check_rate_limit().await?;

        let request = self
            .upload_client()?
            .request(Method::GET, url)
            .header("x-apikey", self.api_key_header.clone())
            .header("Accept", "application/json")
            .timeout(self.timeout);

        let response = request.send().await.map_err(Error::from)?;
        self.parse_response(response).await
    }

    /// Like the ordinary HTTP client, but it refuses a redirect to another service.
    fn upload_client(&self) -> Result<ReqwestClient> {
        cached(&self.transports.upload, || {
            let base = self.base_url.clone();
            let redirects = Policy::custom(move |attempt| {
                if attempt.previous().len() > 5 {
                    attempt.error("too many redirects")
                } else if trusted_upload(attempt.url(), &base) {
                    attempt.follow()
                } else {
                    attempt.error("upload redirected to another service")
                }
            });
            self.http_client_builder().redirect(redirects)
        })
    }

    async fn send_multipart<T>(
        &self,
        endpoint: &str,
        form: reqwest::multipart::Form,
        timeout: Duration,
    ) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let url = self.upload_destination(endpoint)?;
        self.rate_limiter.check_rate_limit().await?;

        let request = self
            .upload_client()?
            .request(Method::POST, url)
            .header("x-apikey", self.api_key_header.clone())
            .header("Accept", "application/json")
            .timeout(timeout)
            .multipart(form);

        let response = request.send().await.map_err(Error::from)?;
        self.parse_response(response).await
    }

    pub(crate) async fn request<B>(
        &self,
        method: Method,
        endpoint: &str,
        body: Option<B>,
    ) -> Result<Response>
    where
        B: Serialize,
    {
        self.rate_limiter.check_rate_limit().await?;

        let url = self
            .base_url
            .join(endpoint)
            .map_err(|e| Error::bad_request(format!("Invalid endpoint: {}", e)))?;

        let mut request = self.build_request(method, url)?;

        if let Some(body) = body {
            request = request.json(&body);
        }

        self.send_keyed(request).await
    }

    async fn request_raw(&self, method: Method, endpoint: &str) -> Result<Response> {
        let request = self.prepare_raw_request(method, endpoint).await?;
        self.send_keyed(request).await
    }

    async fn prepare_raw_request(&self, method: Method, endpoint: &str) -> Result<RequestBuilder> {
        self.rate_limiter.check_rate_limit().await?;

        let url = self
            .base_url
            .join(endpoint)
            .map_err(|e| Error::bad_request(format!("Invalid endpoint: {}", e)))?;

        self.build_request_raw(method, url)
    }

    fn build_request(&self, method: Method, url: Url) -> Result<RequestBuilder> {
        Ok(self
            .build_request_raw(method, url)?
            // The GTI client has no default deadline because it streams packages.
            .timeout(self.timeout)
            .header("Accept", "application/json"))
    }

    fn build_request_raw(&self, method: Method, url: Url) -> Result<RequestBuilder> {
        Ok(self
            .keyed_client(&method)?
            .request(method, url)
            .header("x-apikey", self.api_key_header.clone()))
    }

    pub(crate) async fn parse_response<T>(&self, response: Response) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let status = response.status();

        if status.is_success() {
            let text = response.text().await.map_err(Error::from)?;
            serde_json::from_str(&text).map_err(Error::Json)
        } else {
            self.handle_error_response(response).await
        }
    }

    async fn handle_error_response<T>(&self, response: Response) -> Result<T> {
        let status = response.status();
        let text = response.text().await.map_err(Error::from)?;

        if let Ok(error_response) = serde_json::from_str::<ApiErrorResponse>(&text) {
            Err(Error::from_response(status, error_response.error))
        } else {
            Err(Error::unknown(format!(
                "HTTP {}: {}",
                status,
                text.chars().take(200).collect::<String>()
            )))
        }
    }
}

fn same_origin(url: &Url, base: &Url) -> bool {
    url.origin() == base.origin()
}

fn is_virustotal(url: &Url) -> bool {
    url.domain()
        .is_some_and(|host| host == "virustotal.com" || host.ends_with(".virustotal.com"))
}

fn trusted_upload(url: &Url, base: &Url) -> bool {
    same_origin(url, base) || (url.scheme() == "https" && is_virustotal(url))
}

fn tool_header(tool: &str) -> Result<HeaderValue> {
    let named = tool
        .split_once('/')
        .is_some_and(|(name, version)| !name.trim().is_empty() && !version.trim().is_empty());
    if !named {
        return Err(Error::bad_request("Expected integration name/version"));
    }
    HeaderValue::from_str(tool).map_err(|_| Error::bad_request("Invalid integration identifier"))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ApiResponse<T> {
    pub data: T,
}

#[derive(Debug, Clone)]
pub struct ClientBuilder {
    api_key: Option<ApiKey>,
    tier: ApiTier,
    timeout: Option<Duration>,
    base_url: Option<String>,
    tool: Option<String>,
}

impl ClientBuilder {
    pub fn new() -> Self {
        Self {
            api_key: None,
            tier: ApiTier::Public,
            timeout: None,
            base_url: None,
            tool: None,
        }
    }

    pub fn api_key(mut self, key: impl Into<ApiKey>) -> Self {
        self.api_key = Some(key.into());
        self
    }

    pub fn tier(mut self, tier: ApiTier) -> Self {
        self.tier = tier;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = Some(url.into());
        self
    }

    /// Name your integration on every request. See [`Client::with_tool`].
    pub fn tool(mut self, tool: impl Into<String>) -> Self {
        self.tool = Some(tool.into());
        self
    }

    pub fn build(self) -> Result<Client> {
        let api_key = self
            .api_key
            .ok_or_else(|| Error::bad_request("API key is required"))?;

        let mut client = Client::new(api_key, self.tier)?;

        if let Some(timeout) = self.timeout {
            client = client.with_timeout(timeout)?;
        }

        if let Some(base_url) = self.base_url {
            client = client.with_base_url(&base_url)?;
        }

        if let Some(tool) = self.tool {
            client = client.with_tool(&tool)?;
        }

        Ok(client)
    }
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

use serde::Deserialize;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_builder() {
        let result = ClientBuilder::new()
            .api_key("test_key")
            .tier(ApiTier::Premium)
            .timeout(Duration::from_secs(60))
            .build();

        assert!(result.is_ok());
    }

    #[test]
    fn test_client_builder_missing_api_key() {
        let result = ClientBuilder::new().build();
        assert!(result.is_err());
    }

    #[test]
    fn only_the_default_timeout_is_raised_for_large_uploads() {
        let direct = || Client::new("test_key".into(), ApiTier::Premium).unwrap();
        let built = |timeout: Option<u64>| {
            let builder = ClientBuilder::new().api_key("test_key");
            let builder = match timeout {
                Some(seconds) => builder.timeout(Duration::from_secs(seconds)),
                None => builder,
            };
            builder.build().unwrap()
        };
        assert_eq!(direct().large_upload_timeout(), LARGE_UPLOAD_TIMEOUT);
        assert_eq!(built(None).large_upload_timeout(), LARGE_UPLOAD_TIMEOUT);
        for seconds in [30, 7] {
            let timeout = Duration::from_secs(seconds);
            let direct = direct().with_timeout(timeout).unwrap();
            assert_eq!(direct.large_upload_timeout(), timeout);
            assert_eq!(built(Some(seconds)).large_upload_timeout(), timeout);
        }
    }

    #[test]
    fn uploads_only_go_to_virustotal_or_the_configured_service() {
        let client = Client::new("test_key".into(), ApiTier::Premium).unwrap();
        let resolve = |client: &Client, url: &str| client.upload_destination(url);
        for (address, resolved) in [
            ("files", "https://www.virustotal.com/api/v3/files"),
            (
                "https://bigfiles.virustotal.com/u?x=1",
                "https://bigfiles.virustotal.com/u?x=1",
            ),
            (
                "http://www.virustotal.com/_ah/upload/A",
                "https://www.virustotal.com/_ah/upload/A",
            ),
        ] {
            assert_eq!(resolve(&client, address).unwrap().as_str(), resolved);
        }
        for address in [
            "https://evil.example/u",
            "https://virustotal.com.evil.example/u",
            "https://notvirustotal.com/u",
            "https://www.virustotal.com@evil.example/u",
            "//evil.example/u",
            "file:///tmp/u",
        ] {
            assert!(resolve(&client, address).is_err(), "{address}");
        }
        let local = client.with_base_url("http://127.0.0.1:8080/api/v3/");
        let local = local.unwrap();
        assert!(resolve(&local, "http://127.0.0.1:8080/u").is_ok());
        assert!(resolve(&local, "http://127.0.0.1:9090/u").is_err());
    }
}
