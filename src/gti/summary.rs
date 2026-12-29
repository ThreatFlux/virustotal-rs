use super::{GtiClient, IocKind, read_body};
use crate::common::GtiAssessment;
use crate::{Error, Result};
use reqwest::{Method, StatusCode, header::LOCATION, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use url::Url;

/// Most indicators that one summary request can hold.
pub const MAX_SUMMARY_IOCS: usize = 1000;

/// An indicator to look up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IocRef {
    #[serde(rename = "type")]
    kind: &'static str,
    id: String,
}

impl IocRef {
    /// `id` is a SHA-256 hash, a domain, an IP address, or a URL or its id.
    pub fn new(kind: IocKind, id: impl Into<String>) -> Self {
        let kind = match kind {
            IocKind::Ip => "ip_address",
            other => other.singular(),
        };
        Self {
            kind,
            id: id.into(),
        }
    }
}

/// What GTI knows about an indicator, in short.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocSummary {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub attributes: IocSummaryAttributes,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IocSummaryAttributes {
    pub gti_assessment: Option<GtiAssessment>,
    pub last_analysis_date: Option<i64>,
    pub last_modification_date: Option<i64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
struct Summaries {
    data: Vec<IocSummary>,
}

impl GtiClient {
    /// Get a short report on up to 1,000 indicators in one request.
    ///
    /// The request fails as a whole if the API can't process one of the indicators.
    ///
    /// **Every indicator you send is added to the GTI dataset, where the community can
    /// see it.** Leave out anything confidential, such as an internal URL.
    pub async fn summarize(&self, iocs: &[IocRef]) -> Result<Vec<IocSummary>> {
        if iocs.is_empty() || iocs.len() > MAX_SUMMARY_IOCS {
            return Err(Error::bad_request("Send between 1 and 1,000 indicators"));
        }
        let body = json!({"data": {"iocs": iocs}});
        let client = &self.0;
        let response = client
            .request(Method::POST, "iocs/summary", Some(body))
            .await?;
        // A reply of more than 30 MB is in a file on a storage host.
        let reply: Summaries = if response.status() == StatusCode::FOUND {
            let location = response.headers().get(LOCATION);
            let location = location.and_then(|value| value.to_str().ok());
            let location = location.and_then(|url| Url::parse(url).ok());
            let file = self.signed_file(location).await?;
            serde_json::from_slice(&file)?
        } else {
            client.parse_response(response).await?
        };
        Ok(reply.data)
    }

    /// Download from a signed address with a client that has no API key or other headers
    /// of ours. The address is a secret, so errors leave it out.
    async fn signed_file(&self, url: Option<Url>) -> Result<Vec<u8>> {
        let base = Url::parse(self.0.base_url()).ok();
        let trusted = |url: &Url| {
            let same_origin = base.as_ref().map(Url::origin) == Some(url.origin());
            url.scheme() == "https" || same_origin
        };
        let url = url
            .filter(trusted)
            .ok_or_else(|| Error::bad_request("Unexpected address for the GTI summary"))?;
        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(self.0.request_timeout())
            .build()?;
        let response = http
            .get(url)
            .send()
            .await
            .map_err(|error| Error::Http(error.without_url()))?;
        if response.status() != StatusCode::OK {
            let status = response.status();
            return Err(Error::bad_request(format!("GTI summary HTTP {status}")));
        }
        read_body(response, 256).await
    }
}
