//! Licensed Google Threat Intelligence data: collections, threat profiles, reports,
//! vulnerabilities, indicator summaries, and hourly indicator feeds.
//!
//! Use a service account with the appropriate entitlements. Cursors are opaque.
//! See <https://gtidocs.virustotal.com/docs/tip-integration-guide>.
use crate::{
    Client,
    error::{Error, Result},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::collections::BTreeMap;
use url::form_urlencoded::Serializer;

mod delta;
mod summary;
mod threat_profiles;
mod threats;
pub use delta::DeltaReader;
pub use summary::{IocRef, IocSummary, MAX_SUMMARY_IOCS};
pub use threat_profiles::*;
pub use threats::*;
#[cfg(test)]
mod tests;

#[derive(Clone)]
pub struct GtiClient(pub(crate) Client);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IocKind {
    File,
    Url,
    Domain,
    Ip,
}

impl IocKind {
    pub const ALL: [Self; 4] = [Self::File, Self::Url, Self::Domain, Self::Ip];
    pub const fn singular(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Url => "url",
            Self::Domain => "domain",
            Self::Ip => "ip",
        }
    }
    pub const fn plural(self) -> &'static str {
        match self {
            Self::File => "files",
            Self::Url => "urls",
            Self::Domain => "domains",
            Self::Ip => "ip_addresses",
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct Page<T> {
    pub data: Vec<T>,
    #[serde(default)]
    pub meta: Meta,
}
#[derive(Debug, Default, Deserialize)]
pub struct Meta {
    pub cursor: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Object<A> {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub attributes: A,
    #[serde(default)]
    pub relationships: BTreeMap<String, Relationship>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct Relationship {
    /// Normalize singular and plural GTI relationships to an iterable list.
    #[serde(deserialize_with = "references")]
    pub data: Vec<Reference>,
}

fn references<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<Reference>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Data {
        Many(Vec<Reference>),
        One(Reference),
    }
    Ok(match Option::<Data>::deserialize(deserializer)? {
        Some(Data::Many(items)) => items,
        Some(Data::One(item)) => vec![item],
        None => Vec::new(),
    })
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Reference {
    pub id: String,
}
pub type Collection = Object<CollectionAttributes>;
pub type Indicator = Object<IndicatorAttributes>;

#[derive(Debug, Deserialize, Serialize)]
pub struct CollectionAttributes {
    pub name: Option<String>,
    pub description: Option<String>,
    pub collection_type: Option<String>,
    pub creation_date: Option<i64>,
    pub last_modification_date: i64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct IndicatorAttributes {
    pub last_modification_date: i64,
    pub url: Option<String>,
    pub sha256: Option<String>,
    pub gti_assessment: Option<Assessment>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
#[derive(Debug, Deserialize, Serialize)]
pub struct Assessment {
    pub verdict: Option<Value>,
    pub severity: Option<Value>,
    pub threat_score: Option<Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

fn collection_path(id: &str) -> Result<String> {
    if id.is_empty() || id == "." || id == ".." || id.contains(['/', '\\']) {
        return Err(Error::bad_request("Invalid collection ID"));
    }
    Ok(format!("collections/{}", urlencoding::encode(id)))
}
fn query(path: &str, params: &[(&str, Option<&str>)]) -> String {
    let mut query = Serializer::new(String::new());
    for &(name, value) in params {
        if let Some(v) = value {
            query.append_pair(name, v);
        }
    }
    format!("{path}?{}", query.finish())
}

/// Reply that points to a file on another host.
#[derive(Deserialize)]
struct SignedUrl {
    data: String,
}

async fn read_body(mut response: reqwest::Response, max_mib: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if data.len() + chunk.len() > max_mib * 1024 * 1024 {
            let message = format!("GTI page exceeds {max_mib} MiB");
            return Err(Error::bad_request(message));
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

impl GtiClient {
    async fn bytes(&self, path: &str) -> Result<Vec<u8>> {
        read_body(self.0.gti_page(path).await?, 64).await
    }

    async fn json<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        Ok(serde_json::from_slice(&self.bytes(path).await?)?)
    }

    /// Discover curated collections. Scope the expression to collection types.
    pub async fn search(&self, expression: &str, cursor: Option<&str>) -> Result<Page<Collection>> {
        self.json(&query(
            "intelligence/search",
            &[("query", Some(expression)), ("cursor", cursor)],
        ))
        .await
    }

    pub async fn collections(
        &self,
        filter: &str,
        cursor: Option<&str>,
    ) -> Result<Page<Collection>> {
        self.json(&query(
            "collections",
            &[("filter", Some(filter)), ("cursor", cursor)],
        ))
        .await
    }

    pub async fn collection(&self, id: &str) -> Result<Collection> {
        #[derive(Deserialize)]
        struct Envelope {
            data: Collection,
        }
        Ok(self.json::<Envelope>(&collection_path(id)?).await?.data)
    }

    /// Batch results inherit membership from the requested collection.
    pub async fn batch(
        &self,
        id: &str,
        kind: IocKind,
        filter: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<Page<Indicator>> {
        self.batch_with_limit(id, kind, filter, cursor, None).await
    }

    /// Request a smaller batch when the service default could exceed the 64 MiB
    /// page guard. Pass the same limit and filter when following a cursor.
    pub async fn batch_with_limit(
        &self,
        id: &str,
        kind: IocKind,
        filter: Option<&str>,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Page<Indicator>> {
        if limit == Some(0) {
            return Err(Error::bad_request("GTI batch limit must be positive"));
        }
        let limit = limit.map(|value| value.to_string());
        let path = format!("{}/{}/download/batch", collection_path(id)?, kind.plural());
        self.json(&query(
            &path,
            &[
                ("filter_query", filter),
                ("cursor", cursor),
                ("limit", limit.as_deref()),
            ],
        ))
        .await
    }
}
