//! DNS resolutions: a host name that pointed to an IP address.

use crate::common::AnalysisStats;
use crate::objects::Object;
use crate::{Client, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Resolution {
    #[serde(flatten)]
    pub object: Object<ResolutionAttributes>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResolutionAttributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_name_last_analysis_stats: Option<AnalysisStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address_last_analysis_stats: Option<AnalysisStats>,
    /// Where the resolution was seen
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolver: Option<String>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, serde_json::Value>,
}

/// Client for DNS resolutions
pub struct ResolutionsClient<'a> {
    client: &'a Client,
}

impl ResolutionsClient<'_> {
    /// Get a resolution by its id, the IP address followed by the host name.
    pub async fn get(&self, resolution_id: &str) -> Result<Resolution> {
        let endpoint = format!("resolutions/{}", urlencoding::encode(resolution_id));
        self.client.get_object(&endpoint).await
    }
}

impl Client {
    /// Get the client for DNS resolutions
    pub fn resolutions(&self) -> ResolutionsClient<'_> {
        ResolutionsClient { client: self }
    }
}
