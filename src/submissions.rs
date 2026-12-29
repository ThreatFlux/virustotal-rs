//! When and how an item was submitted to VirusTotal.

use crate::objects::Object;
use crate::{Client, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Submission {
    #[serde(flatten)]
    pub object: Object<SubmissionAttributes>,
}

/// Everything but the date is for premium accounts only.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubmissionAttributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<i64>,
    /// How the item came in, such as `api` or `email`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// ISO country code
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// File name
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Token that stands for the submitter
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_key: Option<String>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, serde_json::Value>,
}

/// Client for submissions
pub struct SubmissionsClient<'a> {
    client: &'a Client,
}

impl SubmissionsClient<'_> {
    pub async fn get(&self, submission_id: &str) -> Result<Submission> {
        // The path is singular, unlike the object's own link.
        let endpoint = format!("submission/{}", urlencoding::encode(submission_id));
        self.client.get_object(&endpoint).await
    }
}

impl Client {
    /// Get the client for submissions
    pub fn submissions(&self) -> SubmissionsClient<'_> {
        SubmissionsClient { client: self }
    }
}
