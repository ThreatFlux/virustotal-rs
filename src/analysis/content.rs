//! What a URL analysis captured: a screenshot, the page, and the downloaded content.
//!
//! A file analysis has none of these. The addresses are signed: anyone who has one can
//! open it for five minutes, so keep them out of logs, and don't send your API key to
//! them.

use super::AnalysisClient;
use crate::Result;
use crate::client::ApiResponse;
use crate::objects::Collection;
use crate::url_utils::EndpointBuilder;
use serde::{Deserialize, Serialize};

/// Text found in the content that a URL analysis downloaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentString {
    pub value: String,
    /// `ascii` or `unicode`
    #[serde(rename = "type")]
    pub encoding: String,
}

/// Part of the content that a URL analysis downloaded, as UTF-8 text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentPreview {
    pub data: String,
    #[serde(default)]
    pub meta: ContentPreviewMeta,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentPreviewMeta {
    /// Byte to continue from
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<u64>,
}

fn analysis(id: &str) -> EndpointBuilder {
    EndpointBuilder::new().raw_segment("analyses").segment(id)
}

impl AnalysisClient<'_> {
    /// Get a signed address for the PNG screenshot of the page.
    pub async fn get_screenshot_url(&self, analysis_id: &str) -> Result<String> {
        let endpoint = analysis(analysis_id).raw_segment("screenshot_url").build();
        let reply: ApiResponse<String> = self.client.get(&endpoint).await?;
        Ok(reply.data)
    }

    /// Get a signed address for the page as HTML, after its scripts ran.
    pub async fn get_dom_url(&self, analysis_id: &str) -> Result<String> {
        let endpoint = analysis(analysis_id).raw_segment("dom_url").build();
        let reply: ApiResponse<String> = self.client.get(&endpoint).await?;
        Ok(reply.data)
    }

    /// Get the strings in the downloaded content, up to 40 at once.
    pub async fn get_content_strings(
        &self,
        analysis_id: &str,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<ContentString>> {
        let endpoint = analysis(analysis_id)
            .raw_segment("content_strings")
            .query_opt("limit", limit.map(|limit| limit.min(40))) // Max 40
            .query_opt("cursor", cursor)
            .build();
        self.client.get(&endpoint).await
    }

    /// Get every string in the downloaded content, one to a line.
    pub async fn download_content_strings(&self, analysis_id: &str) -> Result<String> {
        let endpoint = analysis(analysis_id)
            .raw_segment("content_strings/download")
            .build();
        self.client.get_raw(&endpoint).await
    }

    /// Read the downloaded content, up to 3 MB at once.
    ///
    /// `offset` is the byte to start from. Only a read from the start uses the
    /// intelligence download quota.
    pub async fn get_content_preview(
        &self,
        analysis_id: &str,
        limit: Option<u32>,
        offset: Option<u64>,
    ) -> Result<ContentPreview> {
        let endpoint = analysis(analysis_id)
            .raw_segment("content_preview")
            .query_opt("limit", limit.map(|limit| limit.min(3_145_728))) // Max 3 MB
            .query_opt("cursor", offset)
            .build();
        self.client.get(&endpoint).await
    }
}
