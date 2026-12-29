//! Code Insight: an AI-written explanation of disassembled or decompiled code.

use crate::{Client, Error, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CodeType {
    Disassembled,
    Decompiled,
}

/// An earlier explanation, corrected by an analyst, that gives the next one context.
#[derive(Debug, Clone)]
pub struct CodeInsightHistory {
    /// Code that was explained
    pub code: String,
    /// Explanation that came back
    pub summary: String,
    /// What the analyst has to add
    pub description: String,
}

/// Client for Code Insight
pub struct CodeInsightClient<'a> {
    client: &'a Client,
}

impl CodeInsightClient<'_> {
    /// Explain what a piece of code does, with malware analysis in mind.
    ///
    /// The code is sent to VirusTotal. An account can make 50 requests a day.
    pub async fn analyse(&self, code: &str, code_type: CodeType) -> Result<String> {
        self.analyse_with_history(code, code_type, &[]).await
    }

    /// Explain a piece of code in the light of earlier explanations.
    pub async fn analyse_with_history(
        &self,
        code: &str,
        code_type: CodeType,
        history: &[CodeInsightHistory],
    ) -> Result<String> {
        #[derive(Deserialize)]
        struct Reply {
            data: String,
        }

        let mut data = json!({"code": STANDARD.encode(code), "code_type": code_type});
        if !history.is_empty() {
            data["history"] = history
                .iter()
                .map(|earlier| {
                    json!({
                        "request": STANDARD.encode(&earlier.code),
                        "response": {
                            "summary": earlier.summary,
                            "description": earlier.description
                        }
                    })
                })
                .collect();
        }
        let body = json!({"data": data});
        let reply: Reply = self
            .client
            .post("codeinsights/analyse-binary", &body)
            .await?;
        let text = STANDARD
            .decode(reply.data.trim())
            .map_err(|_| Error::unknown("Code Insight reply is not valid base64"))?;
        String::from_utf8(text).map_err(|_| Error::unknown("Code Insight reply is not text"))
    }
}

impl Client {
    /// Get the client for Code Insight
    pub fn code_insight(&self) -> CodeInsightClient<'_> {
        CodeInsightClient { client: self }
    }
}
