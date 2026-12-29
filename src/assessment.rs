//! The verdict that Google Threat Intelligence adds to a report.

use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;

/// Google Threat Intelligence's verdict on a file, URL, domain, or IP address.
///
/// It comes only with a GTI licence, and only when the client names a tool. See
/// [`Client::with_tool`](crate::Client::with_tool).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GtiAssessment {
    /// Such as `VERDICT_MALICIOUS` or `VERDICT_BENIGN`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<GtiValue<String>>,
    /// Such as `SEVERITY_NONE` or `SEVERITY_HIGH`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<GtiValue<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threat_score: Option<GtiValue<f64>>,
    /// The reasons in plain language
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, serde_json::Value>,
}

/// A value of a [`GtiAssessment`].
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct GtiValue<T> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<T>,
}

/// The reference shows `{"value": 80}` in its examples and `80` in its field list.
impl<'de, T: Deserialize<'de>> Deserialize<'de> for GtiValue<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire<T> {
            Wrapped {
                #[serde(default = "Option::default")]
                value: Option<T>,
            },
            Bare(T),
        }
        let value = match Wire::deserialize(deserializer)? {
            Wire::Wrapped { value } => value,
            Wire::Bare(value) => Some(value),
        };
        Ok(Self { value })
    }
}

impl GtiAssessment {
    pub fn verdict(&self) -> Option<&str> {
        self.verdict.as_ref()?.value.as_deref()
    }

    pub fn severity(&self) -> Option<&str> {
        self.severity.as_ref()?.value.as_deref()
    }

    pub fn threat_score(&self) -> Option<f64> {
        self.threat_score.as_ref()?.value
    }
}
