//! Background jobs that some endpoints start and return at once.

use crate::objects::Object;
use crate::{Client, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A background job, such as removing all Livehunt rulesets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Operation {
    #[serde(flatten)]
    pub object: Object<OperationAttributes>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OperationAttributes {
    /// `running`, `finished`, or `aborted`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, serde_json::Value>,
}

impl Operation {
    pub fn is_running(&self) -> bool {
        self.object.attributes.status.as_deref() == Some("running")
    }

    pub fn is_finished(&self) -> bool {
        self.object.attributes.status.as_deref() == Some("finished")
    }
}

/// Client for background jobs
pub struct OperationsClient<'a> {
    client: &'a Client,
}

impl OperationsClient<'_> {
    /// Get the state of a background job.
    pub async fn get(&self, operation_id: &str) -> Result<Operation> {
        let endpoint = format!("operations/{}", urlencoding::encode(operation_id));
        self.client.get_object(&endpoint).await
    }
}

impl Client {
    pub fn operations(&self) -> OperationsClient<'_> {
        OperationsClient { client: self }
    }
}
