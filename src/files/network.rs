//! Network-related structures for file analysis

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsLookup {
    pub hostname: Option<String>,
    pub resolved_ips: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpTraffic {
    pub destination_ip: Option<String>,
    pub destination_port: Option<u16>,
    #[serde(rename = "transport_layer_protocol", alias = "protocol")]
    pub protocol: Option<String>,
    pub bytes_sent: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HttpConversation {
    pub url: Option<String>,
    pub request_method: Option<String>,
    pub request_headers: Option<HashMap<String, String>>,
    #[serde(rename = "response_status_code", alias = "response_status")]
    pub response_status: Option<u16>,
    pub response_headers: Option<HashMap<String, String>>,
    pub response_body_filetype: Option<String>,
    pub response_body_size: Option<u64>,
}
