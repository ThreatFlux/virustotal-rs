use crate::files::SigmaAnalysisResult;
use crate::objects::{Object, ObjectOperations};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileBehaviour {
    #[serde(flatten)]
    pub object: Object<FileBehaviourAttributes>,
}

/// What one sandbox saw a file do.
///
/// Fields that aren't listed here, such as the Android ones, are kept in
/// `additional_attributes`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FileBehaviourAttributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub analysis_date: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modification_date: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behash: Option<String>,
    #[serde(
        rename = "sandbox_name",
        alias = "sandbox",
        skip_serializing_if = "Option::is_none"
    )]
    pub sandbox: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_executions: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processes_tree: Option<Vec<ProcessTreeNode>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processes_terminated: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processes_killed: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processes_injected: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processes_created: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_opened: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_written: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_deleted: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_attribute_changed: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_dropped: Option<Vec<DroppedFile>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_copied: Option<Vec<FileCopyOperation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_moved: Option<Vec<FileMoveOperation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_keys_opened: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_keys_set: Option<Vec<RegistryOperation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_keys_deleted: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_traffic: Option<Vec<IpTraffic>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_lookups: Option<Vec<DnsLookup>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_conversations: Option<Vec<HttpConversation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja3_digests: Option<Vec<String>>,
    #[serde(
        rename = "tls",
        alias = "tls_conversations",
        skip_serializing_if = "Option::is_none"
    )]
    pub tls_conversations: Option<Vec<TlsConversation>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modules_loaded: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services_opened: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services_created: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services_started: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services_stopped: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services_deleted: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mutexes_opened: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mutexes_created: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sigma_analysis_results: Option<Vec<SigmaAnalysisResult>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitre_attack_techniques: Option<Vec<MitreAttackTechnique>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calls_highlighted: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_highlighted: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdicts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict_confidence: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_html_report: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_evtx: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_pcap: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_memdump: Option<bool>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessTreeNode {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub children: Option<Vec<ProcessTreeNode>>,
    /// Seconds from the start of the run
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_offset: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DroppedFile {
    #[serde(
        rename = "path",
        alias = "file_path",
        skip_serializing_if = "Option::is_none"
    )]
    pub file_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(
        rename = "type",
        alias = "file_type",
        skip_serializing_if = "Option::is_none"
    )]
    pub file_type: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileCopyOperation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileMoveOperation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistryOperation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IpTraffic {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_port: Option<u16>,
    #[serde(
        rename = "transport_layer_protocol",
        alias = "protocol",
        skip_serializing_if = "Option::is_none"
    )]
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsLookup {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_ips: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HttpConversation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(
        rename = "response_status_code",
        alias = "status_code",
        skip_serializing_if = "Option::is_none"
    )]
    pub status_code: Option<u16>,
    /// Request headers
    #[serde(
        rename = "request_headers",
        alias = "headers",
        skip_serializing_if = "Option::is_none"
    )]
    pub headers: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_headers: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_body_filetype: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConversation {
    #[serde(
        rename = "sni",
        alias = "server_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub server_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja3s: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MitreAttackTechnique {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(
        rename = "signature_description",
        alias = "description",
        skip_serializing_if = "Option::is_none"
    )]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
}

impl ObjectOperations for FileBehaviour {
    type Attributes = FileBehaviourAttributes;

    fn collection_name() -> &'static str {
        "file_behaviours"
    }
}
