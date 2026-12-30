//! Ports and services that VirusTotal's internet scanning found on a host.
//!
//! Only VirusTotal Enterprise accounts can read this data. Vulnerabilities also need a
//! subscription that includes vulnerability intelligence.

use crate::objects::{Collection, CollectionIterator, Object, ObjectDescriptor};
use crate::url_utils::EndpointBuilder;
use crate::{Client, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

/// Current state of one port on one host, and since when.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortInfo {
    #[serde(flatten)]
    pub object: Object<PortInfoAttributes>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortInfoAttributes {
    /// IP address or domain the port belongs to
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netloc: Option<String>,
    /// Kind of host, such as `ip_address`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// `PORT_INFO_STATUS_OPEN`, `PORT_INFO_STATUS_CLOSED`, or
    /// `PORT_INFO_STATUS_RECENTLY_CLOSED`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    /// Start of the current open period, absent while the port is closed
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_since: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_open: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_analysis: Option<PortAnalysisAttributes>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, Value>,
}

/// Result of one scan of a port.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortAnalysis {
    #[serde(flatten)]
    pub object: Object<PortAnalysisAttributes>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortAnalysisAttributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netloc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// When the port was scanned (UTC timestamp)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<i64>,
    /// `RISK_RATING_LOW`, `RISK_RATING_MEDIUM`, or `RISK_RATING_HIGH`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_rating: Option<String>,
    /// `TRANSPORT_TCP` or `TRANSPORT_UDP`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    /// `false` also when the scan didn't test for TLS
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_tls: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_state: Option<String>,
    /// `HOST_STATE_UP` or `HOST_STATE_DOWN`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_service: Option<PortService>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra_info: Option<String>,
    /// Output of the detection scripts that ran
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scripts: Option<Vec<PortScript>>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, Value>,
}

/// Service that answered on a port. Details of a protocol, such as `http`, `ssh`,
/// `smtp`, or `rdp`, are in `details`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortService {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpes: Option<Vec<PortCpe>>,
    #[serde(flatten)]
    pub details: HashMap<String, Value>,
}

/// Product name in the Common Platform Enumeration format.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortCpe {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortScript {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

/// Product found on the ports of an IP address.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanningTechnology {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub technology: Option<String>,
    /// Empty when the version is unknown
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub vulnerabilities: Vec<TechnologyVulnerability>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TechnologyVulnerability {
    /// Id of the vulnerability collection
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cve_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mve_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_rating: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cvss: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epss: Option<Value>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, Value>,
}

/// Client for ports and services
pub struct PortsClient<'a> {
    client: &'a Client,
}

fn info(host: &str, port: u16) -> EndpointBuilder {
    EndpointBuilder::new()
        .raw_segment("port_infos")
        .segment(&format!("{host}:{port}"))
}

fn analysis(host: &str, port: u16, date: i64) -> EndpointBuilder {
    EndpointBuilder::new()
        .raw_segment("port_analyses")
        .segment(&format!("{host}:{port}:{date}"))
}

fn page(endpoint: EndpointBuilder, limit: Option<u32>, cursor: Option<&str>) -> String {
    endpoint
        .query_opt("limit", limit.map(|limit| limit.min(40))) // Max 40
        .query_opt("cursor", cursor)
        .build()
}

impl PortsClient<'_> {
    /// Get the state and history of one port on a host.
    pub async fn get_info(&self, host: &str, port: u16) -> Result<PortInfo> {
        self.client.get_object(&info(host, port).build()).await
    }

    /// Get past scans of a port, the latest first.
    pub async fn get_analyses(
        &self,
        host: &str,
        port: u16,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<PortAnalysis>> {
        let endpoint = info(host, port).raw_segment("analysis");
        self.client.get(&page(endpoint, limit, cursor)).await
    }

    /// Iterate over past scans of a port, the latest first.
    pub fn get_analyses_iterator(
        &self,
        host: &str,
        port: u16,
    ) -> CollectionIterator<'_, PortAnalysis> {
        let endpoint = info(host, port).raw_segment("analysis");
        CollectionIterator::new(self.client, endpoint.build())
    }

    /// Get only the ids of the objects related to a port, such as `analysis`.
    pub async fn get_info_descriptors(
        &self,
        host: &str,
        port: u16,
        relationship: &str,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<ObjectDescriptor>> {
        let endpoint = info(host, port)
            .raw_segment("relationships")
            .segment(relationship);
        self.client
            .get_related(&page(endpoint, limit, cursor))
            .await
    }

    /// Get one scan by the time it ran, in seconds UTC.
    pub async fn get_analysis(&self, host: &str, port: u16, date: i64) -> Result<PortAnalysis> {
        let endpoint = analysis(host, port, date).build();
        self.client.get_object(&endpoint).await
    }

    /// Get the vulnerabilities that affect the service a scan found.
    pub async fn get_vulnerabilities(
        &self,
        host: &str,
        port: u16,
        date: i64,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<crate::collections::Collection>> {
        let endpoint = analysis(host, port, date).raw_segment("vulnerabilities");
        self.client.get(&page(endpoint, limit, cursor)).await
    }

    /// Get only the ids of the objects related to a scan, such as `vulnerabilities`.
    pub async fn get_analysis_descriptors(
        &self,
        host: &str,
        port: u16,
        date: i64,
        relationship: &str,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<ObjectDescriptor>> {
        let endpoint = analysis(host, port, date)
            .raw_segment("relationships")
            .segment(relationship);
        self.client
            .get_related(&page(endpoint, limit, cursor))
            .await
    }

    /// Get the products found on an IP address and the vulnerabilities that affect them.
    ///
    /// `filter` takes `technology:`, `version:`, `port:`, and `cve:`. `order` takes
    /// `technology`, `version`, `vulnerabilities_count`, or `max_severity`, followed by
    /// `+` or `-`.
    pub async fn get_technologies(
        &self,
        ip: &str,
        filter: Option<&str>,
        order: Option<&str>,
    ) -> Result<Vec<ScanningTechnology>> {
        let endpoint = EndpointBuilder::new()
            .raw_segment("ip_addresses")
            .segment(ip)
            .raw_segment("scanning_technologies")
            .query_opt("filter", filter)
            .query_opt("order", order)
            .build();
        let found: Collection<ScanningTechnology> = self.client.get(&endpoint).await?;
        Ok(found.data)
    }
}

impl Client {
    /// Get the client for ports and services found by internet scanning
    pub fn ports(&self) -> PortsClient<'_> {
        PortsClient { client: self }
    }
}
