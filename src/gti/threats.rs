//! Finished intelligence: reports and vulnerabilities, and what they share.
//!
//! Both are collections, so [`Client::collections`](crate::Client::collections) reads
//! their comments, related objects, and exports, and searches the indicators inside.

use super::{GtiClient, collection_path, query};
use crate::objects::{Collection, Object, unwrap_object};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};

/// A statement about a threat, with how sure GTI is of it and when it held.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatDetail {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Such as `confirmed`, `suspected`, or `possible`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    /// The place or industry, for example `country` or `industry_group`
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// The part of a report that its author writes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Body of the report
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alt_names: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub analyst_comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_confidence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i64>,
    /// `CLEAR`, `GREEN`, `AMBER`, or `RED`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tlp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<ThreatDetail>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detection_names: Option<Vec<ThreatDetail>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operating_systems: Option<Vec<ThreatDetail>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub malware_roles: Option<Vec<ThreatDetail>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motivations: Option<Vec<ThreatDetail>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sponsor_region: Option<String>,
    /// Send this or `source_regions_hierarchy`, not both
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_regions_hierarchy: Option<Vec<ThreatDetail>>,
    /// Send this or `targeted_regions_hierarchy`, not both
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targeted_regions: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targeted_regions_hierarchy: Option<Vec<ThreatDetail>>,
    /// Send this or `targeted_industries_tree`, not both
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targeted_industries: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targeted_industries_tree: Option<Vec<ThreatDetail>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen_details: Option<Vec<ThreatDetail>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_details: Option<Vec<ThreatDetail>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitigations: Option<Vec<String>>,
    /// Objects with `cpe`, `cpe_title`, `technology_name`, and `vendor`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub technologies: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targeted_informations: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affected_systems: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intended_effects: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threat_scape: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    #[serde(flatten)]
    pub object: Object<ReportAttributes>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportAttributes {
    #[serde(flatten)]
    pub fields: ReportFields,
    pub report_id: Option<String>,
    pub report_type: Option<String>,
    pub origin: Option<String>,
    pub private: Option<bool>,
    pub status: Option<String>,
    pub creation_date: Option<i64>,
    pub last_modification_date: Option<i64>,
    pub executive_summary: Option<String>,
    pub autogenerated_summary: Option<String>,
    pub threat_categories: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

/// Something that a report links to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportElement {
    /// Id of a threat actor, malware family, toolkit, IoC collection, or vulnerability
    Threat(String),
    /// Id of another report
    Report(String),
    /// Such as `T1087`
    AttackTechnique(String),
    /// Hash
    File(String),
    Domain(String),
    IpAddress(String),
    Url(String),
}

impl ReportElement {
    fn relationship(&self) -> &'static str {
        match self {
            Self::Threat(_) => "associations",
            Self::Report(_) => "reports",
            Self::AttackTechnique(_) => "attack_techniques",
            Self::File(_) => "files",
            Self::Domain(_) => "domains",
            Self::IpAddress(_) => "ip_addresses",
            Self::Url(_) => "urls",
        }
    }

    fn descriptor(&self) -> Value {
        let (kind, id) = match self {
            Self::Threat(id) | Self::Report(id) => ("collection", id),
            Self::AttackTechnique(id) => ("attack_technique", id),
            Self::File(id) => ("file", id),
            Self::Domain(id) => ("domain", id),
            Self::IpAddress(id) => ("ip_address", id),
            Self::Url(url) => return json!({"type": "url", "url": url}),
        };
        json!({"type": kind, "id": id})
    }
}

/// `{"data": [...]}` for each relationship among the elements.
fn by_relationship(elements: &[ReportElement]) -> BTreeMap<&'static str, Value> {
    let mut lists = BTreeMap::<_, Vec<Value>>::new();
    for element in elements {
        let list = lists.entry(element.relationship()).or_default();
        list.push(element.descriptor());
    }
    let wrap = |(name, list)| (name, json!({"data": list}));
    lists.into_iter().map(wrap).collect()
}

/// A report as a document.
#[derive(Clone, PartialEq, Eq)]
pub enum ReportPdf {
    File(Vec<u8>),
    /// Signed address of the file. Anyone who has it can download the report, so keep it
    /// out of logs, and don't send your API key to it.
    Url(String),
}

impl std::fmt::Debug for ReportPdf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(bytes) => write!(f, "File({} bytes)", bytes.len()),
            Self::Url(_) => f.write_str("Url([REDACTED])"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vulnerability {
    #[serde(flatten)]
    pub object: Object<VulnerabilityAttributes>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VulnerabilityAttributes {
    pub name: Option<String>,
    pub cve_id: Option<String>,
    pub mve_id: Option<String>,
    pub description: Option<String>,
    pub executive_summary: Option<String>,
    pub analysis: Option<String>,
    /// Google's rating, such as `HIGH`
    pub risk_rating: Option<String>,
    pub predicted_risk_rating: Option<String>,
    pub risk_factors: Option<Vec<String>>,
    pub priority: Option<bool>,
    pub cvss: Option<CvssScores>,
    pub epss: Option<EpssScore>,
    pub cwe: Option<Cwe>,
    /// Such as `Confirmed` or `No Known`
    pub exploitation_state: Option<String>,
    pub exploit_availability: Option<String>,
    pub exploitation_consequence: Option<String>,
    pub exploitation_vectors: Option<Vec<String>>,
    pub exploitation: Option<ExploitationDates>,
    /// Entry in CISA's catalog of exploited vulnerabilities
    pub cisa_known_exploited: Option<CisaKnownExploited>,
    pub available_mitigation: Option<Vec<String>>,
    pub workarounds: Option<Vec<String>>,
    /// Affected products
    pub cpes: Option<Vec<Value>>,
    pub vendor_fix_references: Option<Vec<Value>>,
    pub date_of_disclosure: Option<i64>,
    pub creation_date: Option<i64>,
    pub last_modification_date: Option<i64>,
    pub status: Option<String>,
    pub origin: Option<String>,
    pub tags: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

/// Scores by version of the Common Vulnerability Scoring System.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CvssScores {
    pub cvssv2_0: Option<CvssScore>,
    pub cvssv3_x: Option<CvssScore>,
    /// Worked out from another version
    pub cvssv3_x_translated: Option<CvssScore>,
    pub cvssv4_x: Option<CvssScore>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CvssScore {
    /// Version 4 calls it `score`
    #[serde(alias = "score")]
    pub base_score: Option<f64>,
    pub temporal_score: Option<f64>,
    pub vector: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// How likely exploitation is in the next 30 days.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EpssScore {
    pub score: Option<f64>,
    pub percentile: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Cwe {
    pub id: Option<String>,
    pub title: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExploitationDates {
    pub exploit_release_date: Option<i64>,
    pub tech_details_release_date: Option<i64>,
    pub first_exploitation: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CisaKnownExploited {
    pub added_date: Option<i64>,
    pub due_date: Option<i64>,
    pub ransomware_use: Option<String>,
}

/// Which reports or vulnerabilities to list.
#[derive(Debug, Clone, Default)]
pub struct ThreatQuery {
    /// Terms such as `risk_rating:critical` or `targeted_region:US`. The kind of object
    /// is added for you.
    pub filter: Option<String>,
    /// Such as `relevance-`, `creation_date+`, or `last_modification_date-`. The sign is
    /// the direction.
    pub order: Option<String>,
    /// Up to 40
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

impl ThreatQuery {
    fn endpoint(&self, kind: &str) -> String {
        let kind = format!("collection_type:{kind}");
        let filter = match &self.filter {
            // Parentheses keep an `or` in the filter from reaching other kinds.
            Some(filter) => format!("{kind} ({filter})"),
            None => kind,
        };
        let limit = self.limit.map(|limit| limit.min(40).to_string());
        query(
            "collections",
            &[
                ("filter", Some(&filter)),
                ("order", self.order.as_deref()),
                ("limit", limit.as_deref()),
                ("cursor", self.cursor.as_deref()),
            ],
        )
    }
}

/// A tactic of MITRE ATT&CK with the techniques that a threat uses.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MitreTactic {
    pub id: String,
    pub name: Option<String>,
    pub link: Option<String>,
    pub description: Option<String>,
    #[serde(default)]
    pub techniques: Vec<MitreTechnique>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MitreTechnique {
    pub id: String,
    pub name: Option<String>,
    pub link: Option<String>,
    pub description: Option<String>,
    /// `operational` if the threat is known for it, `seen_in_iocs` if its indicators show it
    #[serde(default)]
    pub source: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// How you hear about changes to a threat you subscribed to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionPreferences {
    /// Addresses that get mail. With none, changes only show in the IoC Stream.
    #[serde(default)]
    pub notification_emails: Vec<String>,
    /// Send one mail a day instead of one for each indicator
    #[serde(default)]
    pub daily_email: bool,
}

/// Client for reports
pub struct ReportsClient<'a> {
    gti: &'a GtiClient,
}

impl ReportsClient<'_> {
    pub async fn list(&self, query: &ThreatQuery) -> Result<Collection<Report>> {
        self.gti.0.get(&query.endpoint("report")).await
    }

    pub async fn get(&self, id: &str) -> Result<Report> {
        self.gti.0.get_object(&collection_path(id)?).await
    }

    /// Create a report. It needs at least a name and a description.
    ///
    /// Google offers creating and changing reports as a private preview.
    pub async fn create(
        &self,
        fields: &ReportFields,
        elements: &[ReportElement],
    ) -> Result<Report> {
        if fields.name.is_none() || fields.description.is_none() {
            return Err(Error::bad_request("A report needs a name and description"));
        }
        let mut attributes = serde_json::to_value(fields)?;
        attributes["collection_type"] = json!("report");
        let mut data = json!({"type": "collection", "attributes": attributes});
        if !elements.is_empty() {
            data["relationships"] = json!(by_relationship(elements));
        }
        let body = json!({"data": data});
        self.gti.0.post_object("collections", &body).await
    }

    /// Change the fields that are set. A list replaces the whole old one.
    pub async fn update(&self, id: &str, fields: &ReportFields) -> Result<()> {
        let body = json!({"data": {"type": "collection", "attributes": fields}});
        let endpoint = collection_path(id)?;
        self.gti.0.patch_no_content(&endpoint, &body).await
    }

    pub async fn delete(&self, id: &str) -> Result<()> {
        self.gti.0.delete(&collection_path(id)?).await
    }

    /// Link a report to threats, techniques, and indicators.
    ///
    /// Each kind of element takes a request, so an error can leave some of them added.
    pub async fn add_elements(&self, id: &str, elements: &[ReportElement]) -> Result<()> {
        let report = collection_path(id)?;
        for (relationship, body) in by_relationship(elements) {
            let endpoint = format!("{report}/relationships/{relationship}");
            self.gti.0.post_no_content(&endpoint, &body).await?;
        }
        Ok(())
    }

    /// Unlink a report from threats, techniques, and indicators.
    ///
    /// Each kind of element takes a request, so an error can leave some of them removed.
    pub async fn remove_elements(&self, id: &str, elements: &[ReportElement]) -> Result<()> {
        let report = collection_path(id)?;
        for (relationship, body) in by_relationship(elements) {
            let endpoint = format!("{report}/relationships/{relationship}");
            self.gti.0.delete_with_body(&endpoint, &body).await?;
        }
        Ok(())
    }

    /// Get a report as a PDF.
    ///
    /// Google documents both the file and a signed address as the reply, so expect either.
    pub async fn download_pdf(&self, id: &str) -> Result<ReportPdf> {
        let endpoint = format!("{}/download_report", collection_path(id)?);
        let body = self.gti.bytes(&endpoint).await?;
        // Both are documented as application/pdf, so only the content tells.
        if body.starts_with(b"%PDF") {
            return Ok(ReportPdf::File(body));
        }
        let reply: super::SignedUrl = serde_json::from_slice(&body)?;
        Ok(ReportPdf::Url(reply.data))
    }
}

/// Client for vulnerabilities
pub struct VulnerabilitiesClient<'a> {
    gti: &'a GtiClient,
}

impl VulnerabilitiesClient<'_> {
    pub async fn list(&self, query: &ThreatQuery) -> Result<Collection<Vulnerability>> {
        self.gti.0.get(&query.endpoint("vulnerability")).await
    }

    /// Get a vulnerability by its collection id, such as `vulnerability--cve-2024-11820`.
    pub async fn get(&self, id: &str) -> Result<Vulnerability> {
        self.gti.0.get_object(&collection_path(id)?).await
    }

    /// Get a vulnerability by its CVE number, such as `CVE-2024-11820`.
    pub async fn get_by_cve(&self, cve_id: &str) -> Result<Vulnerability> {
        let id = format!("vulnerability--{}", cve_id.to_ascii_lowercase());
        self.get(&id).await
    }
}

impl GtiClient {
    /// Get the client for reports
    pub fn reports(&self) -> ReportsClient<'_> {
        ReportsClient { gti: self }
    }

    /// Get the client for vulnerabilities
    pub fn vulnerabilities(&self) -> VulnerabilitiesClient<'_> {
        VulnerabilitiesClient { gti: self }
    }

    /// Get the MITRE ATT&CK tactics and techniques of any threat, by collection id.
    pub async fn mitre_tree(&self, id: &str) -> Result<Vec<MitreTactic>> {
        #[derive(Deserialize)]
        struct Tree {
            #[serde(default)]
            tactics: Vec<MitreTactic>,
        }
        let endpoint = format!("{}/mitre_tree", collection_path(id)?);
        let tree: Tree = self.0.get_object(&endpoint).await?;
        Ok(tree.tactics)
    }

    fn subscription(id: &str) -> Result<String> {
        Ok(format!("{}/subscription_preferences", collection_path(id)?))
    }

    /// Get your subscription to a threat, or `None` if you have none.
    pub async fn get_subscription(&self, id: &str) -> Result<Option<SubscriptionPreferences>> {
        let reply: Value = self.0.get(&Self::subscription(id)?).await?;
        // Documented as a boolean that is 0 or 1.
        let subscribed = match &reply["meta"]["count"] {
            Value::Bool(count) => Some(*count),
            count => count.as_u64().map(|count| count > 0),
        };
        let mut data = unwrap_object(reply);
        let attributes = data.get_mut("attributes").map_or(Value::Null, Value::take);
        let empty = attributes.as_object().is_none_or(Map::is_empty);
        // Without a count, only preferences show that there is a subscription.
        if !subscribed.unwrap_or(!empty) {
            return Ok(None);
        }
        // No preferences means the defaults: the IoC Stream, without mail.
        Ok(Some(if empty {
            SubscriptionPreferences::default()
        } else {
            serde_json::from_value(attributes)?
        }))
    }

    /// Hear about new indicators and changes of a threat.
    pub async fn subscribe(&self, id: &str, preferences: &SubscriptionPreferences) -> Result<()> {
        let body = json!({"data": {
            "type": "subscription_preferences", "attributes": preferences
        }});
        let endpoint = Self::subscription(id)?;
        self.0.post_no_content(&endpoint, &body).await
    }

    pub async fn unsubscribe(&self, id: &str) -> Result<()> {
        self.0.delete(&Self::subscription(id)?).await
    }
}
