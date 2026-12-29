//! Threat profiles: what your organization cares about, and the threats that match it.

use super::GtiClient;
use crate::collections::Collection as Threat;
use crate::graphs::PermissionDescriptor;
use crate::objects::{Collection, CollectionIterator, Object, ObjectDescriptor};
use crate::sharing::{self, AccessContext, AccessRole};
use crate::url_utils::EndpointBuilder;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

/// A side of a threat that a profile can be interested in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum InterestType {
    /// Such as `Energy & Utilities`
    #[serde(rename = "INTEREST_TYPE_TARGETED_INDUSTRY")]
    TargetedIndustry,
    /// ISO 3166 country code
    #[serde(rename = "INTEREST_TYPE_TARGETED_REGION")]
    TargetedRegion,
    /// ISO 3166 country code
    #[serde(rename = "INTEREST_TYPE_SOURCE_REGION")]
    SourceRegion,
    /// Such as `Ransomware`
    #[serde(rename = "INTEREST_TYPE_MALWARE_ROLE")]
    MalwareRole,
    /// Such as `Financial Gain`
    #[serde(rename = "INTEREST_TYPE_ACTOR_MOTIVATION")]
    ActorMotivation,
    /// A type this version doesn't know yet
    #[serde(untagged)]
    Other(String),
}

/// The values that a profile is interested in, by type.
pub type Interests = BTreeMap<InterestType, Vec<String>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatProfile {
    #[serde(flatten)]
    pub object: Object<ThreatProfileAttributes>,
    /// How you can use the profile
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_attributes: Option<AccessContext>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThreatProfileAttributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub interests: Interests,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creation_date: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modification_date: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_recommendations: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendation_config: Option<RecommendationConfig>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, Value>,
}

/// How many threats a profile recommends, and how well they have to match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecommendationConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_recs_per_type: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_categories_matched: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_days_since_last_seen: Option<u32>,
}

/// Changes to a profile. Fields left at `None` stay as they are.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ThreatProfileUpdate {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Replaces every interest, so send the ones to keep too
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interests: Option<Interests>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_recommendations: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendation_config: Option<RecommendationConfig>,
}

/// A threat linked to a profile, and why.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recommendation {
    #[serde(flatten)]
    pub threat: Threat,
    #[serde(default)]
    pub context_attributes: RecommendationContext,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecommendationContext {
    /// `SOURCE_RECOMMENDATION`, `SOURCE_DIRECT_FOLLOW` for a threat that a user added, or
    /// `SOURCE_OBSERVED_THREAT` for one seen in your environment
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<RecommendationReason>,
    /// 1 is the best match
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendation_relevance: Option<f64>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecommendationReason {
    /// Interests of the profile that the threat matches
    #[serde(default)]
    pub interests: Vec<MatchedInterest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedInterest {
    #[serde(rename = "type")]
    pub kind: InterestType,
    pub value: String,
}

/// Which part of a profile's timeline to read.
#[derive(Debug, Clone, Default)]
pub struct TimelineQuery {
    /// UTC timestamp
    pub later_than: Option<i64>,
    /// UTC timestamp
    pub before_than: Option<i64>,
    /// Only these kinds of event, such as `Campaign`, `Alias`, or `Key Event`
    pub events: Vec<String>,
    /// Up to 40
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// Something that happened to a threat linked to a profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEvent {
    #[serde(flatten)]
    pub object: Object<TimelineEventAttributes>,
    #[serde(default)]
    pub context_attributes: TimelineContext,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimelineEventAttributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_entity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimelineContext {
    /// The threat that the event is about
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collection: Option<TimelineThreat>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimelineThreat {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collection_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

/// File format of a profile's threat list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileExportFormat {
    Json,
    Csv,
    Stix,
}

impl ProfileExportFormat {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Stix => "stix",
        }
    }
}

/// Client for threat profiles
pub struct ThreatProfilesClient<'a> {
    gti: &'a GtiClient,
}

fn profile(id: &str) -> EndpointBuilder {
    EndpointBuilder::new()
        .raw_segment("threat_profiles")
        .segment(id)
}

fn page(endpoint: EndpointBuilder, limit: Option<u32>, cursor: Option<&str>) -> String {
    endpoint
        .query_opt("limit", limit.map(|limit| limit.min(40))) // Max 40
        .query_opt("cursor", cursor)
        .build()
}

impl ThreatProfilesClient<'_> {
    /// List your profiles and those shared with you.
    pub async fn list(
        &self,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<ThreatProfile>> {
        let endpoint = EndpointBuilder::new().raw_segment("threat_profiles");
        self.gti.0.get(&page(endpoint, limit, cursor)).await
    }

    pub async fn get(&self, id: &str) -> Result<ThreatProfile> {
        self.gti.0.get_object(&profile(id).build()).await
    }

    pub async fn create(&self, name: &str, interests: &Interests) -> Result<ThreatProfile> {
        let attributes = json!({"name": name, "interests": interests});
        let body = json!({"data": {"type": "threat_profile", "attributes": attributes}});
        self.gti.0.post_object("threat_profiles", &body).await
    }

    /// Change a profile that you own or can edit.
    pub async fn update(&self, id: &str, changes: &ThreatProfileUpdate) -> Result<ThreatProfile> {
        let body = json!({"data": {"type": "threat_profile", "attributes": changes}});
        let endpoint = profile(id).build();
        self.gti.0.patch_object(&endpoint, &body).await
    }

    pub async fn delete(&self, id: &str) -> Result<()> {
        self.gti.0.delete(&profile(id).build()).await
    }

    fn list_path(id: &str, relationship: &str) -> String {
        profile(id)
            .raw_segment("relationships")
            .segment(relationship)
            .build()
    }

    /// Share a profile.
    pub async fn grant_access(
        &self,
        id: &str,
        role: AccessRole,
        who: &[PermissionDescriptor],
    ) -> Result<()> {
        let list = Self::list_path(id, role.relationship());
        sharing::grant(&self.gti.0, &list, who).await
    }

    /// Stop sharing a profile with users or groups.
    pub async fn revoke_access(
        &self,
        id: &str,
        role: AccessRole,
        who: &[PermissionDescriptor],
    ) -> Result<()> {
        let list = Self::list_path(id, role.relationship());
        sharing::revoke(&self.gti.0, &list, who).await
    }

    /// Get the ids of the objects related to a profile, such as its `viewers`.
    pub async fn get_relationship_descriptors(
        &self,
        id: &str,
        relationship: &str,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<ObjectDescriptor>> {
        let endpoint = profile(id)
            .raw_segment("relationships")
            .segment(relationship);
        self.gti.0.get_related(&page(endpoint, limit, cursor)).await
    }

    /// Get the threats linked to a profile, and why each one is.
    ///
    /// `filter` takes terms such as `recommendation_source:`, `collection_type:`, and
    /// `source_region:`, joined with `AND` and `OR`.
    pub async fn get_recommendations(
        &self,
        id: &str,
        filter: Option<&str>,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<Recommendation>> {
        let endpoint = profile(id)
            .raw_segment("recommendations")
            .query_opt("filter", filter);
        self.gti.0.get(&page(endpoint, limit, cursor)).await
    }

    /// Iterate over the threats linked to a profile.
    pub fn get_recommendations_iterator(
        &self,
        id: &str,
        filter: Option<&str>,
    ) -> CollectionIterator<'_, Recommendation> {
        let endpoint = profile(id)
            .raw_segment("recommendations")
            .query_opt("filter", filter)
            .build();
        CollectionIterator::new(&self.gti.0, endpoint)
    }

    /// Link threats to a profile by hand.
    pub async fn add_threats(&self, id: &str, threats: &[&str]) -> Result<()> {
        let list = Self::list_path(id, "recommendations");
        self.gti.0.post_no_content(&list, &links(threats)?).await
    }

    /// Take threats off a profile.
    pub async fn remove_threats(&self, id: &str, threats: &[&str]) -> Result<()> {
        let list = Self::list_path(id, "recommendations");
        self.gti.0.delete_with_body(&list, &links(threats)?).await
    }

    /// Get what happened to the threats linked to a profile.
    pub async fn get_timeline(
        &self,
        id: &str,
        query: &TimelineQuery,
    ) -> Result<Collection<TimelineEvent>> {
        let events = (!query.events.is_empty()).then(|| query.events.join(","));
        let endpoint = profile(id)
            .raw_segment("timeline/associations")
            .query_opt("later_than", query.later_than)
            .query_opt("before_than", query.before_than)
            .query_opt("events", events);
        let cursor = query.cursor.as_deref();
        self.gti.0.get(&page(endpoint, query.limit, cursor)).await
    }

    /// Download the threats linked to a profile as a file of up to 32 MB.
    ///
    /// Use [`get_download_url`](Self::get_download_url) for a larger one.
    pub async fn download(
        &self,
        id: &str,
        format: ProfileExportFormat,
        limit: Option<u32>,
    ) -> Result<Vec<u8>> {
        let endpoint = profile(id)
            .raw_segment("download")
            .raw_segment(format.as_str())
            .query_opt("limit", limit)
            .build();
        self.gti.bytes(&endpoint).await
    }

    /// Get a signed address for the file. Anyone who has the address can download it, so
    /// keep it out of logs, and don't send your API key to it.
    pub async fn get_download_url(&self, id: &str, format: ProfileExportFormat) -> Result<String> {
        let endpoint = profile(id)
            .raw_segment("download_url")
            .raw_segment(format.as_str())
            .build();
        let reply: super::SignedUrl = self.gti.0.get(&endpoint).await?;
        Ok(reply.data)
    }
}

fn links(threats: &[&str]) -> Result<Value> {
    if threats.is_empty() {
        return Err(Error::bad_request("Name at least one threat"));
    }
    let threats: Vec<_> = threats
        .iter()
        .map(|threat| json!({"type": "collection", "id": threat}))
        .collect();
    Ok(json!({"data": threats}))
}

impl GtiClient {
    /// Get the client for threat profiles
    pub fn threat_profiles(&self) -> ThreatProfilesClient<'_> {
        ThreatProfilesClient { gti: self }
    }
}
