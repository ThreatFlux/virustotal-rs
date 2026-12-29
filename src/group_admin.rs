//! Administration of a group: usage, roles, service accounts and the activity log.
//!
//! Every call here needs the API key of a group administrator.

use crate::groups::GroupsClient;
use crate::objects::{Collection, CollectionIterator, Object, ObjectDescriptor};
use crate::url_utils::EndpointBuilder;
use crate::usage::{ApiUsage, GroupQuotaName, UsagePeriod};
use crate::{ApiKey, Client, Error, Result};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;

const SERVICE_ACCOUNT: &str = "service_account";

/// What a group member or service account may do.
///
/// The group's licence decides which roles it can give.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GroupRole {
    #[serde(rename = "USER_ROLE_GROUP_ADMIN")]
    GroupAdmin,
    #[serde(rename = "USER_ROLE_PRIVATE_SCANNING")]
    PrivateScanning,
    #[serde(rename = "USER_ROLE_FILE_DOWNLOADS")]
    FileDownloads,
    #[serde(rename = "USER_ROLE_FILE_UPLOADS")]
    FileUploads,
    #[serde(rename = "USER_ROLE_PRIVATE_FILE_UPLOADS")]
    PrivateFileUploads,
    #[serde(rename = "USER_ROLE_PRIVATE_FILE_DOWNLOADS")]
    PrivateFileDownloads,
    /// A role this version doesn't know yet
    #[serde(untagged)]
    Other(String),
}

/// Change to one member's roles or daily API allowance.
#[derive(Debug, Clone, Serialize)]
pub struct MemberUpdate {
    id: String,
    context_attributes: MemberContext,
}

#[derive(Debug, Clone, Default, Serialize)]
struct MemberContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    roles: Option<Vec<GroupRole>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    add_roles: Option<Vec<GroupRole>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remove_roles: Option<Vec<GroupRole>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quota_limits: Option<Value>,
}

impl MemberUpdate {
    fn new(id: impl Into<String>, context_attributes: MemberContext) -> Self {
        Self {
            id: id.into(),
            context_attributes,
        }
    }

    /// Replace every role the member has. An empty list takes all of them away.
    pub fn set_roles(id: impl Into<String>, roles: Vec<GroupRole>) -> Self {
        let roles = Some(roles);
        Self::new(
            id,
            MemberContext {
                roles,
                ..Default::default()
            },
        )
    }

    /// Add roles and keep the others. For users only.
    pub fn add_roles(id: impl Into<String>, roles: Vec<GroupRole>) -> Self {
        let add_roles = Some(roles);
        Self::new(
            id,
            MemberContext {
                add_roles,
                ..Default::default()
            },
        )
    }

    /// Take these roles away and keep the others. For users only.
    pub fn remove_roles(id: impl Into<String>, roles: Vec<GroupRole>) -> Self {
        let remove_roles = Some(roles);
        Self::new(
            id,
            MemberContext {
                remove_roles,
                ..Default::default()
            },
        )
    }

    /// Limit how many API requests the member can make in a day.
    pub fn set_daily_api_requests(id: impl Into<String>, allowed: u64) -> Self {
        let quota_limits = Some(json!({"api_requests_daily": {"allowed": allowed}}));
        Self::new(
            id,
            MemberContext {
                quota_limits,
                ..Default::default()
            },
        )
    }
}

/// An account for a program instead of a person.
#[derive(Debug, Clone, Deserialize)]
pub struct ServiceAccount {
    #[serde(flatten)]
    pub object: Object<ServiceAccountAttributes>,
    /// What the account is in its group, such as its `roles`
    #[serde(default)]
    pub context_attributes: HashMap<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ServiceAccountAttributes {
    /// The account's API key, shown to group administrators only. Debug output hides it.
    #[serde(default, deserialize_with = "api_key")]
    pub apikey: Option<ApiKey>,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub status: Option<String>,
    pub reputation: Option<i64>,
    pub user_since: Option<i64>,
    pub privileges: Option<HashMap<String, Value>>,
    pub quotas: Option<HashMap<String, Value>>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, Value>,
}

fn api_key<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<ApiKey>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.map(ApiKey::from))
}

/// One administrative action in a group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityLogEntry {
    #[serde(flatten)]
    pub object: Object<ActivityLogAttributes>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActivityLogAttributes {
    /// Such as `ADD_GROUP_USER` or `DELETE_GROUP_ADMIN`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// When it happened (UTC timestamp)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<i64>,
    /// Address the request came from
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// Details of the action, such as the affected `user`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<HashMap<String, Value>>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, Value>,
}

/// Which users of a group used up a quota.
#[derive(Debug, Clone, Default)]
pub struct QuotaConsumersQuery {
    /// `YYYY-MM`, or `YYYY-MM-DD` for a quota on API requests. The current month if `None`.
    pub period: Option<String>,
    /// Put the smallest consumer first
    pub ascending: bool,
    /// Up to 40
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// A group member with the amount they used.
#[derive(Debug, Clone, Deserialize)]
pub struct QuotaConsumer {
    #[serde(flatten)]
    pub object: Object<QuotaConsumerAttributes>,
    #[serde(default)]
    pub context_attributes: QuotaConsumption,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct QuotaConsumerAttributes {
    /// Only there if you are that user. Debug output hides it.
    #[serde(default, deserialize_with = "api_key")]
    pub apikey: Option<ApiKey>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QuotaConsumption {
    #[serde(default)]
    pub quota_consumed_from_group: u64,
}

fn group(id: &str) -> EndpointBuilder {
    EndpointBuilder::new().raw_segment("groups").segment(id)
}

fn members(kind: &str, updates: &[MemberUpdate]) -> Result<Value> {
    if updates.is_empty() {
        return Err(Error::bad_request("Name at least one member to update"));
    }
    let members = updates
        .iter()
        .map(|update| {
            let mut member = serde_json::to_value(update)?;
            member["type"] = json!(kind);
            Ok(member)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({"data": members}))
}

impl GroupsClient {
    /// Get the API requests that a group made, by endpoint.
    pub async fn get_api_usage(&self, group_id: &str, period: &UsagePeriod) -> Result<ApiUsage> {
        let endpoint = period.endpoint(group(group_id).build());
        self.client().get_object(&endpoint).await
    }

    /// Get the members that used a quota, the largest consumer first.
    pub async fn get_quota_consumers(
        &self,
        group_id: &str,
        quota: GroupQuotaName,
        query: &QuotaConsumersQuery,
    ) -> Result<Collection<QuotaConsumer>> {
        let endpoint = group(group_id)
            .raw_segment("users_consuming_quota")
            .raw_segment(quota.as_str())
            .query("order", if query.ascending { "asc" } else { "desc" })
            .query_opt("period", query.period.as_deref())
            .query_opt("limit", query.limit.map(|limit| limit.min(40))) // Max 40
            .query_opt("cursor", query.cursor.as_deref())
            .build();
        self.client().get(&endpoint).await
    }

    /// Change the roles or the daily API allowance of group members.
    pub async fn update_users(&self, group_id: &str, updates: &[MemberUpdate]) -> Result<()> {
        let endpoint = group(group_id).raw_segment("relationships/users").build();
        let body = members("user", updates)?;
        self.client().patch_no_content(&endpoint, &body).await
    }

    /// Get the service accounts of a group.
    pub async fn get_service_accounts(&self, group_id: &str) -> Result<Collection<ServiceAccount>> {
        let list = "relationships/service_accounts";
        let endpoint = group(group_id).raw_segment(list).build();
        self.client().get(&endpoint).await
    }

    /// Create service accounts. Each id must be new in the group.
    ///
    /// VirusTotal puts the group's id in front, so `bot` in the group `soc` becomes
    /// `soc_bot`. Read the accounts back with
    /// [`get_service_accounts`](Self::get_service_accounts), which also shows their API keys.
    pub async fn create_service_accounts(&self, group_id: &str, ids: &[&str]) -> Result<()> {
        if ids.is_empty() {
            return Err(Error::bad_request("Name at least one service account"));
        }
        let accounts: Vec<_> = ids
            .iter()
            .map(|id| ObjectDescriptor {
                object_type: SERVICE_ACCOUNT.to_string(),
                id: (*id).to_string(),
            })
            .collect();
        let list = "relationships/service_accounts";
        let endpoint = group(group_id).raw_segment(list).build();
        let body = json!({"data": accounts});
        self.client().post_no_content(&endpoint, &body).await
    }

    /// Change the roles or the daily API allowance of service accounts, by their full id,
    /// such as `soc_bot`.
    ///
    /// The API can only replace the roles of a service account, so an update made with
    /// [`MemberUpdate::add_roles`] or [`MemberUpdate::remove_roles`] is refused here.
    pub async fn update_service_accounts(
        &self,
        group_id: &str,
        updates: &[MemberUpdate],
    ) -> Result<()> {
        let partial = |update: &MemberUpdate| {
            let context = &update.context_attributes;
            context.add_roles.is_some() || context.remove_roles.is_some()
        };
        if updates.iter().any(partial) {
            return Err(Error::bad_request(
                "Set the full list of roles for a service account",
            ));
        }
        let list = "relationships/service_accounts";
        let endpoint = group(group_id).raw_segment(list).build();
        let body = members(SERVICE_ACCOUNT, updates)?;
        self.client().patch_no_content(&endpoint, &body).await
    }

    fn activity_log(group_id: &str, filter: Option<&str>) -> EndpointBuilder {
        group(group_id)
            .raw_segment("activity_log_entries")
            .query_opt("filter", filter)
            .query("relationships", "user,group,target")
    }

    /// Get the administrative actions in a group, with who did what to whom in
    /// `object.relationships`.
    ///
    /// `filter` takes `date:`, `user:`, `target:`, and `action:`, joined with `AND`.
    pub async fn get_activity_log(
        &self,
        group_id: &str,
        filter: Option<&str>,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<ActivityLogEntry>> {
        let endpoint = Self::activity_log(group_id, filter)
            .query_opt("limit", limit.map(|limit| limit.min(40))) // Max 40
            .query_opt("cursor", cursor)
            .build();
        self.client().get(&endpoint).await
    }

    /// Iterate over the administrative actions in a group.
    pub fn get_activity_log_iterator(
        &self,
        group_id: &str,
        filter: Option<&str>,
    ) -> CollectionIterator<'_, ActivityLogEntry> {
        let endpoint = Self::activity_log(group_id, filter).build();
        CollectionIterator::new(self.client(), endpoint)
    }
}

/// Client for service accounts
pub struct ServiceAccountsClient<'a> {
    client: &'a Client,
}

impl ServiceAccountsClient<'_> {
    /// Get a service account by its full id, `<group id>_<account id>`.
    pub async fn get(&self, id: &str) -> Result<ServiceAccount> {
        let endpoint = format!("service_accounts/{}", urlencoding::encode(id));
        self.client.get_object(&endpoint).await
    }
}

impl Client {
    /// Get the client for service accounts
    pub fn service_accounts(&self) -> ServiceAccountsClient<'_> {
        ServiceAccountsClient { client: self }
    }
}
