//! Saved VirusTotal Intelligence searches, private or shared.

use crate::graphs::PermissionDescriptor;
use crate::objects::{Collection, CollectionIterator, Object, ObjectDescriptor};
use crate::sharing::{self, AccessContext, AccessRole};
use crate::url_utils::EndpointBuilder;
use crate::{Client, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedSearch {
    #[serde(flatten)]
    pub object: Object<SavedSearchAttributes>,
    /// How you can use the search
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_attributes: Option<AccessContext>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SavedSearchAttributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    /// `Crowdsourced` or `Partner`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creation_date: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modification_date: Option<i64>,
    /// `0` when the search never ran
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_execution_date: Option<i64>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, serde_json::Value>,
}

/// A search to save.
///
/// It is sent as private unless you call [`public`](Self::public), which shows it to
/// every VirusTotal user.
#[derive(Debug, Clone, Serialize)]
pub struct NewSavedSearch {
    name: String,
    search_query: String,
    private: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
}

impl NewSavedSearch {
    pub fn new(name: impl Into<String>, search_query: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            search_query: search_query.into(),
            private: true,
            description: None,
            tags: Vec::new(),
        }
    }

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.push(tag.into());
        self
    }

    /// Show the search to every VirusTotal user.
    pub fn public(mut self) -> Self {
        self.private = false;
        self
    }
}

/// Changes to a saved search. Fields left at `None` stay as they are.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SavedSearchUpdate {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_query: Option<String>,
    /// `false` shows the search to every VirusTotal user
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private: Option<bool>,
    /// The full new list. An empty one removes every tag.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
}

/// Client for saved searches
pub struct SavedSearchesClient<'a> {
    client: &'a Client,
}

fn saved_search(id: &str) -> EndpointBuilder {
    EndpointBuilder::new()
        .raw_segment("saved_searches")
        .segment(id)
}

impl SavedSearchesClient<'_> {
    fn list_endpoint(filter: Option<&str>, order: Option<&str>) -> EndpointBuilder {
        EndpointBuilder::new()
            .raw_segment("saved_searches")
            .query_opt("filter", filter)
            .query_opt("order", order)
    }

    /// List the searches you can see.
    ///
    /// `filter` takes `creation_date:`, `last_modification_date:`, `shared_with_me:true`,
    /// `origin:`, `owner:`, `editor:`, and `viewer:`, separated by spaces. `order` takes
    /// `name`, `creation_date`, or `last_modification_date`, followed by `+` or `-`.
    pub async fn list(
        &self,
        filter: Option<&str>,
        order: Option<&str>,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<SavedSearch>> {
        let endpoint = Self::list_endpoint(filter, order)
            .query_opt("limit", limit.map(|limit| limit.min(40))) // Max 40
            .query_opt("cursor", cursor)
            .build();
        self.client.get(&endpoint).await
    }

    /// Iterate over the searches you can see. Takes what [`list`](Self::list) takes.
    pub fn list_iterator(
        &self,
        filter: Option<&str>,
        order: Option<&str>,
    ) -> CollectionIterator<'_, SavedSearch> {
        CollectionIterator::new(self.client, Self::list_endpoint(filter, order).build())
    }

    pub async fn get(&self, id: &str) -> Result<SavedSearch> {
        self.client.get_object(&saved_search(id).build()).await
    }

    pub async fn create(&self, search: &NewSavedSearch) -> Result<SavedSearch> {
        let body = json!({"data": {"type": "saved_search", "attributes": search}});
        self.client.post_object("saved_searches", &body).await
    }

    /// Change a search that you own or can edit.
    pub async fn update(&self, id: &str, changes: &SavedSearchUpdate) -> Result<SavedSearch> {
        let body = json!({"data": {"type": "saved_search", "attributes": changes}});
        let endpoint = saved_search(id).build();
        self.client.patch_object(&endpoint, &body).await
    }

    pub async fn delete(&self, id: &str) -> Result<()> {
        self.client.delete(&saved_search(id).build()).await
    }

    // Unlike other resources, these two operations are documented under `relationship`,
    // not `relationships`.
    fn access_list(id: &str, role: AccessRole) -> String {
        saved_search(id)
            .raw_segment("relationship")
            .raw_segment(role.relationship())
            .build()
    }

    /// Share a search. Only members of the owner's group can become editors.
    pub async fn grant_access(
        &self,
        id: &str,
        role: AccessRole,
        who: &[PermissionDescriptor],
    ) -> Result<()> {
        sharing::grant(self.client, &Self::access_list(id, role), who).await
    }

    /// Stop sharing a search with users or groups.
    pub async fn revoke_access(
        &self,
        id: &str,
        role: AccessRole,
        who: &[PermissionDescriptor],
    ) -> Result<()> {
        sharing::revoke(self.client, &Self::access_list(id, role), who).await
    }

    /// Get the users and groups that a search is shared with. Only the owner and the
    /// editors can see them.
    pub async fn get_relationship<T: DeserializeOwned>(
        &self,
        id: &str,
        relationship: &str,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<T>> {
        let endpoint = saved_search(id)
            .segment(relationship)
            .query_opt("limit", limit.map(|limit| limit.min(40))) // Max 40
            .query_opt("cursor", cursor)
            .build();
        self.client.get(&endpoint).await
    }

    /// Get only the ids of the objects related to a search.
    pub async fn get_relationship_descriptors(
        &self,
        id: &str,
        relationship: &str,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<ObjectDescriptor>> {
        let relationship = format!("relationships/{}", urlencoding::encode(relationship));
        let endpoint = saved_search(id)
            .raw_segment(&relationship)
            .query_opt("limit", limit.map(|limit| limit.min(40))) // Max 40
            .query_opt("cursor", cursor)
            .build();
        self.client.get(&endpoint).await
    }
}

impl Client {
    /// Get the client for saved searches
    pub fn saved_searches(&self) -> SavedSearchesClient<'_> {
        SavedSearchesClient { client: self }
    }
}
