use super::types::*;
use crate::comments::Comment;
use crate::objects::{Collection, CollectionIterator, unwrap_object};
use crate::sharing::{self, AccessRole};
use crate::{Client, Error, Result};
use serde_json::{Value, json};

/// Client for Graph operations
pub struct GraphClient<'a> {
    pub(crate) client: &'a Client,
}

impl<'a> GraphClient<'a> {
    pub fn new(client: &'a Client) -> Self {
        Self { client }
    }

    /// Build a URL with query parameters
    fn build_url(
        base: &str,
        filter: Option<&str>,
        order: Option<&str>,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> String {
        let mut url = String::from(base);
        url.push('?');

        if let Some(f) = filter {
            url.push_str(&format!("filter={}&", urlencoding::encode(f)));
        }

        if let Some(o) = order {
            url.push_str(&format!("order={}&", urlencoding::encode(o)));
        }

        if let Some(l) = limit {
            url.push_str(&format!("limit={}&", l));
        }

        if let Some(c) = cursor {
            url.push_str(&format!("cursor={}&", urlencoding::encode(c)));
        }

        // Remove trailing '&' or '?'
        url.pop();
        url
    }

    /// Build a URL for a specific graph with pagination
    fn build_graph_url(
        graph_id: &str,
        suffix: &str,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> String {
        let base = format!("graphs/{}/{}", urlencoding::encode(graph_id), suffix);
        Self::build_url(&base, None, None, limit, cursor)
    }

    /// List graphs
    ///
    /// Accepted filters:
    /// - owner:`<username>`, group:`<group>`, visible_to_user:`<username>`
    /// - name:`<text>`, private:true|false
    /// - file, domain, ip_address or url: graphs that contain the entity
    pub async fn list_graphs(
        &self,
        filter: Option<&str>,
        order: Option<GraphOrder>,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<Graph>> {
        let order_str = order.map(|o| o.to_string());
        let url = Self::build_url("graphs", filter, order_str, limit, cursor);
        self.client.get(&url).await
    }

    /// List graphs with pagination support
    pub fn list_graphs_iterator(
        &self,
        filter: Option<&str>,
        order: Option<GraphOrder>,
    ) -> CollectionIterator<'_, Graph> {
        let order_str = order.map(|o| o.to_string());
        let url = Self::build_url("graphs", filter, order_str, None, None);
        CollectionIterator::new(self.client, url)
    }

    /// Get a graph by ID
    pub async fn get_graph(&self, graph_id: &str) -> Result<Graph> {
        let url = format!("graphs/{}", urlencoding::encode(graph_id));
        self.client.get_object(&url).await
    }

    /// Create a new graph
    ///
    /// The API calls the name `graph_data.description` and the visibility `private`,
    /// so both are sent that way.
    pub async fn create_graph(&self, request: &CreateGraphRequest) -> Result<Graph> {
        self.client
            .post_object("graphs", &documented_body(request)?)
            .await
    }

    /// Update a graph
    pub async fn update_graph(
        &self,
        graph_id: &str,
        request: &UpdateGraphRequest,
    ) -> Result<Graph> {
        let url = format!("graphs/{}", urlencoding::encode(graph_id));
        let reply = self.client.patch(&url, &documented_body(request)?).await?;
        let mut graph: Value = unwrap_object(reply);
        // The documented reply leaves the id out.
        if graph.is_object() && graph["id"].is_null() {
            graph["id"] = graph_id.into();
        }
        Ok(serde_json::from_value(graph)?)
    }

    /// Delete a graph
    pub async fn delete_graph(&self, graph_id: &str) -> Result<()> {
        let url = format!("graphs/{}", urlencoding::encode(graph_id));
        self.client.delete(&url).await
    }

    /// Get comments on a graph
    pub async fn get_graph_comments(
        &self,
        graph_id: &str,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<Comment>> {
        let url = Self::build_graph_url(graph_id, "comments", limit, cursor);
        self.client.get(&url).await
    }

    /// Get comments with pagination support
    pub fn get_graph_comments_iterator(&self, graph_id: &str) -> CollectionIterator<'_, Comment> {
        let url = format!("graphs/{}/comments", urlencoding::encode(graph_id));
        CollectionIterator::new(self.client, url)
    }

    /// Add a comment to a graph
    pub async fn add_graph_comment(&self, graph_id: &str, comment_text: &str) -> Result<Comment> {
        let url = format!("graphs/{}/comments", urlencoding::encode(graph_id));
        let request = AddGraphCommentRequest {
            data: AddGraphCommentData {
                object_type: "comment".to_string(),
                attributes: AddGraphCommentAttributes {
                    text: comment_text.to_string(),
                },
            },
        };
        self.client.post_object(&url, &request).await
    }

    /// Get related objects for a graph
    ///
    /// Supported relationships:
    /// - owner: the user who owns the graph, as a collection of one. To get the typed owner
    ///   itself, use [`Self::get_graph_owner`]
    /// - editors: Returns users who can edit the graph
    /// - viewers: Returns users who can view the graph
    /// - group: Returns the group the graph belongs to
    pub async fn get_graph_relationship<T>(
        &self,
        graph_id: &str,
        relationship: &str,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<T>>
    where
        T: serde::de::DeserializeOwned,
    {
        let url = Self::build_graph_url(graph_id, relationship, limit, cursor);
        self.client.get_related(&url).await
    }

    /// Get object descriptors related to a graph (minimal info)
    ///
    /// This returns just the related object's IDs and context attributes
    /// instead of returning all attributes
    pub async fn get_graph_relationship_descriptors(
        &self,
        graph_id: &str,
        relationship: &str,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<Collection<GraphRelationshipDescriptor>> {
        let suffix = format!("relationships/{}", relationship);
        let url = Self::build_graph_url(graph_id, &suffix, limit, cursor);
        self.client.get_related(&url).await
    }

    /// Get a relationship iterator for pagination
    pub fn get_graph_relationship_iterator<T>(
        &self,
        graph_id: &str,
        relationship: &str,
    ) -> CollectionIterator<'_, T>
    where
        T: serde::de::DeserializeOwned + Clone,
    {
        let url = format!("graphs/{}/{}", urlencoding::encode(graph_id), relationship);
        CollectionIterator::new(self.client, url)
    }

    /// Get the user who owns a graph
    pub async fn get_graph_owner(&self, graph_id: &str) -> Result<GraphOwner> {
        let url = format!("graphs/{}/owner", urlencoding::encode(graph_id));
        self.client.get_object(&url).await
    }

    fn access_list(graph_id: &str, role: AccessRole) -> String {
        format!(
            "graphs/{}/relationships/{}",
            urlencoding::encode(graph_id),
            role.relationship()
        )
    }

    fn access_entry(graph_id: &str, role: AccessRole, user_or_group_id: &str) -> String {
        format!(
            "{}/{}",
            Self::access_list(graph_id, role),
            urlencoding::encode(user_or_group_id)
        )
    }

    /// Let users or groups view or edit a graph
    pub async fn grant_graph_access(
        &self,
        graph_id: &str,
        role: AccessRole,
        who: &[PermissionDescriptor],
    ) -> Result<()> {
        sharing::grant(self.client, &Self::access_list(graph_id, role), who).await
    }

    /// Take a user's or group's access to a graph away
    pub async fn revoke_graph_access(
        &self,
        graph_id: &str,
        role: AccessRole,
        user_or_group_id: &str,
    ) -> Result<()> {
        self.client
            .delete(&Self::access_entry(graph_id, role, user_or_group_id))
            .await
    }

    /// Check whether a graph is shared with a user or group in this role
    pub async fn check_graph_access(
        &self,
        graph_id: &str,
        role: AccessRole,
        user_or_group_id: &str,
    ) -> Result<bool> {
        let url = Self::access_entry(graph_id, role, user_or_group_id);
        let reply: GraphPermissionCheckResponse = self.client.get(&url).await?;
        Ok(reply.data)
    }

    async fn grant_users(&self, graph_id: &str, role: AccessRole, ids: &[String]) -> Result<()> {
        let users: Vec<_> = ids
            .iter()
            .cloned()
            .map(PermissionDescriptor::user)
            .collect();
        self.grant_graph_access(graph_id, role, &users).await
    }

    /// The API takes one user or group per request.
    async fn revoke_each(&self, graph_id: &str, role: AccessRole, ids: &[String]) -> Result<()> {
        for id in ids {
            self.revoke_graph_access(graph_id, role, id).await?;
        }
        Ok(())
    }

    /// Add users as editors of a graph. For groups, use [`Self::grant_graph_access`].
    pub async fn add_graph_editors(&self, graph_id: &str, user_ids: &[String]) -> Result<()> {
        self.grant_users(graph_id, AccessRole::Editor, user_ids)
            .await
    }

    /// Remove editors from a graph, one request each. Stops at the first failure.
    pub async fn remove_graph_editors(&self, graph_id: &str, user_ids: &[String]) -> Result<()> {
        self.revoke_each(graph_id, AccessRole::Editor, user_ids)
            .await
    }

    /// Add users as viewers of a graph. For groups, use [`Self::grant_graph_access`].
    pub async fn add_graph_viewers(&self, graph_id: &str, user_ids: &[String]) -> Result<()> {
        self.grant_users(graph_id, AccessRole::Viewer, user_ids)
            .await
    }

    /// Remove viewers from a graph, one request each. Stops at the first failure.
    pub async fn remove_graph_viewers(&self, graph_id: &str, user_ids: &[String]) -> Result<()> {
        self.revoke_each(graph_id, AccessRole::Viewer, user_ids)
            .await
    }
}

/// Move the name and visibility to where the graphs API reads them.
fn documented_body(request: &impl serde::Serialize) -> Result<Value> {
    let mut body = serde_json::to_value(request)?;
    let Some(attributes) = body
        .pointer_mut("/data/attributes")
        .and_then(Value::as_object_mut)
    else {
        return Ok(body);
    };
    if let Some(name) = attributes.remove("name") {
        let graph_data = attributes.entry("graph_data").or_insert_with(|| json!({}));
        if let Some(graph_data) = graph_data.as_object_mut() {
            graph_data.entry("description").or_insert(name);
        }
    }
    if let Some(visibility) = attributes.remove("visibility") {
        // A wrong guess here could publish a graph.
        let private = match visibility.as_str() {
            Some("private") => true,
            Some("public") => false,
            _ => {
                return Err(Error::bad_request(
                    "Graph visibility must be \"private\" or \"public\"",
                ));
            }
        };
        let sent = attributes.entry("private").or_insert(Value::Bool(private));
        if *sent != Value::Bool(private) {
            return Err(Error::bad_request(
                "Graph visibility and private contradict each other",
            ));
        }
    }
    Ok(body)
}
