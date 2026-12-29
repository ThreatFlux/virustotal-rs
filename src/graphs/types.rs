use crate::{impl_enum_to_string, objects::Object};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Represents a Graph in `VirusTotal`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Graph {
    #[serde(flatten)]
    pub object: Object<GraphAttributes>,
}

/// Attributes for a Graph
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GraphAttributes {
    /// Graph name
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Graph description
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// Graph type
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graph_type: Option<String>,

    /// Owner of the graph
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,

    /// Creation date (UTC timestamp)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creation_date: Option<i64>,

    /// Last modification date (UTC timestamp), `last_modified_date` in the API
    #[serde(
        rename = "last_modified_date",
        alias = "modification_date",
        skip_serializing_if = "Option::is_none"
    )]
    pub modification_date: Option<i64>,

    /// Whether only the owner and the people it is shared with can see the graph
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private: Option<bool>,

    /// Number of comments
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comments_count: Option<u64>,

    /// Number of times the graph was opened
    #[serde(skip_serializing_if = "Option::is_none")]
    pub views_count: Option<u64>,

    /// Entities in the graph
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<GraphNode>>,

    /// Connections between the entities
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<Vec<GraphLink>>,

    /// Number of nodes
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nodes_count: Option<u32>,

    /// Number of edges
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edges_count: Option<u32>,

    /// Graph visibility (public/private)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,

    /// Tags associated with the graph
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,

    /// Title (`description`) and format version of the graph
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graph_data: Option<serde_json::Value>,

    /// Additional attributes
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, serde_json::Value>,
}

/// Request to create a new Graph
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGraphRequest {
    pub data: CreateGraphData,
}

/// Data for creating a Graph
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGraphData {
    #[serde(rename = "type")]
    pub object_type: String,
    pub attributes: CreateGraphAttributes,
}

/// Attributes for creating a Graph
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGraphAttributes {
    /// Graph name (required)
    pub name: String,

    /// Graph description (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// Graph type (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graph_type: Option<String>,

    /// Graph visibility (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,

    /// Tags (optional)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,

    /// Title (`description`) and format version. The client fills `description` in
    /// from `name` when it is missing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub graph_data: Option<serde_json::Value>,

    /// Whether only you and the people you share it with can see the graph
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private: Option<bool>,

    /// Entities in the graph
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<GraphNode>>,

    /// Connections between the entities
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<Vec<GraphLink>>,
}

/// An entity in a graph, or the hub that joins a group of related entities.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GraphNode {
    /// `file`, `url`, `domain`, `ip_address`, `relationship`, and so on
    #[serde(rename = "type")]
    pub node_type: String,
    /// Identifier of the entity, such as a hash or a domain
    pub entity_id: String,
    /// Position in the node list
    #[serde(default)]
    pub index: i64,
    #[serde(default)]
    pub x: f64,
    #[serde(default)]
    pub y: f64,
    /// Fixed horizontal position
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fx: Option<f64>,
    /// Fixed vertical position
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fy: Option<f64>,
    /// Label
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entity_attributes: Option<serde_json::Value>,
}

/// A connection between two nodes, by their `entity_id`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GraphLink {
    pub connection_type: String,
    pub source: String,
    pub target: String,
}

/// Request to update a Graph
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateGraphRequest {
    pub data: UpdateGraphData,
}

/// Data for updating a Graph
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateGraphData {
    #[serde(rename = "type")]
    pub object_type: String,
    pub id: String,
    pub attributes: UpdateGraphAttributes,
}

/// Attributes for updating a Graph
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UpdateGraphAttributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub graph_type: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub graph_data: Option<serde_json::Value>,

    /// Whether only you and the people you share it with can see the graph
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private: Option<bool>,

    /// Entities in the graph, replacing the current ones
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<GraphNode>>,

    /// Connections between the entities, replacing the current ones
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<Vec<GraphLink>>,
}

/// Request to add a comment to a graph
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddGraphCommentRequest {
    pub data: AddGraphCommentData,
}

/// Data for adding a comment to a graph
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddGraphCommentData {
    #[serde(rename = "type")]
    pub object_type: String,
    pub attributes: AddGraphCommentAttributes,
}

/// Attributes for adding a comment to a graph
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddGraphCommentAttributes {
    pub text: String,
}

/// Graph visibility options
#[derive(Debug, Clone, Copy)]
pub enum GraphVisibility {
    Public,
    Private,
}

impl_enum_to_string! {
    GraphVisibility {
        Public => "public",
        Private => "private",
    }
}

/// User information for graph owner
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphOwner {
    #[serde(flatten)]
    pub object: Object<GraphOwnerAttributes>,
}

/// Attributes for graph owner
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphOwnerAttributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_phrase: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub reputation: Option<i32>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_since: Option<i64>,

    #[serde(flatten)]
    pub additional_attributes: HashMap<String, serde_json::Value>,
}

/// Descriptor for graph relationships (minimal info)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphRelationshipDescriptor {
    #[serde(rename = "type")]
    pub object_type: String,
    pub id: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_attributes: Option<serde_json::Value>,
}

/// Request to grant viewer/editor permissions
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantPermissionRequest {
    pub data: Vec<PermissionDescriptor>,
}

/// Descriptor for user/group permissions
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionDescriptor {
    #[serde(rename = "type")]
    pub object_type: String,
    pub id: String,
}

/// Response for permission check
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphPermissionCheckResponse {
    pub data: bool,
}

/// Graph ordering options
#[derive(Debug, Clone, Copy)]
pub enum GraphOrder {
    NameAsc,
    NameDesc,
    CreationDateAsc,
    CreationDateDesc,
    ModificationDateAsc,
    ModificationDateDesc,
    NodesCountAsc,
    NodesCountDesc,
    OwnerAsc,
    OwnerDesc,
    ViewsCountAsc,
    ViewsCountDesc,
    CommentsCountAsc,
    CommentsCountDesc,
}

impl_enum_to_string! {
    GraphOrder {
        NameAsc => "name+",
        NameDesc => "name-",
        CreationDateAsc => "creation_date+",
        CreationDateDesc => "creation_date-",
        ModificationDateAsc => "last_modified_date+",
        ModificationDateDesc => "last_modified_date-",
        NodesCountAsc => "nodes_count+",
        NodesCountDesc => "nodes_count-",
        OwnerAsc => "owner+",
        OwnerDesc => "owner-",
        ViewsCountAsc => "views_count+",
        ViewsCountDesc => "views_count-",
        CommentsCountAsc => "comments_count+",
        CommentsCountDesc => "comments_count-",
    }
}
