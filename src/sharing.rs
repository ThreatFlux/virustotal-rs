//! Viewer and editor access, shared by graphs, private files, private URLs, saved searches and threat profiles.

use crate::graphs::{GrantPermissionRequest, PermissionDescriptor};
use crate::{Client, Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;

/// What a user or group may do with an object that is shared with them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessRole {
    Viewer,
    Editor,
}

impl AccessRole {
    /// Name of the relationship that lists the users and groups with this role.
    pub const fn relationship(self) -> &'static str {
        match self {
            Self::Viewer => "viewers",
            Self::Editor => "editors",
        }
    }
}

impl fmt::Display for AccessRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Viewer => "viewer",
            Self::Editor => "editor",
        })
    }
}

/// How the user behind the API key can use an object.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccessContext {
    /// `owner`, `editor`, or `viewer`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Whether someone else owns the object and shared it
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_with_me: Option<bool>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, serde_json::Value>,
}

fn descriptors(who: &[PermissionDescriptor]) -> Result<GrantPermissionRequest> {
    if who.is_empty() {
        return Err(Error::bad_request("Name at least one user or group"));
    }
    Ok(GrantPermissionRequest { data: who.to_vec() })
}

/// Give access through a relationship list, such as `graphs/{id}/relationships/editors`.
pub(crate) async fn grant(client: &Client, list: &str, who: &[PermissionDescriptor]) -> Result<()> {
    client.post_no_content(list, &descriptors(who)?).await
}

/// Take access away where the API expects the users and groups in the body.
pub(crate) async fn revoke(
    client: &Client,
    list: &str,
    who: &[PermissionDescriptor],
) -> Result<()> {
    client.delete_with_body(list, &descriptors(who)?).await
}
