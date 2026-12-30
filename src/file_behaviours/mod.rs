//! VirusTotal File Behaviours module
//!
//! This module provides access to VirusTotal file behavior analysis results
//! including sandbox execution data, process trees, network activity, and more.

pub mod client;
pub mod types;

// Re-export public types and client
pub use client::FileBehaviourClient;
pub use types::{
    DnsLookup, DroppedFile, FileBehaviour, FileBehaviourAttributes, FileCopyOperation,
    FileMoveOperation, HttpConversation, IpTraffic, MitreAttackTechnique, ProcessTreeNode,
    RegistryOperation, TlsConversation,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::ObjectOperations;

    #[test]
    fn test_file_behaviour_collection_name() {
        assert_eq!(FileBehaviour::collection_name(), "file_behaviours");
    }

    #[test]
    fn test_file_behaviour_url() {
        let sandbox_id =
            "5353e23f3653402339c93a8565307c6308ff378e03fcf23a4378f31c434030b0_`VirusTotal` Jujubox";
        assert_eq!(
            FileBehaviour::object_url(sandbox_id),
            format!("file_behaviours/{}", sandbox_id)
        );
    }

    #[test]
    fn test_file_behaviour_relationships_url() {
        let sandbox_id = "test_id";
        assert_eq!(
            FileBehaviour::relationships_url(sandbox_id, "contacted_domains"),
            "file_behaviours/test_id/relationships/contacted_domains"
        );
    }

    #[test]
    fn test_file_behaviour_relationship_objects_url() {
        let sandbox_id = "test_id";
        assert_eq!(
            FileBehaviour::relationship_objects_url(sandbox_id, "contacted_domains"),
            "file_behaviours/test_id/contacted_domains"
        );
    }
}
