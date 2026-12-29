use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;

/// Accept a list, or a single value where the reference describes one.
pub(crate) fn one_or_many<'de, D, T>(deserializer: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<OneOrMany<T>>::deserialize(deserializer)?.map(OneOrMany::into_vec))
}

/// Accept `null` for a field whose public type has no room for it.
pub(crate) fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum OneOrMany<T> {
    Many(Vec<T>),
    One(T),
}

impl<T> OneOrMany<T> {
    pub(crate) fn into_vec(self) -> Vec<T> {
        match self {
            Self::Many(items) => items,
            Self::One(item) => vec![item],
        }
    }
}

/// Google Threat Intelligence's verdict on a file, URL, domain, or IP address.
///
/// It comes only with a GTI licence, and only when the client names a tool. See
/// [`Client::with_tool`](crate::Client::with_tool).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GtiAssessment {
    /// Such as `VERDICT_MALICIOUS` or `VERDICT_BENIGN`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<GtiValue<String>>,
    /// Such as `SEVERITY_NONE` or `SEVERITY_HIGH`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<GtiValue<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threat_score: Option<GtiValue<f64>>,
    /// The reasons in plain language
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(flatten)]
    pub additional_attributes: HashMap<String, serde_json::Value>,
}

/// A value of a [`GtiAssessment`].
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct GtiValue<T> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<T>,
}

/// The reference shows `{"value": 80}` in its examples and `80` in its field list.
impl<'de, T: Deserialize<'de>> Deserialize<'de> for GtiValue<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire<T> {
            Wrapped {
                #[serde(default = "Option::default")]
                value: Option<T>,
            },
            Bare(T),
        }
        let value = match Wire::deserialize(deserializer)? {
            Wire::Wrapped { value } => value,
            Wire::Bare(value) => Some(value),
        };
        Ok(Self { value })
    }
}

impl GtiAssessment {
    pub fn verdict(&self) -> Option<&str> {
        self.verdict.as_ref()?.value.as_deref()
    }

    pub fn severity(&self) -> Option<&str> {
        self.severity.as_ref()?.value.as_deref()
    }

    pub fn threat_score(&self) -> Option<f64> {
        self.threat_score.as_ref()?.value
    }
}

// Common base attributes that appear in multiple resource types
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BaseAttributes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_analysis_date: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_analysis_stats: Option<AnalysisStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_analysis_results: Option<HashMap<String, AnalysisResult>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reputation: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_votes: Option<VoteStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modification_date: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_submission_date: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_submission_date: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AnalysisStats {
    #[serde(default)]
    pub harmless: u32,
    #[serde(default)]
    pub malicious: u32,
    #[serde(default)]
    pub suspicious: u32,
    #[serde(default)]
    pub undetected: u32,
    #[serde(default)]
    pub timeout: u32,
    #[serde(rename = "confirmed-timeout")]
    pub confirmed_timeout: Option<u32>,
    pub failure: Option<u32>,
    #[serde(rename = "type-unsupported")]
    pub type_unsupported: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoteStats {
    pub harmless: u32,
    pub malicious: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub category: String,
    pub result: Option<String>,
    pub method: String,
    pub engine_name: String,
    pub engine_version: Option<String>,
    pub engine_update: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reputation {
    pub value: i32,
}

#[async_trait::async_trait]
pub trait CommentOperations {
    async fn get_comments_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
    ) -> crate::Result<crate::Collection<crate::Comment>>;

    async fn get_comments_with_limit_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        limit: u32,
    ) -> crate::Result<crate::Collection<crate::Comment>>;

    async fn add_comment_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        text: impl Into<String> + Send,
    ) -> crate::Result<crate::Comment>;
}

#[async_trait::async_trait]
pub trait VoteOperations {
    async fn get_votes_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
    ) -> crate::Result<crate::votes::VoteCollection>;

    async fn add_vote_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        verdict: crate::VoteVerdict,
    ) -> crate::Result<crate::Vote>;
}

#[async_trait::async_trait]
pub trait AnalysisOperations {
    async fn analyse_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
    ) -> crate::Result<crate::AnalysisResponse>;

    async fn get_analysis_impl(
        &self,
        client: &crate::Client,
        analysis_id: &str,
    ) -> crate::Result<crate::Analysis>;
}

#[async_trait::async_trait]
pub trait RelationshipOperations {
    async fn get_relationship_impl<T>(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        relationship: &str,
    ) -> crate::Result<crate::Collection<T>>
    where
        T: for<'de> Deserialize<'de> + Send;

    async fn get_relationship_with_limit_impl<T>(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        relationship: &str,
        limit: u32,
    ) -> crate::Result<crate::Collection<T>>
    where
        T: for<'de> Deserialize<'de> + Send;

    async fn get_relationship_descriptors_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        relationship: &str,
    ) -> crate::Result<crate::Collection<crate::objects::ObjectDescriptor>>;

    async fn get_relationship_descriptors_with_limit_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        relationship: &str,
        limit: u32,
    ) -> crate::Result<crate::Collection<crate::objects::ObjectDescriptor>>;
}

pub struct BaseResourceClient;

impl BaseResourceClient {
    /// Helper to build URLs for resource endpoints
    fn build_resource_url(resource_type: &str, resource_id: &str, endpoint: &str) -> String {
        format!("{}/{}/{}", resource_type, resource_id, endpoint)
    }

    /// Helper to build URLs with query parameters
    fn build_resource_url_with_params(
        resource_type: &str,
        resource_id: &str,
        endpoint: &str,
        params: &str,
    ) -> String {
        format!("{}/{}/{}?{}", resource_type, resource_id, endpoint, params)
    }

    /// Helper to build relationship URLs
    fn build_relationship_url(
        resource_type: &str,
        resource_id: &str,
        relationship: &str,
        with_relationships_prefix: bool,
    ) -> String {
        if with_relationships_prefix {
            format!(
                "{}/{}/relationships/{}",
                resource_type, resource_id, relationship
            )
        } else {
            format!("{}/{}/{}", resource_type, resource_id, relationship)
        }
    }
}

#[async_trait::async_trait]
impl CommentOperations for BaseResourceClient {
    async fn get_comments_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
    ) -> crate::Result<crate::Collection<crate::Comment>> {
        let url = Self::build_resource_url(resource_type, resource_id, "comments");
        client.get(&url).await
    }

    async fn get_comments_with_limit_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        limit: u32,
    ) -> crate::Result<crate::Collection<crate::Comment>> {
        let url = Self::build_resource_url_with_params(
            resource_type,
            resource_id,
            "comments",
            &format!("limit={}", limit),
        );
        client.get(&url).await
    }

    async fn add_comment_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        text: impl Into<String> + Send,
    ) -> crate::Result<crate::Comment> {
        use crate::comments::CreateCommentRequest;
        use crate::objects::ObjectResponse;

        let url = Self::build_resource_url(resource_type, resource_id, "comments");
        let request = CreateCommentRequest::new(text);
        let response: ObjectResponse<crate::comments::CommentAttributes> =
            client.post(&url, &request).await?;
        Ok(crate::Comment {
            object: response.data,
        })
    }
}

#[async_trait::async_trait]
impl VoteOperations for BaseResourceClient {
    async fn get_votes_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
    ) -> crate::Result<crate::votes::VoteCollection> {
        let url = Self::build_resource_url(resource_type, resource_id, "votes");
        client.get(&url).await
    }

    async fn add_vote_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        verdict: crate::VoteVerdict,
    ) -> crate::Result<crate::Vote> {
        use crate::objects::ObjectResponse;
        use crate::votes::VoteRequest;

        let url = Self::build_resource_url(resource_type, resource_id, "votes");
        let request = VoteRequest::new(verdict);
        let response: ObjectResponse<crate::votes::VoteAttributes> =
            client.post(&url, &request).await?;
        Ok(crate::Vote {
            object: response.data,
        })
    }
}

#[async_trait::async_trait]
impl AnalysisOperations for BaseResourceClient {
    async fn analyse_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
    ) -> crate::Result<crate::AnalysisResponse> {
        let url = Self::build_resource_url(resource_type, resource_id, "analyse");
        client.post(&url, &serde_json::json!({})).await
    }

    async fn get_analysis_impl(
        &self,
        client: &crate::Client,
        analysis_id: &str,
    ) -> crate::Result<crate::Analysis> {
        use crate::objects::ObjectResponse;

        let url = crate::url_utils::Endpoints::analysis(analysis_id).build();
        let response: ObjectResponse<crate::analysis::AnalysisAttributes> =
            client.get(&url).await?;
        Ok(crate::Analysis {
            object: response.data,
        })
    }
}

#[async_trait::async_trait]
impl RelationshipOperations for BaseResourceClient {
    async fn get_relationship_impl<T>(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        relationship: &str,
    ) -> crate::Result<crate::Collection<T>>
    where
        T: for<'de> Deserialize<'de> + Send,
    {
        let url = Self::build_relationship_url(resource_type, resource_id, relationship, false);
        client.get(&url).await
    }

    async fn get_relationship_with_limit_impl<T>(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        relationship: &str,
        limit: u32,
    ) -> crate::Result<crate::Collection<T>>
    where
        T: for<'de> Deserialize<'de> + Send,
    {
        let url = Self::build_resource_url_with_params(
            resource_type,
            resource_id,
            relationship,
            &format!("limit={}", limit),
        );
        client.get(&url).await
    }

    async fn get_relationship_descriptors_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        relationship: &str,
    ) -> crate::Result<crate::Collection<crate::objects::ObjectDescriptor>> {
        let url = Self::build_relationship_url(resource_type, resource_id, relationship, true);
        client.get(&url).await
    }

    async fn get_relationship_descriptors_with_limit_impl(
        &self,
        client: &crate::Client,
        resource_type: &str,
        resource_id: &str,
        relationship: &str,
        limit: u32,
    ) -> crate::Result<crate::Collection<crate::objects::ObjectDescriptor>> {
        let base_url = Self::build_relationship_url(resource_type, resource_id, relationship, true);
        let url = format!("{}?limit={}", base_url, limit);
        client.get(&url).await
    }
}

#[macro_export]
macro_rules! impl_common_client_methods {
    ($client_type:ty, $resource_type:expr) => {
        impl<'a> $client_type {
            pub fn new(client: &'a $crate::Client) -> Self {
                Self { client }
            }

            pub async fn get_comments(
                &self,
                id: &str,
            ) -> $crate::Result<$crate::Collection<$crate::Comment>> {
                use $crate::common::{BaseResourceClient, CommentOperations};
                let base = BaseResourceClient;
                base.get_comments_impl(self.client, $resource_type, id)
                    .await
            }

            pub async fn get_comments_with_limit(
                &self,
                id: &str,
                limit: u32,
            ) -> $crate::Result<$crate::Collection<$crate::Comment>> {
                use $crate::common::{BaseResourceClient, CommentOperations};
                let base = BaseResourceClient;
                base.get_comments_with_limit_impl(self.client, $resource_type, id, limit)
                    .await
            }

            pub async fn add_comment(
                &self,
                id: &str,
                text: impl Into<String> + Send,
            ) -> $crate::Result<$crate::Comment> {
                use $crate::common::{BaseResourceClient, CommentOperations};
                let base = BaseResourceClient;
                base.add_comment_impl(self.client, $resource_type, id, text)
                    .await
            }

            pub async fn get_votes(
                &self,
                id: &str,
            ) -> $crate::Result<$crate::votes::VoteCollection> {
                use $crate::common::{BaseResourceClient, VoteOperations};
                let base = BaseResourceClient;
                base.get_votes_impl(self.client, $resource_type, id).await
            }

            pub async fn add_vote(
                &self,
                id: &str,
                verdict: $crate::VoteVerdict,
            ) -> $crate::Result<$crate::Vote> {
                use $crate::common::{BaseResourceClient, VoteOperations};
                let base = BaseResourceClient;
                base.add_vote_impl(self.client, $resource_type, id, verdict)
                    .await
            }

            pub async fn analyse(&self, id: &str) -> $crate::Result<$crate::AnalysisResponse> {
                use $crate::common::{AnalysisOperations, BaseResourceClient};
                let base = BaseResourceClient;
                base.analyse_impl(self.client, $resource_type, id).await
            }

            pub async fn get_analysis(
                &self,
                analysis_id: &str,
            ) -> $crate::Result<$crate::Analysis> {
                use $crate::common::{AnalysisOperations, BaseResourceClient};
                let base = BaseResourceClient;
                base.get_analysis_impl(self.client, analysis_id).await
            }

            pub async fn get_relationship<T>(
                &self,
                id: &str,
                relationship: &str,
            ) -> $crate::Result<$crate::Collection<T>>
            where
                T: for<'de> serde::Deserialize<'de> + Send,
            {
                use $crate::common::{BaseResourceClient, RelationshipOperations};
                let base = BaseResourceClient;
                base.get_relationship_impl(self.client, $resource_type, id, relationship)
                    .await
            }

            pub async fn get_relationship_with_limit<T>(
                &self,
                id: &str,
                relationship: &str,
                limit: u32,
            ) -> $crate::Result<$crate::Collection<T>>
            where
                T: for<'de> serde::Deserialize<'de> + Send,
            {
                use $crate::common::{BaseResourceClient, RelationshipOperations};
                let base = BaseResourceClient;
                base.get_relationship_with_limit_impl(
                    self.client,
                    $resource_type,
                    id,
                    relationship,
                    limit,
                )
                .await
            }

            pub async fn get_relationship_descriptors(
                &self,
                id: &str,
                relationship: &str,
            ) -> $crate::Result<$crate::Collection<$crate::objects::ObjectDescriptor>> {
                use $crate::common::{BaseResourceClient, RelationshipOperations};
                let base = BaseResourceClient;
                base.get_relationship_descriptors_impl(
                    self.client,
                    $resource_type,
                    id,
                    relationship,
                )
                .await
            }

            pub async fn get_relationship_descriptors_with_limit(
                &self,
                id: &str,
                relationship: &str,
                limit: u32,
            ) -> $crate::Result<$crate::Collection<$crate::objects::ObjectDescriptor>> {
                use $crate::common::{BaseResourceClient, RelationshipOperations};
                let base = BaseResourceClient;
                base.get_relationship_descriptors_with_limit_impl(
                    self.client,
                    $resource_type,
                    id,
                    relationship,
                    limit,
                )
                .await
            }
        }
    };
}
