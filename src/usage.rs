//! API usage and quota of users and groups.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Requests per endpoint.
pub type EndpointUsage = BTreeMap<String, u64>;

/// First and last day of a usage report, as `YYYYMMDD`.
///
/// VirusTotal keeps 60 days and reports at most 30 at once, the last 30 by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsagePeriod {
    pub start_date: Option<String>,
    pub end_date: Option<String>,
}

impl UsagePeriod {
    pub fn new(start_date: impl Into<String>, end_date: impl Into<String>) -> Self {
        Self {
            start_date: Some(start_date.into()),
            end_date: Some(end_date.into()),
        }
    }

    pub(crate) fn endpoint(&self, owner: String) -> String {
        crate::url_utils::EndpointBuilder::new()
            .raw_segment(&owner)
            .raw_segment("api_usage")
            .query_opt("start_date", self.start_date.as_deref())
            .query_opt("end_date", self.end_date.as_deref())
            .build()
    }
}

/// API requests made by a user or group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiUsage {
    /// Requests by day (`YYYY-MM-DD`), then by endpoint
    #[serde(default)]
    pub daily: BTreeMap<String, EndpointUsage>,
    /// Requests by endpoint over the whole period
    #[serde(default)]
    pub total: EndpointUsage,
    /// Daily requests to endpoints that are free of quota
    #[serde(default)]
    pub daily_endpoints_not_consuming_quota: BTreeMap<String, EndpointUsage>,
    /// All requests to endpoints that are free of quota
    #[serde(default)]
    pub total_endpoints_not_consuming_quota: EndpointUsage,
}

/// Limits that apply to a user for one quota, such as `api_requests_daily`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverallQuota {
    /// The user's own limit
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<QuotaUse>,
    /// The limit shared with the user's group
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<QuotaUse>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaUse {
    #[serde(default)]
    pub allowed: u64,
    #[serde(default)]
    pub used: u64,
    /// Group that the limit comes from
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inherited_from: Option<String>,
}

/// A quota that VirusTotal breaks down by group member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GroupQuotaName {
    ApiRequestsDaily,
    ApiRequestsMonthly,
    IntelligenceHuntingRules,
    IntelligenceDownloadsMonthly,
    IntelligenceRetrohuntJobsMonthly,
    IntelligenceVtdiffCreationMonthly,
    IntelligenceSearchesMonthly,
    PrivateScansMonthly,
    PrivateUrlscansMonthly,
}

impl GroupQuotaName {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiRequestsDaily => "api_requests_daily",
            Self::ApiRequestsMonthly => "api_requests_monthly",
            Self::IntelligenceHuntingRules => "intelligence_hunting_rules",
            Self::IntelligenceDownloadsMonthly => "intelligence_downloads_monthly",
            Self::IntelligenceRetrohuntJobsMonthly => "intelligence_retrohunt_jobs_monthly",
            Self::IntelligenceVtdiffCreationMonthly => "intelligence_vtdiff_creation_monthly",
            Self::IntelligenceSearchesMonthly => "intelligence_searches_monthly",
            Self::PrivateScansMonthly => "private_scans_monthly",
            Self::PrivateUrlscansMonthly => "private_urlscans_monthly",
        }
    }
}
