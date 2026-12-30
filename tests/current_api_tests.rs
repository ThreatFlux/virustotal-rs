//! Offline regressions based on the documented VirusTotal API v3 wire contracts.

use virustotal_rs::{ApiTier, Client, ClientBuilder};
use wiremock::MockServer;

#[path = "current_api/access.rs"]
mod access;
#[path = "current_api/admin.rs"]
mod admin;
#[path = "current_api/analyses.rs"]
mod analyses;
#[path = "current_api/envelopes.rs"]
mod envelopes;
#[path = "current_api/graphs.rs"]
mod graphs;
#[path = "current_api/groups.rs"]
mod groups;
#[cfg(feature = "gti")]
#[path = "current_api/gti.rs"]
mod gti;
#[path = "current_api/insight.rs"]
mod insight;
#[path = "current_api/ports.rs"]
mod ports;
#[path = "current_api/redirects.rs"]
mod redirects;
#[path = "current_api/reports.rs"]
mod reports;
#[path = "current_api/requests.rs"]
mod requests;
#[path = "current_api/search_urls.rs"]
mod search_urls;
#[cfg(feature = "gti")]
#[path = "current_api/summaries.rs"]
mod summaries;
#[path = "current_api/uploads.rs"]
mod uploads;

fn client(server: &MockServer) -> Client {
    ClientBuilder::new()
        .api_key("offline-fixture")
        .tier(ApiTier::Premium)
        .base_url(format!("{}/api/v3/", server.uri()))
        .build()
        .unwrap()
}
