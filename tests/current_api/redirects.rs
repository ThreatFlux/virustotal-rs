//! The API key stays on the host it was meant for, at first and when a call is redirected.

use super::client;
use serde_json::json;
use std::time::Duration;
use virustotal_rs::collections::ExportFormat;
use virustotal_rs::{ApiTier, Client, EnhancedClientBuilder};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const STATUSES: [u16; 5] = [301, 302, 303, 307, 308];

async fn answer(server: &MockServer, reply: ResponseTemplate) {
    Mock::given(any()).respond_with(reply).mount(server).await;
}

/// A server that redirects every request to a signed address on another one.
async fn redirecting(status: u16, body: ResponseTemplate) -> (MockServer, MockServer) {
    let (server, storage) = (MockServer::start().await, MockServer::start().await);
    let signed = format!("{}/signed?signature=s", storage.uri());
    answer(&server, moved(status, &signed)).await;
    answer(&storage, body).await;
    (server, storage)
}

fn moved(status: u16, location: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).insert_header("location", location)
}

fn sent_key(request: &Request) -> bool {
    request.headers.contains_key("x-apikey")
}

async fn received(server: &MockServer) -> Vec<Request> {
    server.received_requests().await.unwrap()
}

type Download = virustotal_rs::Result<Vec<u8>>;

async fn feed_downloads(client: &Client) -> Vec<Download> {
    let feeds = client.feeds();
    vec![
        feeds.get_file_feed_batch("1").await,
        feeds.get_hourly_file_feed_batch("1").await,
        feeds.download_feed_file("1").await,
        feeds.get_file_behaviour_feed_batch("1").await,
        feeds.get_hourly_file_behaviour_feed_batch("1").await,
        feeds.download_behaviour_evtx("1").await,
        feeds.download_behaviour_memdump("1").await,
        feeds.download_behaviour_pcap("1").await,
        feeds.download_behaviour_html("1").await,
        feeds.get_domain_feed_batch("1").await,
        feeds.get_hourly_domain_feed_batch("1").await,
        feeds.get_ip_feed_batch("1").await,
        feeds.get_hourly_ip_feed_batch("1").await,
        feeds.get_url_feed_batch("1").await,
        feeds.get_hourly_url_feed_batch("1").await,
    ]
}

async fn other_downloads(client: &Client) -> Vec<Download> {
    let (private, sandbox) = (client.private_files(), client.file_behaviours());
    let collections = client.collections();
    vec![
        client.zip_files().download("1").await,
        private.download("1").await,
        private.download_zip("1").await,
        private.get_behavior_evtx("1").await,
        private.get_behavior_pcap("1").await,
        private.get_behavior_memdump("1").await,
        sandbox.get_evtx("1").await,
        sandbox.get_pcap("1").await,
        sandbox.get_memdump("1").await,
        collections.export("1", ExportFormat::Json).await,
        collections
            .export_relationship("1", "files", ExportFormat::Json)
            .await,
        collections
            .export_aggregations("1", ExportFormat::Json)
            .await,
    ]
}

#[tokio::test]
async fn downloads_leave_the_key_behind_when_the_host_changes() {
    let body = ResponseTemplate::new(200).set_body_string("content");
    let (server, storage) = redirecting(302, body).await;
    let client = client(&server);
    let (private, sandbox) = (client.private_files(), client.file_behaviours());

    let mut downloads = feed_downloads(&client).await;
    downloads.extend(other_downloads(&client).await);
    let reports = [
        private.get_behavior_html_report("1").await,
        sandbox.get_html_report("1").await,
    ];

    let count = downloads.len() + reports.len();
    for (call, download) in downloads.into_iter().enumerate() {
        assert_eq!(download.unwrap(), b"content", "download {call}");
    }
    for report in reports {
        assert_eq!(report.unwrap(), "content");
    }
    let (asked, fetched) = (received(&server).await, received(&storage).await);
    assert_eq!((asked.len(), fetched.len()), (count, count));
    assert!(asked.iter().all(sent_key));
    assert!(!fetched.iter().any(sent_key));
    assert!(fetched.iter().all(|r| r.url.query() == Some("signature=s")));
}

#[tokio::test]
async fn every_redirect_status_leaves_the_key_and_custom_headers_behind() {
    for status in STATUSES {
        let reply = ResponseTemplate::new(200).set_body_json(json!({"data": []}));
        let (server, storage) = redirecting(status, reply).await;
        let client = EnhancedClientBuilder::new()
            .api_key("offline-fixture")
            .tier(ApiTier::Premium)
            .base_url(format!("{}/api/v3/", server.uri()))
            .header("x-gateway", "private-marker")
            .user_agent("tool/1.0")
            .build()
            .unwrap();
        let reply: serde_json::Value = client.get("anything").await.unwrap();
        assert_eq!(reply, json!({"data": []}), "{status}");

        assert!(received(&server).await[0].headers.contains_key("x-gateway"));
        let fetched = received(&storage).await;
        assert_eq!(fetched.len(), 1, "{status}");
        let headers = &fetched[0].headers;
        assert!(!sent_key(&fetched[0]), "{status}");
        assert!(!headers.contains_key("x-gateway"), "{status}");
        assert!(!headers.contains_key("referer"), "{status}");
        assert_eq!(headers["user-agent"], "tool/1.0");
        assert_eq!(headers["accept"], "application/json");
    }
}

/// A server that hands out `address` as the signed address of every file.
async fn file_download(address: &str) -> (MockServer, virustotal_rs::Result<Vec<u8>>) {
    let server = MockServer::start().await;
    let address = address.replace("SERVER", &server.uri());
    Mock::given(wiremock::matchers::path("/moved"))
        .respond_with(ResponseTemplate::new(200).set_body_string("content"))
        .with_priority(1)
        .mount(&server)
        .await;
    let reply = ResponseTemplate::new(200).set_body_json(json!({"data": address}));
    answer(&server, reply).await;
    let client = EnhancedClientBuilder::new()
        .api_key("offline-fixture")
        .tier(ApiTier::Premium)
        .base_url(format!("{}/api/v3/", server.uri()))
        .header("x-gateway", "private-marker")
        .build()
        .unwrap();
    let reply = client.files().download("1").await;
    (server, reply)
}

#[tokio::test]
async fn a_signed_file_address_gets_neither_the_key_nor_custom_headers() {
    let body = ResponseTemplate::new(200).set_body_string("content");
    let (storage, end) = redirecting(302, body).await;
    let (server, reply) = file_download(&format!("{}/f?signature=s", storage.uri())).await;
    assert_eq!(reply.unwrap(), b"content");
    assert!(received(&server).await[0].headers.contains_key("x-gateway"));
    for host in [&storage, &end] {
        let requests = received(host).await;
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.query(), Some("signature=s"));
        assert!(!sent_key(&requests[0]));
        assert!(!requests[0].headers.contains_key("x-gateway"));
    }
}

#[tokio::test]
async fn a_file_address_on_the_configured_service_keeps_custom_headers() {
    let (server, reply) = file_download("SERVER/moved").await;
    assert_eq!(reply.unwrap(), b"content");
    let requests = received(&server).await;
    assert_eq!(requests.len(), 2);
    assert!(requests[1].headers.contains_key("x-gateway"));
    assert!(!sent_key(&requests[1]));
    assert!(file_download("not an address").await.1.is_err());
}

#[tokio::test]
async fn a_redirect_on_the_same_host_keeps_the_key() {
    for status in STATUSES {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::path("/moved"))
            .respond_with(ResponseTemplate::new(200).set_body_string("content"))
            .with_priority(1)
            .mount(&server)
            .await;
        answer(&server, moved(status, "/moved")).await;
        let reply = client(&server).zip_files().download("1").await;
        assert_eq!(reply.unwrap(), b"content", "{status}");
        let requests = received(&server).await;
        assert_eq!(requests.len(), 2, "{status}");
        assert!(requests.iter().all(sent_key), "{status}");
    }
}

#[tokio::test]
async fn the_key_does_not_come_back_after_a_host_change() {
    let (server, middle) = (MockServer::start().await, MockServer::start().await);
    let end = MockServer::start().await;
    answer(&server, moved(302, &middle.uri())).await;
    answer(&middle, moved(302, &end.uri())).await;
    answer(&end, ResponseTemplate::new(200).set_body_string("content")).await;
    let reply = client(&server).private_files().download("1").await;
    assert_eq!(reply.unwrap(), b"content");
    for host in [&middle, &end] {
        let requests = received(host).await;
        assert_eq!(requests.len(), 1);
        assert!(!sent_key(&requests[0]));
    }
}

#[tokio::test]
async fn a_redirect_shares_the_timeout_of_the_call() {
    let (server, storage) = (MockServer::start().await, MockServer::start().await);
    let delay = Duration::from_millis(600);
    answer(&server, moved(302, &storage.uri()).set_delay(delay)).await;
    answer(&storage, ResponseTemplate::new(200).set_delay(delay)).await;
    let client = client(&server);
    let patient = client.clone().with_timeout(Duration::from_secs(20));
    assert!(patient.unwrap().zip_files().download("1").await.is_ok());
    let hurried = client.with_timeout(Duration::from_millis(1000));
    assert!(hurried.unwrap().zip_files().download("1").await.is_err());
}

#[tokio::test]
async fn a_failed_download_on_another_host_is_an_error() {
    let refused = ResponseTemplate::new(403).set_body_string("expired");
    let (server, _storage) = redirecting(302, refused).await;
    assert!(client(&server).zip_files().download("1").await.is_err());
}

#[tokio::test]
async fn a_write_is_never_sent_to_another_host() {
    for status in STATUSES {
        let reply = ResponseTemplate::new(200).set_body_json(json!({"data": {}}));
        let (server, elsewhere) = redirecting(status, reply).await;
        let client = client(&server);
        let body = json!({"data": {"password": "private-marker"}});
        type Reply = virustotal_rs::Result<serde_json::Value>;
        let posted: Reply = client.post("x", &body).await;
        let put: Reply = client.put("x", &body).await;
        let patched: Reply = client.patch("x", &body).await;
        let form: Reply = client.post_form("x", &[("url", "u")].into()).await;
        assert!(posted.is_err() && put.is_err(), "{status}");
        assert!(patched.is_err() && form.is_err(), "{status}");
        assert!(client.delete("x").await.is_err(), "{status}");
        let extra = client.delete_with_header("x", "x-extra", "1").await;
        assert!(extra.is_err(), "{status}");
        assert!(client.delete_with_body("x", &body).await.is_err());
        assert!(received(&elsewhere).await.is_empty(), "{status}");
    }
}

/// Redirect a request `hops` times on this server, then to `end`.
async fn chain(server: &MockServer, hops: usize, end: ResponseTemplate) {
    for hop in 0..hops {
        let next = moved(302, &format!("/hop/{}", hop + 1));
        hop_mock(hop).respond_with(next).mount(server).await;
    }
    hop_mock(hops).respond_with(end).mount(server).await;
}

/// The first hop is whatever address the call asks for.
fn hop_mock(hop: usize) -> wiremock::MockBuilder {
    let route = format!("/hop/{hop}");
    Mock::given(move |r: &Request| {
        r.url.path() == route || (hop == 0 && !r.url.path().starts_with("/hop/"))
    })
}

#[tokio::test]
async fn one_redirect_limit_covers_both_hosts() {
    // Redirects on each host. The host change itself is one more.
    for (first, second, works) in [(5, 4, true), (5, 5, false), (9, 0, true), (0, 10, false)] {
        let (server, storage) = (MockServer::start().await, MockServer::start().await);
        let content = ResponseTemplate::new(200).set_body_string("content");
        chain(&storage, second, content).await;
        chain(&server, first, moved(302, &storage.uri())).await;
        let reply = client(&server).zip_files().download("1").await;
        assert_eq!(reply.is_ok(), works, "{first} and {second}");
        let (asked, fetched) = (received(&server).await, received(&storage).await);
        assert_eq!(asked.len() + fetched.len(), 11, "{first} and {second}");
        assert!(asked.iter().all(sent_key) && !fetched.iter().any(sent_key));
    }
}

#[tokio::test]
async fn a_redirect_loop_ends() {
    let server = MockServer::start().await;
    answer(&server, moved(307, "/again")).await;
    let client = client(&server);
    assert!(client.zip_files().download("1").await.is_err());
    assert_eq!(received(&server).await.len(), 11);
    assert!(client.delete("x").await.is_err());
    assert_eq!(received(&server).await.len(), 22);
}

/// Make every kind of call that carries the key, and tell which ones worked.
async fn keyed_calls(client: &Client, endpoint: &str) -> Vec<virustotal_rs::Result<()>> {
    type Reply = virustotal_rs::Result<serde_json::Value>;
    let body = json!({"data": {"password": "private-marker"}});
    let read: Reply = client.get(endpoint).await;
    let posted: Reply = client.post(endpoint, &body).await;
    let put: Reply = client.put(endpoint, &body).await;
    let patched: Reply = client.patch(endpoint, &body).await;
    let form: Reply = client.post_form(endpoint, &[("url", "u")].into()).await;
    let mut calls: Vec<_> = [read, posted, put, patched, form]
        .into_iter()
        .map(|reply| reply.map(drop))
        .collect();
    calls.push(client.get_raw(endpoint).await.map(drop));
    calls.push(client.get_bytes(endpoint).await.map(drop));
    calls.push(client.delete(endpoint).await);
    calls.push(client.delete_with_header(endpoint, "x-extra", "1").await);
    calls.push(client.delete_with_body(endpoint, &body).await);
    calls
}

#[tokio::test]
async fn a_first_request_to_another_host_is_refused_and_not_sent() {
    let (server, other) = (MockServer::start().await, MockServer::start().await);
    for host in [&server, &other] {
        answer(host, ResponseTemplate::new(200).set_body_json(json!({}))).await;
    }
    let client = client(&server);
    let whole = format!("{}/x?password=private-marker", other.uri());
    let without_scheme = whole.trim_start_matches("http:").to_string();
    for endpoint in [whole, without_scheme] {
        for (call, reply) in keyed_calls(&client, &endpoint).await.iter().enumerate() {
            let error = reply.as_ref().unwrap_err().to_string();
            assert!(error.contains("not on the configured service"), "{call}");
            assert!(!error.contains("private-marker"), "{call}");
        }
    }
    assert!(received(&server).await.is_empty());
    assert!(received(&other).await.is_empty());
}

#[tokio::test]
async fn a_refused_address_uses_no_request_quota() {
    let server = MockServer::start().await;
    answer(&server, ResponseTemplate::new(200).set_body_json(json!({}))).await;
    // The public tier allows four requests a minute, and waits before a fifth.
    let client = Client::new("offline-fixture".into(), ApiTier::Public).unwrap();
    let client = client.with_base_url(&server.uri()).unwrap();
    let calls = async {
        keyed_calls(&client, "http://other.test/x").await;
        client.get_raw("x").await.unwrap();
    };
    let deadline = Duration::from_secs(10);
    tokio::time::timeout(deadline, calls).await.unwrap();
    assert_eq!(received(&server).await.len(), 1);
}

#[tokio::test]
async fn a_first_request_to_the_configured_service_carries_the_key() {
    let server = MockServer::start().await;
    answer(&server, ResponseTemplate::new(200).set_body_json(json!({}))).await;
    // The configured service is a custom origin here, with a port of its own.
    let client = client(&server);
    let whole = format!("{}/api/v3/x", server.uri());
    let mut count = 0;
    for endpoint in ["x", "/api/v3/x", &whole] {
        let calls = keyed_calls(&client, endpoint).await;
        assert!(calls.iter().all(Result::is_ok), "{endpoint}");
        count += calls.len();
    }
    let requests = received(&server).await;
    assert_eq!(requests.len(), count);
    assert!(requests.iter().all(sent_key));
    assert!(requests.iter().all(|r| r.url.path() == "/api/v3/x"));
}
