//! Ports and services, DNS resolutions and submissions.

use super::client;
use serde_json::{Value, json};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn reply(server: &MockServer, endpoint: &str, body: Value) {
    Mock::given(method("GET"))
        .and(path(format!("/api/v3/{endpoint}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

fn scan() -> Value {
    json!({
        "netloc": "192.0.2.7", "entity_type": "ip_address", "port": 443,
        "date": 1766000000, "risk_rating": "RISK_RATING_LOW", "transport": "TRANSPORT_TCP",
        "is_tls": true, "port_state": "PORT_STATE_OPEN", "host_state": "HOST_STATE_UP",
        "banner": "HTTP/1.1 200 OK",
        "port_service": {
            "protocol": "http", "product": "nginx", "version": "1.28.0",
            "cpes": [{"cpe": "cpe:/a:nginx:nginx", "product": "nginx", "version": "1.28.0"}],
            "http": {"status_code": 200, "headers": [{"key": "Server", "value": "nginx"}]}
        },
        "scripts": [{"id": "http-title", "output": "Welcome"}]
    })
}

#[tokio::test]
async fn port_history_and_scans_are_typed() {
    let server = MockServer::start().await;
    let info = json!({"data": {"id": "192.0.2.7:443", "type": "port_info", "attributes": {
        "netloc": "192.0.2.7", "entity_type": "ip_address", "port": 443,
        "status": "PORT_INFO_STATUS_OPEN", "first_seen": 1760000000, "last_seen": 1766000000,
        "open_since": 1760000000, "last_seen_open": 1766000000, "latest_analysis": scan()
    }}});
    let id = "192.0.2.7:443:1766000000";
    let analysis = json!({"id": id, "type": "port_analysis", "attributes": scan()});
    reply(&server, "port_infos/192.0.2.7%3A443", info).await;
    let one = json!({"data": analysis});
    reply(&server, "port_analyses/192.0.2.7%3A443%3A1766000000", one).await;
    Mock::given(method("GET"))
        .and(path("/api/v3/port_infos/192.0.2.7%3A443/analysis"))
        .and(query_param("limit", "40"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": [analysis]})))
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    let ports = client.ports();
    let info = ports.get_info("192.0.2.7", 443).await.unwrap();
    let info = info.object.attributes;
    assert_eq!(info.status.as_deref(), Some("PORT_INFO_STATUS_OPEN"));
    let latest = info.latest_analysis.unwrap();
    assert_eq!(latest.is_tls, Some(true));

    let scan = ports.get_analysis("192.0.2.7", 443, 1_766_000_000).await;
    let service = scan.unwrap().object.attributes.port_service.unwrap();
    assert_eq!(service.product.as_deref(), Some("nginx"));
    assert_eq!(service.cpes.unwrap().len(), 1);
    assert_eq!(service.details["http"]["status_code"], 200);

    let history = ports.get_analyses("192.0.2.7", 443, Some(500), None).await;
    assert_eq!(history.unwrap().data[0].object.id, id);
}

#[tokio::test]
async fn port_relationships_and_technologies_use_the_documented_paths() {
    let server = MockServer::start().await;
    let ids = json!({"data": [{"id": "vulnerability--cve-2026-1", "type": "collection"}]});
    reply(
        &server,
        "port_infos/example.com%3A22/relationships/analysis",
        ids.clone(),
    )
    .await;
    let scan = "port_analyses/example.com%3A22%3A1766000000";
    let list = format!("{scan}/relationships/vulnerabilities");
    reply(&server, &list, ids).await;
    let vulnerabilities = json!({"data": [{
        "id": "vulnerability--cve-2026-1", "type": "collection",
        "attributes": {"name": "CVE-2026-1", "collection_type": "vulnerability"}
    }]});
    reply(&server, &format!("{scan}/vulnerabilities"), vulnerabilities).await;
    Mock::given(method("GET"))
        .and(path("/api/v3/ip_addresses/192.0.2.7/scanning_technologies"))
        .and(query_param("filter", "port:443"))
        .and(query_param("order", "max_severity-"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": [{
            "technology": "nginx", "version": "", "ports": [80, 443],
            "vulnerabilities": [{
                "id": "vulnerability--cve-2026-1", "cve_id": "CVE-2026-1", "mve_id": "MVE-2026-1",
                "risk_rating": "HIGH", "cvss": 8.1, "epss": {"score": 0.4, "percentile": 0.9}
            }]
        }]})))
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    let ports = client.ports();
    let list = ports.get_info_descriptors("example.com", 22, "analysis", None, None);
    assert_eq!(list.await.unwrap().data.len(), 1);
    let date = 1_766_000_000;
    let name = "vulnerabilities";
    let list = ports.get_analysis_descriptors("example.com", 22, date, name, None, None);
    assert_eq!(list.await.unwrap().data.len(), 1);
    let list = ports.get_vulnerabilities("example.com", 22, date, None, None);
    let found = list.await.unwrap();
    let name = found.data[0].object.attributes.name.as_deref();
    assert_eq!(name, Some("CVE-2026-1"));

    let filter = Some("port:443");
    let technologies = ports.get_technologies("192.0.2.7", filter, Some("max_severity-"));
    let technologies = technologies.await.unwrap();
    assert_eq!(technologies[0].ports, [80, 443]);
    let cve = technologies[0].vulnerabilities[0].cve_id.as_deref();
    assert_eq!(cve, Some("CVE-2026-1"));
}

#[tokio::test]
async fn resolutions_and_submissions_can_be_read_by_id() {
    let server = MockServer::start().await;
    let stats =
        json!({"harmless": 60, "malicious": 2, "suspicious": 0, "undetected": 30, "timeout": 0});
    let resolution = json!({"data": {
        "id": "192.0.2.7example.com", "type": "resolution",
        "attributes": {
            "date": 1766000000, "host_name": "example.com", "ip_address": "192.0.2.7",
            "host_name_last_analysis_stats": stats, "ip_address_last_analysis_stats": stats,
            "resolver": "VirusTotal"
        }
    }});
    reply(&server, "resolutions/192.0.2.7example.com", resolution).await;
    let submission = json!({"data": {
        "id": "f-abc-1766000000", "type": "submission",
        "attributes": {
            "date": 1766000000, "interface": "api", "country": "US", "city": "detroit",
            "name": "invoice.exe", "source_key": "8f0c"
        }
    }});
    reply(&server, "submission/f-abc-1766000000", submission).await;

    let client = client(&server);
    let id = "192.0.2.7example.com";
    let resolution = client.resolutions().get(id).await.unwrap();
    let resolution = resolution.object.attributes;
    let stats = resolution.host_name_last_analysis_stats.unwrap();
    assert_eq!(stats.malicious, 2);
    let submission = client.submissions().get("f-abc-1766000000").await.unwrap();
    let name = submission.object.attributes.name;
    assert_eq!(name.as_deref(), Some("invoice.exe"));
}
