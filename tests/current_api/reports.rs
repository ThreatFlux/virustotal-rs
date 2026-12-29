//! Reports shaped as the API v3 reference documents them, with made-up values.

use super::client;
use serde_json::{Value, json};
use virustotal_rs::retrohunt::JobStatus;
use virustotal_rs::{Client, Error};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A client whose server answers `endpoint` with `body`.
async fn serving(endpoint: &str, body: Value) -> (MockServer, Client) {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v3/{endpoint}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;
    let client = client(&server);
    (server, client)
}

#[tokio::test]
async fn file_reports_with_ids_hits_and_sigma_matches_decode() {
    let body = json!({"data": {"type": "file", "id": "abc", "attributes": {
        "crowdsourced_ids_stats": {"info": 0, "high": 1, "low": 0, "medium": 0},
        "crowdsourced_ids_results": [{
            "rule_category": "A Network Trojan was detected",
            "alert_severity": "high",
            "rule_msg": "MALWARE CnC beacon",
            "rule_id": "1:2028765",
            "rule_source": "Proofpoint Emerging Threats Open",
            "alert_context": [
                {"dest_ip": "192.0.2.1", "dest_port": 443, "protocol": "TCP",
                 "src_ip": "198.51.100.7", "src_port": 49160},
                {"proto": "UDP", "src_ip": "198.51.100.7", "src_port": 53}
            ]
        }],
        "crowdsourced_yara_results": [{
            "description": "Detects a packer", "match_in_subfile": true, "rule_name": "packed",
            "ruleset_id": "0001", "ruleset_name": "packers", "source": "https://example.com/rules"
        }],
        "sandbox_verdicts": {"box": {
            "category": "malicious", "confidence": 85, "sandbox_name": "box",
            "malware_classification": ["TROJAN"], "malware_names": ["Fixture"]
        }},
        "sigma_analysis_stats": {"critical": 0, "high": 1, "medium": 2, "low": 3},
        "sigma_analysis_summary": {
            "Sigma Integrated Rule Set (GitHub)": {"critical": 0, "high": 1, "medium": 2, "low": 3}
        }
    }}});
    let (_server, client) = serving("files/abc", body).await;
    let report = client.files().get("abc").await.unwrap().object.attributes;

    let ids = &report.crowdsourced_ids_results.unwrap()[0];
    assert_eq!(ids.rule_msg.as_deref(), Some("MALWARE CnC beacon"));
    assert_eq!(ids.rule_id.as_deref(), Some("1:2028765"));
    let context = ids.alert_context.as_ref().unwrap();
    assert_eq!(context[0].dest_port, Some(443));
    assert_eq!(context[1].protocol.as_deref(), Some("UDP"));
    assert_eq!(report.sigma_analysis_stats.unwrap().low, Some(3));
    let summary = report.sigma_analysis_summary.unwrap();
    assert_eq!(
        summary["Sigma Integrated Rule Set (GitHub)"].medium,
        Some(2)
    );
    assert_eq!(report.sandbox_verdicts.unwrap()["box"].confidence, Some(85));
    let yara = &report.crowdsourced_yara_results.unwrap()[0];
    assert_eq!(yara.match_in_subfile, Some(true));
}

#[tokio::test]
async fn domains_with_elliptic_curve_and_dsa_certificates_decode() {
    let body = json!({"data": {"type": "domain", "id": "example.com", "attributes": {
        "last_dns_records": [
            {"type": "MX", "value": "mail.example.com", "ttl": 300, "priority": 10},
            {"type": "SOA", "value": "ns.example.com", "ttl": 900, "rname": "admin.example.com",
             "serial": 2026122900, "refresh": 900, "retry": 900, "expire": 1800, "minimum": 60}
        ],
        "last_https_certificate": {
            "public_key": {"algorithm": "EC", "ec": {"oid": "secp256r1", "pub": "3059"}},
            "validity": {"not_after": "2027-02-01 08:00:00", "not_before": "2026-11-09 08:00:00"}
        }
    }}});
    let (_server, client) = serving("domains/example.com", body).await;
    let report = client.domains().get("example.com").await.unwrap();
    let report = report.object.attributes;
    let key = report.last_https_certificate.unwrap().public_key.unwrap();
    let ec = key.ec.unwrap();
    assert_eq!(ec.oid.as_deref(), Some("secp256r1"));
    assert_eq!(ec.public_key.as_deref(), Some("3059"));
    let records = report.dns_records.unwrap();
    assert_eq!(records[0].priority, Some(10));
    assert_eq!(records[1].serial, Some(2026122900));

    let key = json!({"algorithm": "DSA", "dsa": {"p": "01", "q": "02", "g": "03", "pub": "04"}});
    let key: virustotal_rs::domains::PublicKey = serde_json::from_value(key).unwrap();
    assert_eq!(key.dsa.unwrap().public_key.as_deref(), Some("04"));
}

fn url_attributes() -> Value {
    json!({
        "last_final_url": "https://example.com/landing",
        "last_http_response_headers": {"Server": "fixture"},
        "html_meta": {"description": ["one", "two"]},
        "trackers": {
            "Google Analytics": [
                {"id": "UA-1", "timestamp": 1610000000, "url": "https://example.com/a.js"},
                {"id": "UA-1", "timestamp": 1620000000, "url": "https://example.com/b.js"}
            ],
            "Single": {"id": "S-1", "timestamp": 1630000000, "url": "https://example.com/c.js"}
        },
        "last_analysis_results": {"Scanner": {
            "category": "undetected", "engine_name": "Scanner", "method": "blacklist",
            "result": null
        }}
    })
}

#[tokio::test]
async fn url_reports_with_trackers_and_null_verdicts_decode() {
    let body = json!({"data": {"type": "url", "id": "u1", "attributes": url_attributes()}});
    let (_server, client) = serving("urls/u1", body).await;
    let report = client.urls().get("u1").await.unwrap().object.attributes;
    let trackers = report.trackers.unwrap();
    assert_eq!(trackers["Google Analytics"].len(), 2);
    assert_eq!(trackers["Single"][0].id.as_deref(), Some("S-1"));
    let final_url = report.final_url.as_deref();
    assert_eq!(final_url, Some("https://example.com/landing"));
    assert_eq!(report.last_analysis_results.unwrap()["Scanner"].result, "");
}

#[tokio::test]
async fn private_url_reports_keep_every_documented_field() {
    let mut attributes = url_attributes();
    attributes["tld"] = json!("com");
    attributes["expiration"] = json!(1790000000);
    attributes["favicon"] = json!({"raw_md5": "aa", "dhash": "bb"});
    let body = json!({"data": {"type": "private_url", "id": "u1", "attributes": attributes}});
    let (_server, client) = serving("private/urls/u1", body).await;
    let report = client.private_urls().get_url("u1").await.unwrap();
    let report = report.data.object.attributes;
    let final_url = report.final_url.as_deref();
    assert_eq!(final_url, Some("https://example.com/landing"));
    assert_eq!(report.response_headers.unwrap()["Server"], "fixture");
    assert_eq!(report.html_meta.unwrap()["description"], ["one", "two"]);
    assert_eq!(report.trackers.unwrap()["Google Analytics"].len(), 2);
    assert_eq!(report.expiration, Some(1790000000));
    assert_eq!(report.additional_attributes["favicon"]["dhash"], "bb");
}

/// The fields that the reference shows for one sandbox report.
fn behaviour() -> Value {
    json!({
        "calls_highlighted": ["GetTickCount"],
        "command_executions": ["cmd.exe /c whoami"],
        "files_opened": ["C:\\Windows\\system32\\ws2_32.dll"],
        "files_written": ["C:\\out.txt"],
        "files_deleted": ["C:\\old.txt"],
        "files_dropped": [{"path": "C:\\run.dat", "sha256": "120a"}],
        "files_copied": [{"source": "C:\\a", "destination": "C:\\b"}],
        "files_moved": [{"source": "C:\\c", "destination": "C:\\d"}],
        "modules_loaded": ["ADVAPI32.dll"],
        "mutexes_created": ["CTF.LBES"],
        "mutexes_opened": ["ShimCacheMutex"],
        "processes_created": ["cmd.exe"],
        "processes_terminated": ["996E.exe"],
        "processes_tree": [{"name": "a.exe", "process_id": "8145", "time_offset": 3,
            "children": [{"name": "b.exe", "process_id": "15530"}]}],
        "registry_keys_opened": ["HKLM\\Software"],
        "registry_keys_set": [{"key": "HKCU\\Run", "value": "a.exe"}],
        "registry_keys_deleted": ["HKCU\\Old"],
        "services_opened": ["AvSynMgr"],
        "dns_lookups": [{"hostname": "example.com", "resolved_ips": ["192.0.2.1"]},
            {"hostname": "nx.example.com"}],
        "ip_traffic": [{"destination_ip": "192.0.2.1", "destination_port": 443,
            "transport_layer_protocol": "TCP"}],
        "http_conversations": [{"url": "http://example.com/", "request_method": "GET",
            "request_headers": {"User-Agent": "fixture"}, "response_headers": {"Server": "x"},
            "response_status_code": 200, "response_body_filetype": "html"}],
        "ja3_digests": ["6734f37431670b3ab4292b8f60f29984"],
        "tls": [{"sni": "example.com", "ja3": "aa", "ja3s": "bb", "version": "TLSv1.2",
            "issuer": {"CN": "CA"}, "subject": {"CN": "example.com"},
            "serial_number": "01", "thumbprint": "02"}],
        "mitre_attack_techniques": [{"id": "T1055", "severity": "IMPACT_SEVERITY_INFO",
            "signature_description": "injects code"}],
        "sigma_analysis_results": [
            {"rule_title": "list", "rule_level": "high", "rule_id": "r1", "rule_author": "a",
             "match_context": [{"values": {"EventID": "1"}}]},
            {"rule_title": "dictionary", "match_context": {"values": [{"EventID": "1"}]}}],
        "tags": ["RUNTIME_MODULES"],
        "verdicts": ["MALWARE"],
        "permissions_requested": ["android.permission.INTERNET"]
    })
}

#[tokio::test]
async fn sandbox_reports_decode() {
    let mut attributes = behaviour();
    attributes["analysis_date"] = json!(1669405151);
    attributes["sandbox_name"] = json!("box");
    attributes["has_pcap"] = json!(false);
    let body = json!({"data": {"type": "file_behaviour", "id": "abc_box",
        "attributes": attributes}});
    let (_server, client) = serving("file_behaviours/abc_box", body).await;

    let report = client.file_behaviours().get("abc_box").await.unwrap();
    let report = report.object.attributes;
    assert_eq!(report.sandbox.as_deref(), Some("box"));
    assert_eq!(report.command_executions.unwrap(), ["cmd.exe /c whoami"]);
    assert_eq!(report.verdicts.unwrap(), ["MALWARE"]);
    let dropped = &report.files_dropped.unwrap()[0];
    assert_eq!(dropped.file_path.as_deref(), Some("C:\\run.dat"));
    let traffic = &report.ip_traffic.unwrap()[0];
    assert_eq!(traffic.protocol.as_deref(), Some("TCP"));
    let http = &report.http_conversations.unwrap()[0];
    assert_eq!(http.status_code, Some(200));
    assert_eq!(http.headers.as_ref().unwrap()["User-Agent"], "fixture");
    let tls = &report.tls_conversations.unwrap()[0];
    assert_eq!(tls.server_name.as_deref(), Some("example.com"));
    let technique = &report.mitre_attack_techniques.unwrap()[0];
    assert_eq!(technique.description.as_deref(), Some("injects code"));
    let process = &report.processes_tree.unwrap()[0];
    assert_eq!(process.time_offset, Some(3));
    assert_eq!(process.children.as_ref().unwrap().len(), 1);
    let kept = &report.additional_attributes["permissions_requested"];
    assert_eq!(kept, &json!(["android.permission.INTERNET"]));

    // The same report through the older file client.
    let report = client.files().get_behavior_report("abc_box").await.unwrap();
    let report = report.data.attributes;
    assert_eq!(report.ja3_digests.unwrap().len(), 1);
    assert_eq!(
        report.files_copied.unwrap()[0].source.as_deref(),
        Some("C:\\a")
    );
    let moved = &report.files_moved.unwrap()[0];
    assert_eq!(moved.destination.as_deref(), Some("C:\\d"));
}

#[tokio::test]
async fn behaviour_summaries_decode_for_public_and_private_files() {
    let (_server, client) =
        serving("files/abc/behaviour_summary", json!({"data": behaviour()})).await;
    let summary = client.files().get_behavior_summary("abc").await.unwrap();
    let summary = summary.data;
    assert_eq!(
        summary.registry_keys_set.unwrap()[0].key.as_deref(),
        Some("HKCU\\Run")
    );
    assert_eq!(
        summary.http_conversations.unwrap()[0].response_status,
        Some(200)
    );
    for result in summary.sigma_analysis_results.unwrap() {
        let context = result.match_context.unwrap();
        assert_eq!(context[0].values.as_ref().unwrap()[0]["EventID"], "1");
    }

    let endpoint = "private/files/abc/behaviour_summary";
    let (_server, client) = serving(endpoint, json!({"data": behaviour()})).await;
    let summary = client.private_files().get_behavior_summary("abc").await;
    let summary = summary.unwrap();
    assert_eq!(summary.mutexes_opened.unwrap(), ["ShimCacheMutex"]);
    assert!(summary.additional_attributes.contains_key("tls"));
}

#[tokio::test]
async fn private_behaviour_reports_list_as_objects() {
    let body = json!({"data": [{"type": "private_file_behaviour", "id": "abc_box",
        "attributes": {"sandbox_name": "box", "files_opened": ["a"]}}]});
    let (_server, client) = serving("private/files/abc/behaviours", body).await;
    let private = client.private_files();
    let reports = private.get_behaviors("abc", None, None).await;
    assert_eq!(reports.unwrap().data[0].object.id, "abc_box");
}

#[tokio::test]
async fn retrohunt_jobs_report_fractional_progress_and_counts() {
    let job = json!({"type": "retrohunt_job", "id": "u-1598966772", "attributes": {
        "corpus": "main", "creation_date": 1598966772, "eta_seconds": 47441,
        "num_matches": 53, "num_matches_outside_time_range": 0, "progress": 62.06203,
        "rules": "rule a { condition: false }", "scanned_bytes": 408163509658865_u64,
        "start_date": 1598966777, "finish_date": 1599000000, "status": "running"
    }});
    let (_server, client) = serving("intelligence/retrohunt_jobs", json!({"data": [job]})).await;
    let jobs = client
        .retrohunt()
        .list_jobs(None, None, None)
        .await
        .unwrap();
    let job = &jobs.data[0].object.attributes;
    assert_eq!(job.progress, Some(62.06203));
    assert_eq!(job.matches, Some(53));
    assert_eq!(job.eta, Some(47441));
    assert_eq!(job.start_time, Some(1598966777));
    assert_eq!(job.finish_time, Some(1599000000));
    assert_eq!(job.scanned_bytes, Some(408163509658865));
    assert_eq!(job.status, Some(JobStatus::Running));

    let status: JobStatus = serde_json::from_value(json!("queued")).unwrap();
    assert_eq!(status, JobStatus::Unknown);
}

#[tokio::test]
async fn popular_threat_categories_are_plain_names() {
    let body = json!({"data": ["adware", "banker", "trojan"]});
    let (_server, client) = serving("popular_threat_categories", body).await;
    let categories = client.get_popular_threat_categories().await.unwrap();
    assert_eq!(categories.data[2].value, "trojan");
}

#[tokio::test]
async fn ioc_stream_sources_keep_their_label() {
    let body = json!({"data": [{"type": "file", "id": "abc", "context_attributes": {
        "notification_id": "9047905968", "origin": "hunting", "notification_date": 1675778611,
        "hunting_info": {"rule_name": "weaponization"}, "tags": ["ransomware"],
        "sources": [{"type": "hunting_ruleset", "id": "7926136120", "label": "Ransomware"}]
    }}]});
    let (_server, client) = serving("ioc_stream", body).await;
    let stream = client.ioc_stream();
    let page = stream.get_stream(None, None, None, None, None).await;
    let page = page.unwrap();
    let context = page.data[0].context_attributes.as_ref().unwrap();
    assert_eq!(context.sources[0].name.as_deref(), Some("Ransomware"));
}

#[tokio::test]
async fn a_malformed_report_is_still_an_error() {
    let body = json!({"data": {"type": "retrohunt_job", "id": "j",
        "attributes": {"progress": "half"}}});
    let (_server, client) = serving("intelligence/retrohunt_jobs/j", body).await;
    let job = client.retrohunt().get_job("j").await;
    assert!(matches!(job, Err(Error::Json(_))));
}
