//! Threat profiles, reports, vulnerabilities and indicator summaries.

use super::client;
use serde_json::{Value, json};
use virustotal_rs::gti::*;
use virustotal_rs::{AccessRole, PermissionDescriptor};
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn gti(server: &MockServer) -> GtiClient {
    client(server).gti("test/1").unwrap()
}

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

/// Expect one call to `endpoint`, with `body` if it isn't null.
async fn expect(
    server: &MockServer,
    verb: &str,
    endpoint: &str,
    body: Value,
    reply: ResponseTemplate,
) {
    let mut mock = Mock::given(method(verb))
        .and(path(format!("/api/v3/{endpoint}")))
        .and(header("x-tool", "test/1"));
    if !body.is_null() {
        mock = mock.and(body_json(body));
    }
    mock.respond_with(reply).expect(1).mount(server).await;
}

fn profile() -> Value {
    json!({"data": {
        "id": "f05d", "type": "threat_profile",
        "links": {"self": "https://www.virustotal.com/api/v3/threat_profiles/f05d"},
        "attributes": {
            "name": "Spanish threat activity",
            "interests": {
                "INTEREST_TYPE_TARGETED_REGION": ["ES"],
                "INTEREST_TYPE_MALWARE_ROLE": ["Exploit", "Ransomware"],
                "INTEREST_TYPE_NEW": ["x"]
            },
            "creation_date": 1744787775, "last_modification_date": 1744787777, "private": true,
            "enable_recommendations": true,
            "recommendation_config": {
                "max_recs_per_type": 10, "min_categories_matched": 1,
                "max_days_since_last_seen": 180
            }
        },
        "context_attributes": {"shared_with_me": false, "role": "owner"}
    }})
}

#[tokio::test]
async fn threat_profiles_are_managed() {
    let server = MockServer::start().await;
    let item = "threat_profiles/f05d";
    let interests = json!({"INTEREST_TYPE_TARGETED_REGION": ["ES"], "INTEREST_TYPE_NEW": ["x"]});
    let create = json!({"data": {"type": "threat_profile", "attributes": {
        "name": "Spanish threat activity", "interests": interests
    }}});
    expect(&server, "POST", "threat_profiles", create, ok(profile())).await;
    let update = json!({"data": {"type": "threat_profile", "attributes": {
        "enable_recommendations": false
    }}});
    expect(&server, "PATCH", item, update, ok(profile())).await;
    expect(&server, "GET", item, Value::Null, ok(profile())).await;
    expect(&server, "DELETE", item, Value::Null, ok(json!({}))).await;
    let list = json!({"data": [profile()["data"]]});
    expect(&server, "GET", "threat_profiles", Value::Null, ok(list)).await;

    let gti = gti(&server);
    let profiles = gti.threat_profiles();
    let interests = Interests::from([
        (InterestType::TargetedRegion, vec!["ES".into()]),
        (
            InterestType::Other("INTEREST_TYPE_NEW".into()),
            vec!["x".into()],
        ),
    ]);
    let name = "Spanish threat activity";
    let created = profiles.create(name, &interests).await.unwrap();
    let attributes = created.object.attributes;
    let roles = &attributes.interests[&InterestType::MalwareRole];
    assert_eq!(roles, &["Exploit", "Ransomware"]);
    let config = attributes.recommendation_config.unwrap();
    assert_eq!(config.max_recs_per_type, Some(10));
    let changes = ThreatProfileUpdate {
        enable_recommendations: Some(false),
        ..Default::default()
    };
    profiles.update("f05d", &changes).await.unwrap();
    let read = profiles.get("f05d").await.unwrap();
    let access = read.context_attributes.unwrap();
    assert_eq!(access.role.as_deref(), Some("owner"));
    let list = profiles.list(None, None).await.unwrap();
    assert_eq!(list.data.len(), 1);
    profiles.delete("f05d").await.unwrap();
}

#[tokio::test]
async fn a_profile_lists_its_threats_and_why_they_match() {
    let server = MockServer::start().await;
    let threat = |context: Value| {
        json!({
            "id": "malware--1", "type": "collection",
            "attributes": {"name": "LOCKBIT", "collection_type": "malware-family"},
            "context_attributes": context
        })
    };
    let recommended = json!({
        "source": "SOURCE_RECOMMENDATION", "recommendation_relevance": 0.53,
        "reason": {"interests": [{"type": "INTEREST_TYPE_MALWARE_ROLE", "value": "Ransomware"}]}
    });
    let followed = json!({"source": "SOURCE_DIRECT_FOLLOW"});
    Mock::given(method("GET"))
        .and(path("/api/v3/threat_profiles/f05d/recommendations"))
        .and(query_param("filter", "collection_type:malware-family"))
        .and(query_param("limit", "40"))
        .and(query_param("cursor", "a+b"))
        .respond_with(ok(json!({"data": [threat(recommended), threat(followed)]})))
        .expect(1)
        .mount(&server)
        .await;
    let gti = gti(&server);
    let profiles = gti.threat_profiles();
    let filter = Some("collection_type:malware-family");
    let threats = profiles.get_recommendations("f05d", filter, Some(100), Some("a+b"));
    let threats = threats.await.unwrap().data;
    let name = threats[0].threat.object.attributes.name.as_deref();
    assert_eq!(name, Some("LOCKBIT"));
    let context = &threats[0].context_attributes;
    assert_eq!(context.recommendation_relevance, Some(0.53));
    let matched = &context.reason.as_ref().unwrap().interests[0];
    assert_eq!(matched.kind, InterestType::MalwareRole);
    assert!(threats[1].context_attributes.reason.is_none());
}

#[tokio::test]
async fn threats_and_people_are_added_to_a_profile() {
    let server = MockServer::start().await;
    let ids = json!({"data": [{"type": "collection", "id": "malware--1"}]});
    let list = "threat_profiles/f05d/relationships/recommendations";
    expect(&server, "POST", list, ids.clone(), ok(json!({}))).await;
    expect(&server, "DELETE", list, ids.clone(), ok(json!({}))).await;
    expect(&server, "GET", list, Value::Null, ok(ids)).await;
    let who = json!({"data": [{"type": "user", "id": "ana"}]});
    let list = "threat_profiles/f05d/relationships/viewers";
    expect(&server, "POST", list, who.clone(), ok(json!({}))).await;
    expect(&server, "DELETE", list, who, ok(json!({}))).await;

    let gti = gti(&server);
    let profiles = gti.threat_profiles();
    let ids = ["malware--1"];
    profiles.add_threats("f05d", &ids).await.unwrap();
    profiles.remove_threats("f05d", &ids).await.unwrap();
    assert!(profiles.add_threats("f05d", &[]).await.is_err());
    let list = profiles.get_relationship_descriptors("f05d", "recommendations", None, None);
    assert_eq!(list.await.unwrap().data[0].id, "malware--1");
    let who = [PermissionDescriptor::user("ana".into())];
    let granted = profiles.grant_access("f05d", AccessRole::Viewer, &who);
    granted.await.unwrap();
    let revoked = profiles.revoke_access("f05d", AccessRole::Viewer, &who);
    revoked.await.unwrap();
}

#[tokio::test]
async fn a_profile_has_a_timeline_and_downloads() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/threat_profiles/f05d/timeline/associations"))
        .and(query_param("later_than", "1744787775"))
        .and(query_param("events", "Campaign,Key Event"))
        .respond_with(ok(json!({"data": [{
            "id": "t-1", "type": "timeline_event",
            "attributes": {
                "event_type": "Key Event", "event_entity": "Direct", "name": "First use",
                "first_seen": 1744787775, "last_seen": 1744787777, "link": "https://example.com"
            },
            "context_attributes": {"collection": {
                "id": "malware--1", "name": "LOCKBIT", "collection_type": "malware-family",
                "origin": "Google Threat Intelligence"
            }}
        }]})))
        .expect(1)
        .mount(&server)
        .await;
    let file = ResponseTemplate::new(200).set_body_string("id,name\n");
    let endpoint = "threat_profiles/f05d/download/csv";
    expect(&server, "GET", endpoint, Value::Null, file).await;
    let url = json!({"data": "https://storage.example/f.json?sig=1"});
    let endpoint = "threat_profiles/f05d/download_url/stix";
    expect(&server, "GET", endpoint, Value::Null, ok(url)).await;

    let gti = gti(&server);
    let profiles = gti.threat_profiles();
    let query = TimelineQuery {
        later_than: Some(1_744_787_775),
        events: vec!["Campaign".into(), "Key Event".into()],
        ..Default::default()
    };
    let events = profiles.get_timeline("f05d", &query).await.unwrap().data;
    let threat = events[0].context_attributes.collection.as_ref().unwrap();
    assert_eq!(threat.name.as_deref(), Some("LOCKBIT"));
    let file = profiles.download("f05d", ProfileExportFormat::Csv, None);
    assert_eq!(file.await.unwrap(), b"id,name\n");
    let url = profiles.get_download_url("f05d", ProfileExportFormat::Stix);
    let expected = "https://storage.example/f.json?sig=1";
    assert_eq!(url.await.unwrap(), expected);
}

fn report() -> Value {
    json!({
        "id": "report--1", "type": "collection",
        "attributes": {
            "collection_type": "report", "name": "Q3 review", "description": "Summary",
            "tlp": "GREEN", "version": 1, "report_type": "Trends", "private": true,
            "creation_date": 1766000000, "last_modification_date": 1766000100,
            "motivations": [{"value": "Espionage", "confidence": "possible"}],
            "source_regions_hierarchy": [{"country": "Spain", "country_iso2": "ES"}],
            "technologies": [{"cpe": "cpe:2.3:a:v:p:1.0", "vendor": "V"}],
            "counters": {"iocs": 3}
        }
    })
}

#[tokio::test]
async fn reports_are_created_with_their_links() {
    let server = MockServer::start().await;
    let create = json!({"data": {
        "type": "collection",
        "attributes": {
            "collection_type": "report", "name": "Q3 review", "description": "Summary",
            "motivations": [{"value": "Espionage", "confidence": "possible"}]
        },
        "relationships": {
            "associations": {"data": [{"type": "collection", "id": "malware--1"}]},
            "domains": {"data": [
                {"type": "domain", "id": "a.example"}, {"type": "domain", "id": "b.example"}
            ]},
            "urls": {"data": [{"type": "url", "url": "https://a.example/x"}]}
        }
    }});
    let reply = json!({"data": report()});
    expect(&server, "POST", "collections", create, ok(reply)).await;

    let gti = gti(&server);
    let reports = gti.reports();
    let espionage = ThreatDetail {
        value: Some("Espionage".into()),
        confidence: Some("possible".into()),
        ..Default::default()
    };
    let fields = ReportFields {
        name: Some("Q3 review".into()),
        description: Some("Summary".into()),
        motivations: Some(vec![espionage]),
        ..Default::default()
    };
    let elements = [
        ReportElement::Domain("a.example".into()),
        ReportElement::Threat("malware--1".into()),
        ReportElement::Url("https://a.example/x".into()),
        ReportElement::Domain("b.example".into()),
    ];
    let created = reports.create(&fields, &elements).await.unwrap();
    assert_eq!(created.object.id, "report--1");
    let nameless = reports.create(&ReportFields::default(), &[]).await;
    assert!(nameless.is_err());
}

#[tokio::test]
async fn reports_are_changed_and_deleted() {
    let server = MockServer::start().await;
    let item = "collections/report--1";
    let update = json!({"data": {"type": "collection", "attributes": {"tags": ["WIP"]}}});
    expect(&server, "PATCH", item, update, ok(json!({}))).await;
    expect(&server, "DELETE", item, Value::Null, ok(json!({}))).await;
    let technique = json!({"data": [{"type": "attack_technique", "id": "T1087"}]});
    let link = json!({"data": [{"type": "collection", "id": "report--2"}]});
    for verb in ["POST", "DELETE"] {
        let list = "collections/report--1/relationships/attack_techniques";
        expect(&server, verb, list, technique.clone(), ok(json!({}))).await;
        let list = "collections/report--1/relationships/reports";
        expect(&server, verb, list, link.clone(), ok(json!({}))).await;
    }

    let gti = gti(&server);
    let reports = gti.reports();
    let changes = ReportFields {
        tags: Some(vec!["WIP".into()]),
        ..Default::default()
    };
    reports.update("report--1", &changes).await.unwrap();
    let elements = [
        ReportElement::AttackTechnique("T1087".into()),
        ReportElement::Report("report--2".into()),
    ];
    let added = reports.add_elements("report--1", &elements).await;
    added.unwrap();
    let removed = reports.remove_elements("report--1", &elements).await;
    removed.unwrap();
    reports.delete("report--1").await.unwrap();
}

#[tokio::test]
async fn reports_are_listed_and_typed() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/collections"))
        .and(query_param(
            "filter",
            "collection_type:report (origin:partner or name:phishing)",
        ))
        .and(query_param("order", "creation_date+"))
        .and(query_param("limit", "40"))
        .respond_with(ok(json!({"data": [report()], "meta": {"cursor": "next"}})))
        .expect(1)
        .mount(&server)
        .await;
    let gti = gti(&server);
    let query = ThreatQuery {
        filter: Some("origin:partner or name:phishing".into()),
        order: Some("creation_date+".into()),
        limit: Some(100),
        cursor: None,
    };
    let list = gti.reports().list(&query).await.unwrap();
    let report = &list.data[0].object.attributes;
    assert_eq!(report.fields.tlp.as_deref(), Some("GREEN"));
    assert_eq!(report.report_type.as_deref(), Some("Trends"));
    let region = &report.fields.source_regions_hierarchy.as_ref().unwrap()[0];
    assert_eq!(region.extra["country_iso2"], "ES");
    assert_eq!(report.extra["counters"]["iocs"], 3);
}

#[tokio::test]
async fn a_report_pdf_is_a_file_or_an_address() {
    let server = MockServer::start().await;
    let pdf = ResponseTemplate::new(200).set_body_raw("%PDF-1.7", "application/pdf");
    let endpoint = "collections/file/download_report";
    expect(&server, "GET", endpoint, Value::Null, pdf).await;
    let address = json!({"data": "https://storage.example/r.pdf?sig=1"});
    let endpoint = "collections/address/download_report";
    let address = ResponseTemplate::new(200).set_body_raw(address.to_string(), "application/pdf");
    expect(&server, "GET", endpoint, Value::Null, address).await;

    let gti = gti(&server);
    let file = gti.reports().download_pdf("file").await.unwrap();
    assert!(file == ReportPdf::File(b"%PDF-1.7".to_vec()));
    let address = gti.reports().download_pdf("address").await.unwrap();
    assert!(!format!("{address:?}").contains("sig"));
    assert!(address == ReportPdf::Url("https://storage.example/r.pdf?sig=1".into()));
}

#[tokio::test]
async fn vulnerabilities_are_typed() {
    let server = MockServer::start().await;
    let vulnerability = json!({
        "id": "vulnerability--cve-2024-11820", "type": "collection",
        "attributes": {
            "collection_type": "vulnerability", "name": "CVE-2024-11820",
            "cve_id": "CVE-2024-11820", "risk_rating": "MEDIUM", "priority": false,
            "cvss": {
                "cvssv2_0": {"base_score": 5.0, "temporal_score": 3.7, "vector": "AV:N"},
                "cvssv3_x": {"base_score": 7.3, "vector": "CVSS:3.1/AV:N"},
                "cvssv4_x": {"score": 5.3, "vector": "CVSS:4.0/AV:N", "threat": {}}
            },
            "epss": {"score": 0.00043, "percentile": 0.1},
            "cwe": {"id": "CWE-89", "title": "SQL injection"},
            "exploitation": {"first_exploitation": 1766000000},
            "cisa_known_exploited": {"added_date": 1766000000, "ransomware_use": "Unknown"},
            "exploitation_vectors": ["General Network Connectivity"],
            "cpes": [{"start_rel": "=", "start_cpe": {"product": "p", "vendor": "v"}}],
            "days_to_report": 4
        }
    });
    let one = json!({"data": vulnerability});
    let endpoint = "collections/vulnerability--cve-2024-11820";
    expect(&server, "GET", endpoint, Value::Null, ok(one)).await;
    Mock::given(method("GET"))
        .and(path("/api/v3/collections"))
        .and(query_param("filter", "collection_type:vulnerability"))
        .respond_with(ok(json!({"data": [vulnerability]})))
        .expect(1)
        .mount(&server)
        .await;

    let gti = gti(&server);
    let vulnerabilities = gti.vulnerabilities();
    let read = vulnerabilities.get_by_cve("CVE-2024-11820").await.unwrap();
    let attributes = read.object.attributes;
    let cvss = attributes.cvss.unwrap();
    assert_eq!(cvss.cvssv3_x.unwrap().base_score, Some(7.3));
    assert_eq!(cvss.cvssv4_x.unwrap().base_score, Some(5.3));
    assert_eq!(attributes.cwe.unwrap().id.as_deref(), Some("CWE-89"));
    assert_eq!(attributes.extra["days_to_report"], 4);
    let list = vulnerabilities.list(&ThreatQuery::default()).await;
    assert_eq!(list.unwrap().data.len(), 1);
}

#[tokio::test]
async fn threats_have_techniques_and_subscriptions() {
    let server = MockServer::start().await;
    let tree = json!({"data": {"tactics": [{
        "id": "TA0005", "name": "Defense Evasion",
        "techniques": [{
            "id": "T1564", "name": "Hide Artifacts", "source": ["operational"],
            "context_attribute": {"timestamp": 1766000000}
        }]
    }]}});
    let endpoint = "collections/report--1/mitre_tree";
    expect(&server, "GET", endpoint, Value::Null, ok(tree)).await;
    let subscription = json!({"meta": {"count": 1}, "data": {
        "id": "s-1", "type": "subscription_preferences",
        "attributes": {
            "creation_date": 1766000000, "last_modification_date": 1766000000,
            "notification_emails": ["soc@example.com"], "daily_email": true
        }
    }});
    let endpoint = "collections/report--1/subscription_preferences";
    expect(&server, "GET", endpoint, Value::Null, ok(subscription)).await;
    let body = json!({"data": {"type": "subscription_preferences", "attributes": {
        "notification_emails": ["soc@example.com"], "daily_email": true
    }}});
    expect(&server, "POST", endpoint, body, ok(json!({}))).await;
    expect(&server, "DELETE", endpoint, Value::Null, ok(json!({}))).await;
    let inactive = json!({"meta": {"count": false}, "data": {"attributes": {"daily_email": true}}});
    let endpoint = "collections/report--2/subscription_preferences";
    expect(&server, "GET", endpoint, Value::Null, ok(inactive)).await;

    let gti = gti(&server);
    let tactics = gti.mitre_tree("report--1").await.unwrap();
    assert_eq!(tactics[0].techniques[0].source, ["operational"]);
    let preferences = gti.get_subscription("report--1").await.unwrap().unwrap();
    assert!(preferences.daily_email);
    let subscribed = gti.subscribe("report--1", &preferences).await;
    subscribed.unwrap();
    gti.unsubscribe("report--1").await.unwrap();
    let none = gti.get_subscription("report--2").await.unwrap();
    assert_eq!(none, None);
}

fn summaries() -> Value {
    json!({"data": [{
        "id": "8.8.8.8", "type": "ip_address",
        "attributes": {
            "last_analysis_date": 1766000000, "asn": 15169,
            "gti_assessment": {
                "verdict": {"value": "VERDICT_BENIGN"}, "severity": {"value": "SEVERITY_NONE"},
                "threat_score": {"value": 1}
            }
        }
    }]})
}

#[tokio::test]
async fn indicators_are_summarized_in_bulk() {
    let server = MockServer::start().await;
    let body = json!({"data": {"iocs": [
        {"type": "ip_address", "id": "8.8.8.8"}, {"type": "file", "id": "abc"}
    ]}});
    expect(&server, "POST", "iocs/summary", body, ok(summaries())).await;
    let gti = gti(&server);
    let iocs = [
        IocRef::new(IocKind::Ip, "8.8.8.8"),
        IocRef::new(IocKind::File, "abc"),
    ];
    let found = gti.summarize(&iocs).await.unwrap();
    let assessment = found[0].attributes.gti_assessment.as_ref().unwrap();
    assert_eq!(assessment.verdict(), Some("VERDICT_BENIGN"));
    assert_eq!(found[0].attributes.extra["asn"], 15169);

    assert!(gti.summarize(&[]).await.is_err());
    let too_many = vec![iocs[0].clone(); MAX_SUMMARY_IOCS + 1];
    assert!(gti.summarize(&too_many).await.is_err());
}

#[tokio::test]
async fn a_large_summary_is_fetched_without_credentials() {
    let server = MockServer::start().await;
    let location = format!("{}/signed/file.json?sig=1", server.uri());
    let redirect = ResponseTemplate::new(302).insert_header("location", location);
    expect(&server, "POST", "iocs/summary", Value::Null, redirect).await;
    let no_credentials = |request: &Request| {
        let headers = &request.headers;
        !headers.contains_key("x-apikey") && !headers.contains_key("x-tool")
    };
    Mock::given(method("GET"))
        .and(path("/signed/file.json"))
        .and(query_param("sig", "1"))
        .and(no_credentials)
        .respond_with(ok(summaries()))
        .expect(1)
        .mount(&server)
        .await;
    let iocs = [IocRef::new(IocKind::Ip, "8.8.8.8")];
    let found = gti(&server).summarize(&iocs).await.unwrap();
    assert_eq!(found.len(), 1);
}

#[tokio::test]
async fn a_summary_never_follows_an_insecure_address() {
    let server = MockServer::start().await;
    let other = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ok(summaries()))
        .expect(0)
        .mount(&other)
        .await;
    let redirect = ResponseTemplate::new(302).insert_header("location", other.uri());
    expect(&server, "POST", "iocs/summary", Value::Null, redirect).await;
    let iocs = [IocRef::new(IocKind::Ip, "8.8.8.8")];
    assert!(gti(&server).summarize(&iocs).await.is_err());
}

#[tokio::test]
async fn the_count_decides_whether_there_is_a_subscription() {
    let server = MockServer::start().await;
    let stream_only = Some(SubscriptionPreferences::default());
    let empty = json!({"attributes": {}});
    let mail = json!({"attributes": {"daily_email": true}});
    let cases = [
        (json!({"count": 1}), empty.clone(), stream_only.clone()),
        (json!({"count": true}), empty.clone(), stream_only.clone()),
        (json!({"count": 1}), json!({}), stream_only),
        (json!({"count": 0}), mail.clone(), None),
        (json!({"count": false}), mail, None),
        (json!({}), empty, None),
    ];
    let gti = gti(&server);
    for (index, (meta, data, expected)) in cases.into_iter().enumerate() {
        let id = format!("report--{index}");
        let endpoint = format!("collections/{id}/subscription_preferences");
        let reply = ok(json!({"meta": meta, "data": data}));
        expect(&server, "GET", &endpoint, Value::Null, reply).await;
        let found = gti.get_subscription(&id).await.unwrap();
        assert_eq!(found, expected, "case {index}");
    }
}
