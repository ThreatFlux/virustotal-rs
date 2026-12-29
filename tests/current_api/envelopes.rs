//! Single objects arrive as `{"data": {...}}`, and writes may answer with any body.
//! Paths and payloads follow the API v3 reference; the values are made up.

use super::client;
use serde_json::{Value, json};
use virustotal_rs::collections::{CollectionItemsRequest, CreateCollectionRequest};
use virustotal_rs::retrohunt::CreateRetrohuntJobRequest;
use virustotal_rs::{Error, VoteVerdict};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Serve one documented reply for one request, and check that it was sent once.
async fn serve(verb: &str, endpoint: &str, body: Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method(verb))
        .and(path(format!("/api/v3/{endpoint}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(1)
        .mount(&server)
        .await;
    server
}

fn enveloped(kind: &str, id: &str, attributes: Value) -> Value {
    json!({"data": {
        "type": kind, "id": id, "attributes": attributes,
        "links": {"self": format!("https://www.virustotal.com/api/v3/{kind}/{id}")}
    }})
}

#[tokio::test]
async fn graphs_decode_from_their_envelope() {
    let body = enveloped(
        "graph",
        "g1",
        json!({"graph_data": {"description": "Hooli"}}),
    );
    let server = serve("GET", "graphs/g1", body).await;
    let graph = client(&server).graphs().get_graph("g1").await.unwrap();
    assert_eq!(graph.object.id, "g1");
    assert_eq!(
        graph.object.attributes.graph_data.unwrap()["description"],
        "Hooli"
    );
}

#[tokio::test]
async fn a_created_graph_has_no_attributes_in_its_reply() {
    let body = json!({"data": {"type": "graph", "id": "g2"}});
    let server = serve("POST", "graphs", body).await;
    let request = serde_json::from_value(
        json!({"data": {"type": "graph", "attributes": {"name": "fixture"}}}),
    )
    .unwrap();
    let graph = client(&server)
        .graphs()
        .create_graph(&request)
        .await
        .unwrap();
    assert_eq!(graph.object.id, "g2");
    assert!(graph.object.attributes.name.is_none());
}

#[tokio::test]
async fn collections_decode_from_their_envelope() {
    let attributes = json!({"name": "Test IoC collection", "domains_count": 1, "alt_names": []});
    let body = enveloped("collection", "c1", attributes);
    let server = serve("POST", "collections", body.clone()).await;
    let request: CreateCollectionRequest = serde_json::from_value(
        json!({"data": {"type": "collection", "attributes": {"name": "Test IoC collection"}}}),
    )
    .unwrap();
    let created = client(&server)
        .collections()
        .create(&request)
        .await
        .unwrap();
    assert_eq!(created.object.attributes.domains_count, Some(1));

    let server = serve("GET", "collections/c1", body).await;
    let read = client(&server).collections().get("c1").await.unwrap();
    assert_eq!(read.object.id, "c1");
}

#[tokio::test]
async fn livehunt_rulesets_decode_from_both_documented_layouts() {
    let attributes = json!({"name": "foobar", "enabled": true, "limit": 100, "number_of_rules": 1});
    let body = enveloped("hunting_ruleset", "r1", attributes.clone());
    let server = serve("GET", "intelligence/hunting_rulesets/r1", body).await;
    let ruleset = client(&server).livehunt().get_ruleset("r1").await.unwrap();
    assert_eq!(ruleset.object.attributes.limit, Some(100));

    // The reference's own create example keeps the identity outside `data`.
    let body = json!({
        "type": "hunting_ruleset", "id": "r2",
        "links": {"self": "https://www.virustotal.com/api/v3/intelligence/hunting_ruleset/r2"},
        "data": {"attributes": attributes}
    });
    let server = serve("POST", "intelligence/hunting_rulesets", body).await;
    let request = virustotal_rs::livehunt::CreateLivehuntRulesetRequest::new(
        "foobar".to_string(),
        "rule foobar { condition: false }".to_string(),
    );
    let ruleset = client(&server)
        .livehunt()
        .create_ruleset(&request)
        .await
        .unwrap();
    assert_eq!(ruleset.object.id, "r2");
    assert_eq!(ruleset.object.attributes.name.as_deref(), Some("foobar"));
}

#[tokio::test]
async fn retrohunt_jobs_decode_from_their_envelope() {
    let body = enveloped("retrohunt_job", "u-1", json!({"status": "starting"}));
    let server = serve("POST", "intelligence/retrohunt_jobs", body).await;
    let request = CreateRetrohuntJobRequest::new("rule a { condition: false }".to_string());
    let job = client(&server)
        .retrohunt()
        .create_job(&request)
        .await
        .unwrap();
    assert_eq!(job.object.id, "u-1");
}

#[tokio::test]
async fn zip_files_decode_from_their_envelope() {
    let attributes = json!({"status": "creating", "progress": 45, "files_ok": 3, "files_error": 0});
    let body = enveloped("zip_file", "4939392292", attributes);
    let server = serve("GET", "intelligence/zip_files/4939392292", body).await;
    let zip = client(&server)
        .zip_files()
        .get_status("4939392292")
        .await
        .unwrap();
    assert_eq!(zip.object.attributes.progress, Some(45));
}

#[tokio::test]
async fn notifications_rules_references_and_actors_decode_from_their_envelopes() {
    let body = enveloped(
        "ioc_stream_notification",
        "n1",
        json!({"origin": "hunting"}),
    );
    let server = serve("GET", "ioc_stream_notifications/n1", body).await;
    let read = client(&server).ioc_stream().get_notification("n1").await;
    assert_eq!(read.unwrap().object.attributes.origin.unwrap(), "hunting");

    let body = enveloped("hunting_notification", "n2", json!({"rule_name": "foo"}));
    let server = serve("GET", "intelligence/hunting_notifications/n2", body).await;
    let read = client(&server).livehunt().get_notification("n2").await;
    assert_eq!(read.unwrap().object.attributes.rule_name.unwrap(), "foo");

    let body = enveloped("yara_rule", "y1", json!({"name": "PK_AXA_fun"}));
    let server = serve("GET", "yara_rules/y1", body).await;
    let read = client(&server).crowdsourced_yara_rules().get("y1").await;
    assert_eq!(read.unwrap().object.attributes.name.unwrap(), "PK_AXA_fun");

    let body = enveloped("reference", "f1", json!({"title": "Report"}));
    let server = serve("GET", "references/f1", body).await;
    let read = client(&server).references().get("f1").await;
    assert_eq!(read.unwrap().object.attributes.title.unwrap(), "Report");

    let body = enveloped("threat_actor", "APT1", json!({"aliases": ["Comment Crew"]}));
    let server = serve("GET", "threat_actors/APT1", body).await;
    #[allow(deprecated)]
    let read = client(&server).threat_actors().get("APT1").await;
    assert_eq!(read.unwrap().object.attributes.aliases.unwrap().len(), 1);
}

#[tokio::test]
async fn private_files_decode_from_their_envelope() {
    let body = enveloped(
        "private_file",
        "abc",
        json!({"size": 5, "magic": "ASCII text"}),
    );
    let server = serve("GET", "private/files/abc", body).await;
    let file = client(&server).private_files().get_file("abc").await;
    assert_eq!(file.unwrap().object.attributes.size, Some(5));

    // Rescanning answers with a descriptor only.
    let body = json!({"data": {"type": "private_analysis", "id": "a1"}});
    let server = serve("POST", "private/files/abc/analyse", body).await;
    let analysis = client(&server).private_files().reanalyze("abc", None).await;
    assert_eq!(analysis.unwrap().object.id, "a1");

    let body = enveloped(
        "private_file_behaviour",
        "abc_box",
        json!({"sandbox_name": "box", "processes_tree": [{"name": "a.exe", "process_id": "2340"}]}),
    );
    let server = serve("GET", "private/file_behaviours/abc_box", body).await;
    let report = client(&server)
        .private_files()
        .get_file_behavior("abc_box")
        .await
        .unwrap();
    assert_eq!(report.object.attributes.sandbox_name.unwrap(), "box");
}

#[tokio::test]
async fn new_comments_and_votes_decode_from_their_envelopes() {
    let comment = enveloped("comment", "u-1-2", json!({"text": "note"}));
    let server = serve("POST", "urls/u1/comments", comment.clone()).await;
    let posted = client(&server).urls().add_comment("u1", "note").await;
    assert_eq!(posted.unwrap().object.attributes.text, "note");

    let server = serve("POST", "graphs/g1/comments", comment.clone()).await;
    let posted = client(&server)
        .graphs()
        .add_graph_comment("g1", "note")
        .await;
    assert_eq!(posted.unwrap().object.id, "u-1-2");

    let server = serve("POST", "collections/c1/comments", comment.clone()).await;
    let posted = client(&server)
        .collections()
        .add_comment("c1", "note")
        .await;
    assert_eq!(posted.unwrap().object.id, "u-1-2");

    let server = serve("POST", "private/files/abc/comments", comment).await;
    let posted = client(&server)
        .private_files()
        .add_comment("abc", "note")
        .await;
    assert_eq!(posted.unwrap().object.id, "u-1-2");

    let vote = enveloped("vote", "u-1-3", json!({"verdict": "harmless", "date": 1}));
    let server = serve("POST", "urls/u1/votes", vote).await;
    let posted = client(&server)
        .urls()
        .add_vote("u1", VoteVerdict::Harmless)
        .await
        .unwrap();
    assert_eq!(posted.object.attributes.verdict, VoteVerdict::Harmless);
}

#[tokio::test]
async fn a_required_attribute_is_still_reported_when_the_reply_has_none() {
    let body = json!({"data": {"type": "comment", "id": "u-1-2"}});
    let server = serve("POST", "urls/u1/comments", body).await;
    let error = client(&server).urls().add_comment("u1", "note").await;
    let error = error.unwrap_err();
    assert!(matches!(&error, Error::Json(json) if json.to_string().contains("text")));
}

#[tokio::test]
async fn completed_writes_succeed_whatever_the_reply_holds() {
    for body in [
        "",
        "{}",
        "null",
        r#"{"data": [{"type": "user", "id": "a"}]}"#,
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .expect(4)
            .mount(&server)
            .await;
        let client = client(&server);
        client.retrohunt().abort_job("u-1").await.unwrap();
        let groups = client.groups();
        groups.add_users("g", vec!["a@example.com"]).await.unwrap();
        groups
            .add_administrators("g", vec!["a@example.com"])
            .await
            .unwrap();
        let items = CollectionItemsRequest {
            data: vec![json!({"type": "domain", "id": "example.com"})],
        };
        client
            .collections()
            .add_items("c1", "domains", &items)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn failed_writes_still_return_the_api_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(403).set_body_json(
                json!({"error": {"code": "ForbiddenError", "message": "not allowed"}}),
            ),
        )
        .mount(&server)
        .await;
    let result = client(&server).retrohunt().abort_job("u-1").await;
    assert!(matches!(result, Err(Error::Forbidden)));
}

#[tokio::test]
async fn a_vote_without_a_link_is_still_a_vote() {
    let server = MockServer::start().await;
    let vote = json!({"data": {
        "type": "vote", "id": "i-192.0.2.7-1", "links": {"self": null},
        "attributes": {"date": 1766000000, "value": 1, "verdict": "malicious"}
    }});
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(vote))
        .expect(2)
        .mount(&server)
        .await;
    let client = client(&server);
    let ips = client.ip_addresses();
    let vote = ips.add_vote("192.0.2.7", VoteVerdict::Malicious).await;
    vote.unwrap();
    let vote = client.urls().add_vote("u1", VoteVerdict::Malicious).await;
    vote.unwrap();
}

#[test]
fn objects_without_attributes_or_related_objects_decode() {
    type Loose = virustotal_rs::objects::Object<Option<Vec<String>>>;
    let bare: Loose = serde_json::from_value(json!({"type": "x", "id": "1"})).unwrap();
    assert!(bare.attributes.is_none());
    type Any = virustotal_rs::objects::Object<Value>;
    let absent: Any = serde_json::from_value(json!({"type": "x", "id": "1"})).unwrap();
    assert_eq!(absent.attributes, json!({}));
    let null = json!({"type": "x", "id": "1", "attributes": null});
    let any: Any = serde_json::from_value(null.clone()).unwrap();
    assert_eq!(any.attributes, Value::Null);
    let unit: virustotal_rs::objects::Object<()> = serde_json::from_value(null.clone()).unwrap();
    assert_eq!(unit.attributes, ());
    let file: virustotal_rs::File = serde_json::from_value(null).unwrap();
    assert!(file.object.attributes.sha256.is_none());
    let orphan = json!({"type": "x", "id": "1", "relationships": {"user": {"data": null}}});
    let orphan: Loose = serde_json::from_value(orphan).unwrap();
    assert!(orphan.relationships.unwrap().contains_key("user"));
}
