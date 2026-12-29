//! Sharing of private scans, and saved searches.

use super::client;
use serde_json::{Value, json};
use virustotal_rs::{AccessRole, NewSavedSearch, PermissionDescriptor, SavedSearchUpdate};
use wiremock::matchers::{body_json, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn who() -> Vec<PermissionDescriptor> {
    vec![
        PermissionDescriptor::user("ana".into()),
        PermissionDescriptor::group("soc".into()),
    ]
}

/// Expect one call with `who()` as its body and answer it with an empty reply.
async fn expect_access_change(server: &MockServer, verb: &str, endpoint: &str) {
    Mock::given(method(verb))
        .and(path(endpoint))
        .and(body_json(json!({"data": [
            {"type": "user", "id": "ana"},
            {"type": "group", "id": "soc"}
        ]})))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn private_scans_can_be_shared_and_unshared() {
    let server = MockServer::start().await;
    let file = "/api/v3/private/files/abc/relationships";
    let url = "/api/v3/private/urls/u-1/relationships";
    expect_access_change(&server, "POST", &format!("{file}/viewers")).await;
    expect_access_change(&server, "DELETE", &format!("{file}/editors")).await;
    expect_access_change(&server, "POST", &format!("{url}/editors")).await;
    expect_access_change(&server, "DELETE", &format!("{url}/viewers")).await;

    let client = client(&server);
    let files = client.private_files();
    let granted = files.grant_access("abc", AccessRole::Viewer, &who()).await;
    granted.unwrap();
    let revoked = files.revoke_access("abc", AccessRole::Editor, &who()).await;
    revoked.unwrap();
    let urls = client.private_urls();
    let granted = urls.grant_access("u-1", AccessRole::Editor, &who()).await;
    granted.unwrap();
    let revoked = urls.revoke_access("u-1", AccessRole::Viewer, &who()).await;
    revoked.unwrap();

    // An empty list never reaches the API.
    let nobody = files.grant_access("abc", AccessRole::Viewer, &[]).await;
    assert!(nobody.is_err());
}

#[tokio::test]
async fn private_scans_say_how_they_are_shared() {
    let server = MockServer::start().await;
    let shared = |kind: &str| {
        json!({"data": {
            "id": "abc", "type": kind, "attributes": {},
            "context_attributes": {"role": "viewer", "shared_with_me": true}
        }})
    };
    for (endpoint, kind) in [("files", "private_file"), ("urls", "private_url")] {
        Mock::given(method("GET"))
            .and(path(format!("/api/v3/private/{endpoint}/abc")))
            .respond_with(ResponseTemplate::new(200).set_body_json(shared(kind)))
            .mount(&server)
            .await;
    }
    let client = client(&server);
    let file = client.private_files().get_file("abc").await.unwrap();
    let url = client.private_urls().get_url("abc").await.unwrap().data;
    for access in [file.context_attributes, url.context_attributes] {
        let access = access.unwrap();
        assert_eq!(access.role.as_deref(), Some("viewer"));
        assert_eq!(access.shared_with_me, Some(true));
    }
}

#[tokio::test]
async fn private_analyses_and_behaviors_have_relationships() {
    let server = MockServer::start().await;
    // These point to one object, so the reply holds it without a list.
    let related = json!({"data": {"id": "abc", "type": "private_file"}});
    for endpoint in [
        "private/analyses/a-1/submitter",
        "private/analyses/a-1/relationships/item",
        "private/file_behaviours/s-1/file",
        "private/file_behaviours/s-1/relationships/file",
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/api/v3/{endpoint}")))
            .and(query_param("limit", "5"))
            .and(query_param("cursor", "a+b"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&related))
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/api/v3/private/analyses/a-1/item"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"data": {"id": "abc", "type": "private_file"}})),
        )
        .mount(&server)
        .await;

    let client = client(&server);
    let files = client.private_files();
    let (limit, cursor) = (Some(5), Some("a+b"));
    let name = "submitter";
    let found = files.get_analysis_relationship::<Value>("a-1", name, limit, cursor);
    assert_eq!(found.await.unwrap().data[0]["id"], "abc");
    let found = files.get_analysis_relationship_descriptors("a-1", "item", limit, cursor);
    assert_eq!(found.await.unwrap().data[0].id, "abc");
    let name = "file";
    let found = files.get_behavior_relationship::<Value>("s-1", name, limit, cursor);
    assert_eq!(found.await.unwrap().data.len(), 1);
    let found = files.get_behavior_relationship_descriptors("s-1", name, limit, cursor);
    assert_eq!(found.await.unwrap().data.len(), 1);
    let item: Value = files.get_analysis_item("a-1").await.unwrap();
    assert_eq!(item["type"], "private_file");
}

fn saved_search() -> Value {
    json!({
        "id": "1a2b", "type": "saved_search",
        "links": {"self": "https://www.virustotal.com/api/v3/saved_searches/1a2b"},
        "attributes": {
            "name": "Fresh droppers", "description": "Seen this week",
            "search_query": "entity:file tag:dropper fs:7d+", "private": true,
            "tags": ["dropper"], "origin": "Partner", "creation_date": 1766000000,
            "last_modification_date": 1766000100, "last_execution_date": 0
        },
        "context_attributes": {"role": "owner", "shared_with_me": false}
    })
}

#[tokio::test]
async fn saved_searches_are_created_and_changed() {
    let server = MockServer::start().await;
    let one = ResponseTemplate::new(200).set_body_json(json!({"data": saved_search()}));
    let create = json!({"data": {"type": "saved_search", "attributes": {
        "name": "Fresh droppers", "search_query": "entity:file tag:dropper fs:7d+",
        "private": true, "description": "Seen this week", "tags": ["dropper"]
    }}});
    Mock::given(method("POST"))
        .and(path("/api/v3/saved_searches"))
        .and(body_json(create))
        .respond_with(one.clone())
        .expect(1)
        .mount(&server)
        .await;
    let item = "/api/v3/saved_searches/1a2b";
    let update = json!({"data": {"type": "saved_search", "attributes": {"tags": []}}});
    Mock::given(method("PATCH"))
        .and(path(item))
        .and(body_json(update))
        .respond_with(one)
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    let searches = client.saved_searches();
    let new = NewSavedSearch::new(
        "Fresh droppers",
        "Seen this week",
        "entity:file tag:dropper fs:7d+",
    )
    .tag("dropper");
    let created = searches.create(&new).await.unwrap();
    assert_eq!(created.object.id, "1a2b");
    let changes = SavedSearchUpdate {
        tags: Some(Vec::new()),
        ..Default::default()
    };
    searches.update("1a2b", &changes).await.unwrap();
}

#[tokio::test]
async fn saved_searches_are_read_and_deleted() {
    let server = MockServer::start().await;
    let item = "/api/v3/saved_searches/1a2b";
    let one = ResponseTemplate::new(200).set_body_json(json!({"data": saved_search()}));
    for (verb, reply) in [("GET", one), ("DELETE", ResponseTemplate::new(200))] {
        Mock::given(method(verb))
            .and(path(item))
            .respond_with(reply)
            .expect(1)
            .mount(&server)
            .await;
    }
    let client = client(&server);
    let searches = client.saved_searches();
    let read = searches.get("1a2b").await.unwrap();
    assert_eq!(read.object.attributes.last_execution_date, Some(0));
    assert_eq!(
        read.context_attributes.unwrap().role.as_deref(),
        Some("owner")
    );
    searches.delete("1a2b").await.unwrap();
}

#[tokio::test]
async fn saved_searches_are_listed_and_shared() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/saved_searches"))
        .and(query_param("filter", "shared_with_me:true"))
        .and(query_param("order", "name+"))
        .and(query_param("limit", "40"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": [saved_search()]})))
        .expect(1)
        .mount(&server)
        .await;
    // Documented in the singular, unlike every other resource.
    let access = "/api/v3/saved_searches/1a2b/relationship";
    expect_access_change(&server, "POST", &format!("{access}/viewers")).await;
    expect_access_change(&server, "DELETE", &format!("{access}/editors")).await;
    let editors = json!({"data": [{"id": "ana", "type": "user"}]});
    for list in ["editors", "relationship/editors"] {
        Mock::given(method("GET"))
            .and(path(format!("/api/v3/saved_searches/1a2b/{list}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&editors))
            .expect(1)
            .mount(&server)
            .await;
    }

    let client = client(&server);
    let searches = client.saved_searches();
    let filter = Some("shared_with_me:true");
    let list = searches.list(filter, Some("name+"), Some(100), None).await;
    assert_eq!(list.unwrap().data.len(), 1);
    let who = who();
    let granted = searches.grant_access("1a2b", AccessRole::Viewer, &who);
    granted.await.unwrap();
    let revoked = searches.revoke_access("1a2b", AccessRole::Editor, &who);
    revoked.await.unwrap();
    let editors = searches.get_relationship::<Value>("1a2b", "editors", None, None);
    assert_eq!(editors.await.unwrap().data[0]["id"], "ana");
    let editors = searches.get_relationship_descriptors("1a2b", "editors", None, None);
    assert_eq!(editors.await.unwrap().data[0].id, "ana");
}
