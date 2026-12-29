//! Graph contents and sharing, on the documented paths.

use super::client;
use serde_json::{Value, json};
use virustotal_rs::graphs::{GraphLink, GraphNode, PermissionDescriptor};
use virustotal_rs::{AccessRole, CreateGraphRequest, GraphVisibility, UpdateGraphRequest};
use wiremock::matchers::{body_json, body_string, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const EDITORS: &str = "/api/v3/graphs/g1/relationships/editors";
const VIEWERS: &str = "/api/v3/graphs/g1/relationships/viewers";

fn user_list() -> Value {
    json!({
        "data": [{
            "attributes": {"first_name": "Bertram", "status": "active", "user_since": 1530008602},
            "id": "gilfoyle",
            "links": {"self": "https://www.virustotal.com/api/v3/users/gilfoyle"},
            "type": "user"
        }],
        "links": {"self": "https://www.virustotal.com/api/v3/graphs/g1/editors?limit=10"}
    })
}

#[tokio::test]
async fn sharing_uses_the_relationship_paths() {
    let server = MockServer::start().await;
    for (list, kind) in [(EDITORS, "user"), (VIEWERS, "group")] {
        Mock::given(method("POST"))
            .and(path(list))
            .and(body_json(
                json!({"data": [{"type": kind, "id": "gilfoyle"}]}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(user_list()))
            .expect(1)
            .mount(&server)
            .await;
    }
    for user in ["gilfoyle", "dinesh%40hooli.com"] {
        Mock::given(method("DELETE"))
            .and(path(format!("{EDITORS}/{user}")))
            .and(body_string(""))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
    }

    let client = client(&server);
    let graphs = client.graphs();
    let gilfoyle = "gilfoyle".to_string();
    let added = graphs.add_graph_editors("g1", std::slice::from_ref(&gilfoyle));
    added.await.unwrap();
    let group = [PermissionDescriptor::group(gilfoyle.clone())];
    let granted = graphs.grant_graph_access("g1", AccessRole::Viewer, &group);
    granted.await.unwrap();
    let removed = [gilfoyle, "dinesh@hooli.com".to_string()];
    graphs.remove_graph_editors("g1", &removed).await.unwrap();
}

#[tokio::test]
async fn sharing_with_nobody_sends_nothing() {
    let server = MockServer::start().await;
    let client = client(&server);
    let granted = client
        .graphs()
        .grant_graph_access("g1", AccessRole::Editor, &[])
        .await;
    assert!(granted.is_err());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn access_checks_return_the_boolean_in_the_reply() {
    for expected in [true, false] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("{VIEWERS}/piedpiper")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": expected})))
            .mount(&server)
            .await;
        let access = client(&server)
            .graphs()
            .check_graph_access("g1", AccessRole::Viewer, "piedpiper")
            .await;
        assert_eq!(access.unwrap(), expected);
    }
}

#[tokio::test]
async fn the_owner_is_a_single_user() {
    let server = MockServer::start().await;
    let owner = json!({
        "data": {
            "attributes": {"first_name": "Richard", "user_since": 1528111032},
            "id": "hendricks",
            "type": "user"
        },
        "links": {"self": "https://www.virustotal.com/api/v3/graphs/g1/owner"}
    });
    Mock::given(method("GET"))
        .and(path("/api/v3/graphs/g1/owner"))
        .respond_with(ResponseTemplate::new(200).set_body_json(owner))
        .mount(&server)
        .await;
    let owner = client(&server).graphs().get_graph_owner("g1").await;
    assert_eq!(owner.unwrap().object.id, "hendricks");
}

#[tokio::test]
async fn a_new_graph_sends_its_contents_and_stays_private() {
    let server = MockServer::start().await;
    let sent = json!({"data": {"type": "graph", "attributes": {
        "graph_data": {"version": "5.0.0", "description": "Hooli.com investigation"},
        "private": true,
        "nodes": [{
            "type": "domain", "entity_id": "www.hooli.com", "index": 0,
            "x": -18.0, "y": 65.0, "text": "Root Node"
        }],
        "links": [{
            "connection_type": "resolutions",
            "source": "www.hooli.com",
            "target": "relationships_resolutions_wwwhoolicom"
        }]
    }}});
    Mock::given(method("POST"))
        .and(path("/api/v3/graphs"))
        .and(body_json(sent))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"data": {"id": "g0538d", "type": "graph"}})),
        )
        .expect(1)
        .mount(&server)
        .await;

    let root = GraphNode {
        node_type: "domain".to_string(),
        entity_id: "www.hooli.com".to_string(),
        x: -18.0,
        y: 65.0,
        text: Some("Root Node".to_string()),
        ..Default::default()
    };
    let link = GraphLink {
        connection_type: "resolutions".to_string(),
        source: "www.hooli.com".to_string(),
        target: "relationships_resolutions_wwwhoolicom".to_string(),
    };
    let request = CreateGraphRequest::new("Hooli.com investigation".to_string())
        .with_visibility(GraphVisibility::Private)
        .with_graph_data(json!({"version": "5.0.0"}))
        .with_nodes(vec![root])
        .with_links(vec![link]);
    let graph = client(&server).graphs().create_graph(&request).await;
    assert_eq!(graph.unwrap().object.id, "g0538d");
}

#[tokio::test]
async fn updates_send_private_and_read_the_graph_back() {
    let server = MockServer::start().await;
    let sent = json!({"data": {"type": "graph", "id": "g1", "attributes": {"private": false}}});
    // The documented reply has no id.
    let reply = json!({"data": {"type": "graph", "attributes": {
        "private": false,
        "last_modified_date": 1599117623,
        "views_count": 12,
        "position": {"x": 897, "y": 388, "scale": "1"},
        "graph_data": {"description": "Hooli.com graph"},
        "nodes": [
            {"type": "relationship", "entity_id": "r1", "x": -56, "y": 42, "index": 1},
            {"type": "file", "entity_id": "131f", "x": -64, "y": 0, "index": 2, "fx": 3.3, "fy": 4.4}
        ],
        "links": [{"source": "r1", "target": "131f", "connection_type": "resolutions"}]
    }}});
    Mock::given(method("PATCH"))
        .and(path("/api/v3/graphs/g1"))
        .and(body_json(sent))
        .respond_with(ResponseTemplate::new(200).set_body_json(reply))
        .expect(1)
        .mount(&server)
        .await;

    let request =
        UpdateGraphRequest::new("g1".to_string()).with_visibility(GraphVisibility::Public);
    let updated = client(&server).graphs().update_graph("g1", &request).await;
    let updated = updated.unwrap().object;
    assert_eq!(updated.id, "g1");
    let graph = updated.attributes;
    assert_eq!(graph.private, Some(false));
    assert_eq!(graph.modification_date, Some(1599117623));
    assert_eq!(graph.nodes.unwrap()[1].fy, Some(4.4));
    assert_eq!(graph.links.unwrap()[0].target, "131f");
    assert!(graph.additional_attributes.contains_key("position"));
}

#[tokio::test]
async fn an_unclear_visibility_never_reaches_the_api() {
    let server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let client = client(&server);
    for (visibility, private) in [
        ("Private", None),
        ("privat", None),
        ("privat", Some(true)),
        ("public", Some(true)),
        ("private", Some(false)),
    ] {
        let mut request = UpdateGraphRequest::new("g1".to_string());
        request.data.attributes.visibility = Some(visibility.to_string());
        request.data.attributes.private = private;
        let refused = client.graphs().update_graph("g1", &request).await;
        assert!(refused.is_err(), "{visibility} {private:?}");
    }
}
