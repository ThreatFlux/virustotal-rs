//! Query values reach the API as the caller gave them.

use super::client;
use serde_json::{Value, json};
use virustotal_rs::{
    CollectionIterator, CollectionOrder, EnhancedCollectionIterator, GraphOrder, IocStreamOrder,
    LivehuntRulesetOrder, PaginatedIterator, YaraRuleOrder,
};
use wiremock::matchers::{body_string, header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

/// A cursor that breaks a query unless it is encoded.
const CURSOR: &str = "Cu0+a/b=&limit=1";

async fn empty_lists() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
        .mount(&server)
        .await;
    server
}

fn query(request: &Request) -> Vec<(String, String)> {
    let mut query: Vec<_> = request.url.query_pairs().into_owned().collect();
    query.sort();
    query
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

#[tokio::test]
async fn collections_can_be_listed_with_only_a_limit_or_cursor() {
    let server = empty_lists().await;
    let client = client(&server);
    let collections = client.collections();
    let limited = collections.list(None, None, Some(10), None).await;
    limited.unwrap();
    let continued = collections.list(None, None, None, Some(CURSOR)).await;
    continued.unwrap();

    let requests = server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .all(|r| r.url.path() == "/api/v3/collections")
    );
    assert_eq!(query(&requests[0]), pairs(&[("limit", "10")]));
    assert_eq!(query(&requests[1]), pairs(&[("cursor", CURSOR)]));
}

#[tokio::test]
async fn ascending_sorts_and_cursors_survive_the_query_string() {
    let server = empty_lists().await;
    let client = client(&server);

    let rulesets = client.livehunt();
    let order = Some(LivehuntRulesetOrder::NameAsc);
    let list = rulesets.list_rulesets(None, order, Some(5), Some(CURSOR));
    list.await.unwrap();
    let order = Some(CollectionOrder::CreationDateAsc);
    let collections = client.collections();
    let list = collections.list(None, order, Some(5), Some(CURSOR));
    list.await.unwrap();
    let stream = client.ioc_stream();
    let order = Some(IocStreamOrder::DateAsc);
    let list = stream.get_stream(None, order, Some(5), None, Some(CURSOR));
    list.await.unwrap();
    let rules = client.crowdsourced_yara_rules();
    let list = rules.list(None, Some(YaraRuleOrder::NameAsc), Some(5), Some(CURSOR));
    list.await.unwrap();
    let graphs = client.graphs();
    let list = graphs.list_graphs(None, Some(GraphOrder::OwnerAsc), Some(5), Some(CURSOR));
    list.await.unwrap();

    let requests = server.received_requests().await.unwrap();
    let orders = ["name+", "creation_date+", "date+", "name+", "owner+"];
    assert_eq!(requests.len(), orders.len());
    for (request, order) in requests.iter().zip(orders) {
        let expected = [("cursor", CURSOR), ("limit", "5"), ("order", order)];
        assert_eq!(query(request), pairs(&expected), "{}", request.url);
    }
}

#[tokio::test]
async fn iterators_keep_an_ascending_sort() {
    let server = empty_lists().await;
    let client = client(&server);
    let stream = client.ioc_stream();
    let mut pages = stream.get_stream_iterator(None, Some(IocStreamOrder::DateAsc), None);
    pages.next_batch().await.unwrap();
    let livehunt = client.livehunt();
    let order = Some(LivehuntRulesetOrder::NameAsc);
    let mut pages = livehunt.list_rulesets_iterator(None, order);
    pages.next_batch().await.unwrap();

    let requests = server.received_requests().await.unwrap();
    assert_eq!(query(&requests[0]), pairs(&[("order", "date+")]));
    assert_eq!(query(&requests[1]), pairs(&[("order", "name+")]));
}

#[tokio::test]
async fn cursors_are_encoded_on_relationships() {
    let server = empty_lists().await;
    let client = client(&server);
    let cursor = Some(CURSOR);
    type Items = virustotal_rs::Result<virustotal_rs::Collection<serde_json::Value>>;

    let users = client.users();
    let list: Items = users
        .get_relationship("a@b.com", "graphs", None, cursor)
        .await;
    list.unwrap();
    let groups = client.groups();
    let list: Items = groups.get_relationship("g/1", "users", None, cursor).await;
    list.unwrap();
    let references = client.references();
    let list: Items = references
        .get_relationship("f1", "files", None, cursor)
        .await;
    list.unwrap();
    let rules = client.crowdsourced_yara_rules();
    let list: Items = rules.get_relationship("y1", "files", None, cursor).await;
    list.unwrap();
    let urls = client.private_urls();
    let list: Items = urls.get_relationship("u1", "analyses", None, cursor).await;
    list.unwrap();
    let list = urls.get_relationship_descriptors("u1", "analyses", None, cursor);
    list.await.unwrap();

    let requests = server.received_requests().await.unwrap();
    for request in &requests {
        assert_eq!(query(request), pairs(&[("cursor", CURSOR)]));
    }
    let paths: Vec<_> = requests.iter().map(|r| r.url.path()).collect();
    assert_eq!(paths[0], "/api/v3/users/a%40b.com/graphs");
    assert_eq!(paths[1], "/api/v3/groups/g%2F1/users");
    assert_eq!(paths[5], "/api/v3/private/urls/u1/relationships/analyses");
}

#[tokio::test]
async fn deleting_every_ruleset_confirms_with_the_username() {
    let server = MockServer::start().await;
    let operation = json!({"data": {
        "attributes": {"status": "running"},
        "id": "334b32b7fa5b47c78369600fad91d1b4",
        "links": {"self": "https://www.virustotal.com/api/v3/operations/334b32b7"},
        "type": "operation"
    }});
    Mock::given(method("DELETE"))
        .and(path("/api/v3/intelligence/hunting_rulesets"))
        .and(header("x-confirm-delete", "hendricks"))
        .and(body_string(""))
        .respond_with(ResponseTemplate::new(200).set_body_json(operation.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v3/operations/334b32b7fa5b47c78369600fad91d1b4"))
        .respond_with(ResponseTemplate::new(200).set_body_json(operation))
        .mount(&server)
        .await;

    let client = client(&server);
    let started = client.livehunt().delete_all_rulesets("hendricks").await;
    let started = started.unwrap();
    assert_eq!(started.status.as_deref(), Some("running"));
    let operation = client.operations().get(&started.id.unwrap()).await;
    assert!(operation.unwrap().is_running());

    let unconfirmed = client.livehunt().delete_all_rulesets(" ").await;
    assert!(unconfirmed.is_err());
}

#[tokio::test]
async fn ruleset_relationships_return_full_objects() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/intelligence/hunting_rulesets/5706/editors"))
        .and(query_param("limit", "10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": [{"type": "user", "id": "dinesh", "attributes": {"status": "active"}}]
        })))
        .mount(&server)
        .await;
    let editors = client(&server)
        .livehunt()
        .get_relationship::<serde_json::Value>("5706", "editors", Some(10), None)
        .await;
    assert_eq!(editors.unwrap().data[0]["id"], "dinesh");
}

#[tokio::test]
async fn deleting_all_rulesets_may_answer_with_nothing() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/api/v3/intelligence/hunting_rulesets"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let livehunt = client(&server);
    let started = livehunt.livehunt().delete_all_rulesets("hendricks").await;
    assert!(started.unwrap().id.is_none());
}

#[tokio::test]
async fn a_relationship_to_one_object_reads_as_a_list_of_one() {
    let server = MockServer::start().await;
    let owner = json!({"data": {"type": "user", "id": "dinesh"}});
    for resource in ["intelligence/hunting_rulesets/5706", "graphs/g1"] {
        Mock::given(method("GET"))
            .and(path(format!("/api/v3/{resource}/owner")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&owner))
            .expect(1)
            .mount(&server)
            .await;
    }
    let nobody = ResponseTemplate::new(200).set_body_json(json!({"data": null}));
    Mock::given(method("GET"))
        .and(path("/api/v3/files/abc/owner"))
        .respond_with(nobody)
        .mount(&server)
        .await;

    let client = client(&server);
    let livehunt = client.livehunt();
    let found = livehunt.get_relationship::<Value>("5706", "owner", None, None);
    assert_eq!(found.await.unwrap().data[0]["id"], "dinesh");
    let graphs = client.graphs();
    let found = graphs.get_graph_relationship::<Value>("g1", "owner", None, None);
    assert_eq!(found.await.unwrap().data.len(), 1);
    let none = client
        .files()
        .get_relationship::<Value>("abc", "owner")
        .await;
    assert!(none.unwrap().data.is_empty());
}

#[tokio::test]
async fn iterators_read_a_relationship_to_one_object() {
    let server = MockServer::start().await;
    for (resource, data) in [
        ("graphs/g1", json!({"type": "user", "id": "dinesh"})),
        ("files/abc", Value::Null),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/api/v3/{resource}/owner")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": data})))
            .expect(2)
            .mount(&server)
            .await;
    }
    let client = client(&server);
    let graphs = client.graphs();
    let owner = graphs.get_graph_relationship_iterator::<Value>("g1", "owner");
    assert_eq!(owner.collect_all().await.unwrap()[0]["id"], "dinesh");
    let nobody = CollectionIterator::<Value>::new(&client, "files/abc/owner");
    assert!(nobody.collect_all().await.unwrap().is_empty());
    for (url, count) in [("graphs/g1/owner", 1), ("files/abc/owner", 0)] {
        let mut pages = EnhancedCollectionIterator::<Value>::new(&client, url);
        assert_eq!(pages.next_batch().await.unwrap().len(), count);
        assert!(!pages.has_more());
    }
}
