//! Membership checks answer with `{"data": <bool>}`.

use super::client;
use serde_json::json;
use virustotal_rs::Error;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn answer(relationship: &str, reply: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    let endpoint = format!("/api/v3/groups/hooli/relationships/{relationship}/gavin%40hooli.com");
    Mock::given(method("GET"))
        .and(path(endpoint))
        .respond_with(reply)
        .expect(1)
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn membership_checks_return_the_boolean_in_the_reply() {
    for expected in [true, false] {
        let reply = ResponseTemplate::new(200).set_body_json(json!({"data": expected}));
        let server = answer("administrators", reply.clone()).await;
        let groups = client(&server).groups();
        let admin = groups.is_administrator("hooli", "gavin@hooli.com").await;
        assert_eq!(admin.unwrap(), expected);

        let server = answer("users", reply).await;
        let groups = client(&server).groups();
        let member = groups.is_member("hooli", "gavin@hooli.com").await;
        assert_eq!(member.unwrap(), expected);
    }
}

#[tokio::test]
async fn failed_membership_checks_are_errors_not_answers() {
    let body = json!({"error": {"code": "ForbiddenError", "message": "not allowed"}});
    let reply = ResponseTemplate::new(403).set_body_json(body);
    let server = answer("administrators", reply.clone()).await;
    let groups = client(&server).groups();
    let admin = groups.is_administrator("hooli", "gavin@hooli.com").await;
    assert!(matches!(admin, Err(Error::Forbidden)));

    let server = answer("users", reply).await;
    let groups = client(&server).groups();
    let member = groups.is_member("hooli", "gavin@hooli.com").await;
    assert!(matches!(member, Err(Error::Forbidden)));
}

#[tokio::test]
async fn a_reply_without_a_boolean_never_grants_administrator_rights() {
    for body in [json!({}), json!({"data": []}), json!({"data": "true"})] {
        let reply = ResponseTemplate::new(200).set_body_json(body);
        let server = answer("administrators", reply).await;
        let groups = client(&server).groups();
        let admin = groups.is_administrator("hooli", "gavin@hooli.com").await;
        assert!(admin.is_err());
    }
}
