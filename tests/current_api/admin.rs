//! Usage, quota and group administration.

use super::client;
use serde_json::{Value, json};
use virustotal_rs::{GroupQuotaName, GroupRole, MemberUpdate, QuotaConsumersQuery, UsagePeriod};
use wiremock::matchers::{body_json, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

#[tokio::test]
async fn usage_and_quotas_are_typed() {
    let server = MockServer::start().await;
    let usage = json!({"data": {
        "daily": {"2026-12-01": {"GET /api/v3/files/{id}": 12}, "2026-12-02": {}},
        "total": {"GET /api/v3/files/{id}": 12},
        "daily_endpoints_not_consuming_quota": {"2026-12-01": {"GET /api/v3/users/{id}": 3}},
        "total_endpoints_not_consuming_quota": {"GET /api/v3/users/{id}": 3}
    }});
    Mock::given(method("GET"))
        .and(path("/api/v3/users/ana/api_usage"))
        .and(query_param("start_date", "20261201"))
        .and(query_param("end_date", "20261202"))
        .respond_with(ok(usage.clone()))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v3/groups/soc/api_usage"))
        .and(query_param_is_missing("start_date"))
        .respond_with(ok(usage))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v3/users/ana/overall_quotas"))
        .respond_with(ok(json!({"data": {"api_requests_daily": {
            "user": {"allowed": 1000, "used": 3},
            "group": {"allowed": 20000, "used": 512, "inherited_from": "soc"}
        }}})))
        .mount(&server)
        .await;

    let client = client(&server);
    let period = UsagePeriod::new("20261201", "20261202");
    let usage = client.users().get_api_usage("ana", &period).await.unwrap();
    assert_eq!(usage.daily["2026-12-01"]["GET /api/v3/files/{id}"], 12);
    let period = UsagePeriod::default();
    let same = client.groups().get_api_usage("soc", &period).await;
    assert_eq!(same.unwrap(), usage);

    let quotas = client.users().get_overall_quotas("ana").await.unwrap();
    let daily = &quotas["api_requests_daily"];
    assert_eq!(daily.user.as_ref().unwrap().allowed, 1000);
    let group = daily.group.as_ref().unwrap();
    assert_eq!(group.inherited_from.as_deref(), Some("soc"));
}

#[tokio::test]
async fn a_group_shows_who_used_its_quota() {
    let server = MockServer::start().await;
    let quota = "api_requests_monthly";
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/v3/groups/soc/users_consuming_quota/{quota}"
        )))
        .and(query_param("order", "desc"))
        .and(query_param("period", "2026-12"))
        .respond_with(ok(json!({"data": [{
            "id": "ana", "type": "user", "attributes": {"apikey": "secret-key"},
            "context_attributes": {"quota_consumed_from_group": 512}
        }, {
            "id": "bo", "type": "user", "context_attributes": {"quota_consumed_from_group": 0}
        }]})))
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    let groups = client.groups();
    let query = QuotaConsumersQuery {
        period: Some("2026-12".into()),
        ..Default::default()
    };
    let name = GroupQuotaName::ApiRequestsMonthly;
    let consumers = groups.get_quota_consumers("soc", name, &query).await;
    let consumers = consumers.unwrap().data;
    let used = |index: usize| {
        let consumer: &virustotal_rs::QuotaConsumer = &consumers[index];
        consumer.context_attributes.quota_consumed_from_group
    };
    assert_eq!((used(0), used(1)), (512, 0));
    assert!(consumers[0].object.attributes.apikey.is_some());
    assert!(!format!("{consumers:?}").contains("secret-key"));
}

#[tokio::test]
async fn a_group_shows_what_its_administrators_did() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/groups/soc/activity_log_entries"))
        .and(query_param("filter", "action:ADD_GROUP_USER"))
        .and(query_param("relationships", "user,group,target"))
        .and(query_param("limit", "40"))
        .respond_with(ok(json!({"data": [{
            "id": "e-1", "type": "activity_log_entry",
            "attributes": {
                "action": "ADD_GROUP_USER", "date": 1766000000, "ip": "192.0.2.7",
                "info": {"user": "bo"}
            },
            "relationships": {"user": {"data": {"id": "ana", "type": "user"}}}
        }]})))
        .expect(1)
        .mount(&server)
        .await;
    let client = client(&server);
    let groups = client.groups();
    let filter = Some("action:ADD_GROUP_USER");
    let log = groups.get_activity_log("soc", filter, Some(99), None).await;
    let entry = &log.unwrap().data[0].object;
    assert_eq!(entry.attributes.info.as_ref().unwrap()["user"], "bo");
    assert!(entry.relationships.as_ref().unwrap().contains_key("user"));
}

#[tokio::test]
async fn roles_and_limits_are_sent_as_documented() {
    let server = MockServer::start().await;
    for (list, kind) in [("users", "user"), ("service_accounts", "service_account")] {
        Mock::given(method("PATCH"))
            .and(path(format!("/api/v3/groups/soc/relationships/{list}")))
            .and(body_json(json!({"data": [
                {"type": kind, "id": "a", "context_attributes": {
                    "roles": ["USER_ROLE_GROUP_ADMIN", "USER_ROLE_NEW"]
                }},
                {"type": kind, "id": "b", "context_attributes": {
                    "quota_limits": {"api_requests_daily": {"allowed": 50}}
                }}
            ]})))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("PATCH"))
        .and(path("/api/v3/groups/soc/relationships/users"))
        .and(body_json(json!({"data": [
            {"type": "user", "id": "a", "context_attributes": {
                "add_roles": ["USER_ROLE_PRIVATE_SCANNING"]
            }}
        ]})))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    let groups = client.groups();
    let roles = vec![
        GroupRole::GroupAdmin,
        GroupRole::Other("USER_ROLE_NEW".into()),
    ];
    let updates = [
        MemberUpdate::set_roles("a", roles),
        MemberUpdate::set_daily_api_requests("b", 50),
    ];
    groups.update_users("soc", &updates).await.unwrap();
    let updated = groups.update_service_accounts("soc", &updates).await;
    updated.unwrap();

    // The API can only replace the roles of a service account.
    let add = [MemberUpdate::add_roles(
        "a",
        vec![GroupRole::PrivateScanning],
    )];
    groups.update_users("soc", &add).await.unwrap();
    assert!(groups.update_service_accounts("soc", &add).await.is_err());
    assert!(groups.update_users("soc", &[]).await.is_err());
}

#[tokio::test]
async fn service_account_keys_stay_out_of_debug_output() {
    let server = MockServer::start().await;
    let list = "/api/v3/groups/soc/relationships/service_accounts";
    let kind = "service_account";
    let account = json!({
        "id": "soc_bot", "type": kind,
        "context_attributes": {"roles": ["USER_ROLE_FILE_UPLOADS"]},
        "attributes": {
            "apikey": "secret-key", "first_name": "bot", "status": "active",
            "user_since": 1766000000, "reputation": 1, "quotas": {}, "privileges": {}
        }
    });
    Mock::given(method("POST"))
        .and(path(list))
        .and(body_json(json!({"data": [{"type": kind, "id": "bot"}]})))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(list))
        .respond_with(ok(json!({"data": [account]})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v3/service_accounts/soc_bot"))
        .respond_with(ok(json!({"data": account})))
        .mount(&server)
        .await;

    let client = client(&server);
    let groups = client.groups();
    let created = groups.create_service_accounts("soc", &["bot"]).await;
    created.unwrap();
    let accounts = groups.get_service_accounts("soc").await.unwrap();
    let account = client.service_accounts().get("soc_bot").await.unwrap();
    for account in [&accounts.data[0], &account] {
        let key = account.object.attributes.apikey.as_ref().unwrap();
        assert_eq!(key.as_str(), "secret-key");
        let roles = &account.context_attributes["roles"];
        assert_eq!(roles[0], "USER_ROLE_FILE_UPLOADS");
        assert!(!format!("{account:?}").contains("secret-key"));
    }
}
