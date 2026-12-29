//! Summaries of many indicators at once.

use super::gti::{expect, gti, ok};
use serde_json::{Value, json};
use virustotal_rs::gti::*;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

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
