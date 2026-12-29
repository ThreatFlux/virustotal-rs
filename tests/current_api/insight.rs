//! Google Threat Intelligence verdicts and Code Insight.

use super::client;
use serde_json::{Value, json};
use virustotal_rs::{ApiTier, ClientBuilder, CodeInsightHistory, CodeType, GtiAssessment};
use wiremock::matchers::{body_json, header, method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn assessment() -> Value {
    json!({
        "verdict": {"value": "VERDICT_MALICIOUS"},
        "severity": {"value": "SEVERITY_HIGH"},
        "threat_score": {"value": 90},
        "contributing_factors": {"mandiant_analyst_malicious": true},
        "description": "This indicator is malicious."
    })
}

fn check(assessment: Option<GtiAssessment>) {
    let assessment = assessment.unwrap();
    assert_eq!(assessment.verdict(), Some("VERDICT_MALICIOUS"));
    assert_eq!(assessment.severity(), Some("SEVERITY_HIGH"));
    assert_eq!(assessment.threat_score(), Some(90.0));
    let factors = &assessment.additional_attributes["contributing_factors"];
    assert_eq!(factors["mandiant_analyst_malicious"], true);
}

#[tokio::test]
async fn a_named_tool_gets_typed_verdicts() {
    let server = MockServer::start().await;
    let report = json!({"data": {
        "id": "abc", "type": "any", "attributes": {"gti_assessment": assessment()}
    }});
    Mock::given(method("GET"))
        .and(path_regex("^/api/v3/(files|domains|ip_addresses|urls)/"))
        .and(header("x-tool", "MyTIP/1.0"))
        .and(header("x-apikey", "test-key"))
        .respond_with(ResponseTemplate::new(200).set_body_json(report))
        .expect(4)
        .mount(&server)
        .await;
    let client = ClientBuilder::new()
        .api_key("test-key")
        .tier(ApiTier::Premium)
        .base_url(format!("{}/api/v3/", server.uri()))
        .tool("MyTIP/1.0")
        .build()
        .unwrap();

    let file = client.files().get("abc").await.unwrap();
    check(file.object.attributes.gti_assessment);
    let domain = client.domains().get("example.com").await.unwrap();
    check(domain.object.attributes.gti_assessment);
    let ip = client.ip_addresses().get("192.0.2.7").await.unwrap();
    check(ip.object.attributes.gti_assessment);
    let url = client.urls().get("dQ").await.unwrap();
    check(url.object.attributes.gti_assessment);
}

#[tokio::test]
async fn a_tool_needs_a_name_and_a_version() {
    let server = MockServer::start().await;
    for tool in ["", "MyTIP", "MyTIP/", "/1.0", "MyTIP/1.0\n"] {
        assert!(client(&server).with_tool(tool).is_err(), "{tool:?}");
    }
}

#[tokio::test]
async fn ai_explanations_are_typed_whether_one_or_many() {
    let server = MockServer::start().await;
    let explanation = json!({
        "id": "abc-code-insight", "source": "Code Insight",
        "analysis": "The macro downloads a second stage.", "verdict": "malicious"
    });
    let replies = [("one", explanation.clone()), ("many", json!([explanation]))];
    for (id, results) in replies {
        let report = json!({"data": {
            "id": id, "type": "file", "attributes": {"crowdsourced_ai_results": results}
        }});
        Mock::given(method("GET"))
            .and(path(format!("/api/v3/files/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(report))
            .mount(&server)
            .await;
    }
    let client = client(&server);
    for id in ["one", "many"] {
        let file = client.files().get(id).await.unwrap();
        let results = file.object.attributes.crowdsourced_ai_results.unwrap();
        assert_eq!(results[0].source.as_deref(), Some("Code Insight"));
        assert_eq!(results[0].additional_attributes["verdict"], "malicious");
    }
}

#[tokio::test]
async fn code_insight_explains_code() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v3/codeinsights/analyse-binary"))
        .and(body_json(json!({"data": {
            "code": "eG9yIGVheCwgZWF4", "code_type": "disassembled",
            "history": [{
                "request": "cmV0",
                "response": {"summary": "Returns.", "description": "End of the stub."}
            }]
        }})))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"data": "U2V0cyBFQVggdG8gemVyby4="})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let history = [CodeInsightHistory {
        code: "ret".into(),
        summary: "Returns.".into(),
        description: "End of the stub.".into(),
    }];
    let client = client(&server);
    let insight = client.code_insight();
    let code = "xor eax, eax";
    let text = insight.analyse_with_history(code, CodeType::Disassembled, &history);
    assert_eq!(text.await.unwrap(), "Sets EAX to zero.");
}

#[test]
fn a_verdict_without_its_wrapper_still_decodes() {
    let bare = json!({"verdict": "VERDICT_BENIGN", "threat_score": 80, "severity": {}});
    let bare: GtiAssessment = serde_json::from_value(bare).unwrap();
    assert_eq!(bare.verdict(), Some("VERDICT_BENIGN"));
    assert_eq!(bare.threat_score(), Some(80.0));
    assert_eq!(bare.severity(), None);
}
