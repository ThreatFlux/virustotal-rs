//! Files over 32 MB go to a one-time upload URL.

use super::client;
use serde_json::json;
use virustotal_rs::private_files::PrivateFileUploadParams;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

const LARGE: usize = 32 * 1024 * 1024 + 1;

/// Serve `{resource}/upload_url` and the upload URL that it hands out.
async fn upload_server(resource: &str, password: Option<&str>) -> MockServer {
    let server = MockServer::start().await;
    let endpoint = format!("/api/v3/{resource}/upload_url");
    let mock = Mock::given(method("GET")).and(path(endpoint));
    let mock = match password {
        Some(password) => mock.and(query_param("password", password)),
        None => mock.and(query_param_is_missing("password")),
    };
    let upload_url = format!("{}/_ah/upload/once", server.uri());
    mock.respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": upload_url})))
        .expect(1)
        .mount(&server)
        .await;
    let reply = json!({"data": {"type": "private_analysis", "id": "a1"}});
    Mock::given(method("POST"))
        .and(path("/_ah/upload/once"))
        .respond_with(ResponseTemplate::new(200).set_body_json(reply))
        .expect(1)
        .mount(&server)
        .await;
    server
}

/// Every ASCII punctuation mark up to `/`, among them the ones a query treats specially.
fn special_characters() -> String {
    (' '..='/').collect()
}

async fn uploaded_body(server: &MockServer) -> Vec<u8> {
    let requests = server.received_requests().await.unwrap();
    let upload = requests.iter().find(|r| r.method.as_str() == "POST");
    upload.unwrap().body.clone()
}

fn contains(body: &[u8], text: &str) -> bool {
    body.windows(text.len())
        .any(|window| window == text.as_bytes())
}

#[tokio::test]
async fn a_large_private_file_is_posted_to_the_upload_url() {
    let server = upload_server("private/files", None).await;
    let client = client(&server);
    let private = client.private_files();
    let url = private.create_upload_url().await.unwrap().data;
    let reply = private.upload_large_file(&url, b"sample").await.unwrap();
    assert_eq!(reply.data.id, "a1");
    let body = uploaded_body(&server).await;
    assert!(contains(&body, "name=\"file\""));
    assert!(contains(&body, "sample"));
}

#[tokio::test]
async fn private_uploads_switch_to_the_upload_url_above_32_mb() {
    let password = special_characters();
    let server = upload_server("private/files", Some(&password)).await;
    let params = PrivateFileUploadParams::new()
        .password(password)
        .retention_period_days(3);
    let client = client(&server);
    let reply = client
        .private_files()
        .upload_file(&vec![0; LARGE], Some(params))
        .await
        .unwrap();
    assert_eq!(reply.data.object_type, "private_analysis");
    let body = uploaded_body(&server).await;
    assert!(body.len() > LARGE);
    assert!(contains(
        &body[LARGE..],
        "name=\"retention_period_days\"\r\n\r\n3"
    ));
}

#[tokio::test]
async fn public_uploads_send_the_password_when_asking_for_the_url() {
    let password = special_characters();
    let server = upload_server("files", Some(&password)).await;
    let client = client(&server);
    let reply = client
        .files()
        .upload_bytes_with_password(vec![0; LARGE], "sample.zip", Some(&password))
        .await
        .unwrap();
    assert_eq!(reply.data.id, "a1");
}
