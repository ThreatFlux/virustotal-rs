//! Files over 32 MB go to a one-time upload URL.

use super::client;
use serde_json::json;
use virustotal_rs::private_files::PrivateFileUploadParams;
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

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

#[tokio::test]
async fn an_upload_never_goes_to_another_service() {
    let elsewhere = MockServer::start().await;
    let server = MockServer::start().await;
    let other = format!("{}/steal", elsewhere.uri());
    let client = client(&server);
    let private = client.private_files();
    let direct = private.upload_large_file(&other, b"sample").await;
    assert!(direct.is_err());
    // A 302 or 303 would turn into a GET that carries the API key.
    for status in [302, 303, 307, 308] {
        let endpoint = format!("/_ah/upload/{status}");
        Mock::given(method("POST"))
            .and(path(endpoint.as_str()))
            .respond_with(ResponseTemplate::new(status).insert_header("location", other.as_str()))
            .expect(1)
            .mount(&server)
            .await;
        let url = format!("{}{endpoint}", server.uri());
        let redirected = private.upload_large_file(&url, b"sample").await;
        assert!(redirected.is_err(), "{status}");
    }
    assert!(elsewhere.received_requests().await.unwrap().is_empty());
}

/// Answer both upload URL lookups with a redirect to `location`.
async fn redirect_lookups(server: &MockServer, status: u16, location: &str) {
    for resource in ["files", "private/files"] {
        Mock::given(method("GET"))
            .and(path(format!("/api/v3/{resource}/upload_url")))
            .respond_with(ResponseTemplate::new(status).insert_header("location", location))
            .expect(1)
            .mount(server)
            .await;
    }
}

#[tokio::test]
async fn an_upload_url_lookup_never_goes_to_another_service() {
    let elsewhere = MockServer::start().await;
    let other = format!("{}/steal", elsewhere.uri());
    let password = special_characters();
    for status in [301, 302, 303, 307, 308] {
        let server = MockServer::start().await;
        redirect_lookups(&server, status, &other).await;
        let client = client(&server);
        let (files, private) = (client.files(), client.private_files());
        let public = files.get_upload_url_with_password(Some(&password)).await;
        assert!(public.is_err(), "{status}");
        let private = private.create_upload_url_with_password(Some(&password));
        assert!(private.await.is_err(), "{status}");
    }
    assert!(elsewhere.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn an_upload_url_lookup_sends_no_referrer() {
    let server = MockServer::start().await;
    redirect_lookups(&server, 302, "/moved").await;
    Mock::given(method("GET"))
        .and(path("/moved"))
        .and(|request: &Request| !request.headers.contains_key("referer"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": "https://up"})))
        .expect(2)
        .mount(&server)
        .await;
    let client = client(&server);
    let password = special_characters();
    let files = client.files();
    let public = files.get_upload_url_with_password(Some(&password)).await;
    assert_eq!(public.unwrap(), "https://up");
    let private = client.private_files();
    let private = private.create_upload_url_with_password(Some(&password));
    assert_eq!(private.await.unwrap().data, "https://up");
}

#[tokio::test]
async fn a_failed_upload_does_not_show_the_password() {
    let server = MockServer::start().await;
    let late = ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(30));
    Mock::given(method("GET"))
        .respond_with(late)
        .mount(&server)
        .await;
    let client = client(&server);
    let client = client.with_timeout(std::time::Duration::from_millis(50));
    let client = client.unwrap();
    let word = "archive-secret".repeat(2);
    let password = format!("{word}&{}", special_characters());
    let private = client.private_files();
    let error = private.create_upload_url_with_password(Some(&password));
    let error = error.await.unwrap_err();
    assert!(matches!(error, virustotal_rs::Error::Http(_)), "{error:?}");
    for shown in [error.to_string(), format!("{error:?}")] {
        assert!(
            !shown.contains(&word) && !shown.contains("upload_url"),
            "{shown}"
        );
    }
}
