use super::*;
use crate::ApiTier;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header, method, path, query_param},
};

fn api(server: &MockServer) -> GtiClient {
    Client::new("fixture".into(), ApiTier::Premium)
        .unwrap()
        .with_base_url(&server.uri())
        .unwrap()
        .gti("test/1")
        .unwrap()
}
#[tokio::test]
async fn collection_search_and_batch_preserve_cursor_and_auth() {
    let server = MockServer::start().await;
    let api = api(&server);
    Mock::given(method("GET")).and(path("/intelligence/search")).and(header("x-tool","test/1"))
        .and(header("x-apikey","fixture")).and(query_param("query","collection_type:report"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"data":[{"id":"report-x","type":"collection","attributes":{"collection_type":"report","last_modification_date":42}}],"meta":{"cursor":"a+&b"}}))).expect(1).mount(&server).await;
    let page = api.search("collection_type:report", None).await.unwrap();
    assert_eq!(page.data[0].attributes.last_modification_date, 42);
    Mock::given(path("/collections/report-x/ip_addresses/download/batch"))
        .and(query_param("cursor", "a+&b"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"data":[]})))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        api.batch("report-x", IocKind::Ip, None, page.meta.cursor.as_deref())
            .await
            .unwrap()
            .data
            .is_empty()
    );
    assert!(api.collection("../other").await.is_err());
}

#[tokio::test]
async fn package_is_read_incrementally_and_corruption_is_not_eof() {
    let server = MockServer::start().await;
    let api = api(&server);
    let mut writer = async_compression::tokio::write::BzEncoder::new(Vec::new());
    let row=br#"{"type":"domain","id":"example.org","attributes":{"last_modification_date":1},"relationships":{"reports":{"data":[{"id":"r1"}]}}}"#;
    for _ in 0..2 {
        writer.write_all(row).await.unwrap();
        writer.write_all(b"\n").await.unwrap();
    }
    writer.shutdown().await.unwrap();
    let mut bytes = writer.into_inner();
    for (hour, valid) in [("2026032712", true), ("2026032713", false)] {
        if !valid {
            bytes.truncate(bytes.len() / 2);
        }
        Mock::given(path(format!("/collections/sync/ioc-deltas/{hour}")))
            .and(query_param("ioc_type", "domain"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.clone()))
            .mount(&server)
            .await;
        let mut stream = api.deltas(hour, IocKind::Domain).await.unwrap();
        if valid {
            for _ in 0..2 {
                assert_eq!(
                    stream
                        .next_indicator()
                        .await
                        .unwrap()
                        .unwrap()
                        .relationships["reports"]
                        .data[0]
                        .id,
                    "r1"
                );
            }
            assert!(stream.next_indicator().await.unwrap().is_none());
        } else {
            assert!(stream.next_indicator().await.is_err());
        }
    }
}

#[tokio::test]
async fn status_errors_are_typed_and_do_not_echo_bodies() {
    let server = MockServer::start().await;
    Mock::given(path("/collections"))
        .respond_with(ResponseTemplate::new(403).set_body_string("sensitive"))
        .mount(&server)
        .await;
    assert!(matches!(
        api(&server)
            .collections("collection_type:report", None)
            .await,
        Err(Error::Forbidden)
    ));
    assert!(
        api(&server)
            .deltas("2026032799", IocKind::Ip)
            .await
            .is_err()
    );
}

#[test]
fn url_delta_supports_singular_plural_and_null_relationships() {
    let row: Indicator = serde_json::from_value(serde_json::json!({
        "id":"url-id", "type":"url",
        "attributes":{"last_modification_date":42, "url":"https://example.org"},
        "relationships":{
            "last_serving_ip_address":{"data":{"type":"ip_address","id":"192.0.2.1"}},
            "reports":{"data":[{"id":"r1"},{"id":"r2"}]},
            "last_serving_certificate":{"data":null}
        }
    }))
    .unwrap();
    assert_eq!(
        row.relationships["last_serving_ip_address"].data[0].id,
        "192.0.2.1"
    );
    assert_eq!(row.relationships["reports"].data.len(), 2);
    assert!(
        row.relationships["last_serving_certificate"]
            .data
            .is_empty()
    );
}

#[tokio::test]
async fn batch_limit_preserves_filter_and_opaque_cursor() {
    let server = MockServer::start().await;
    let api = api(&server);
    Mock::given(path("/collections/report-x/files/download/batch"))
        .and(query_param("limit", "100"))
        .and(query_param("filter_query", "type:peexe AND positives:5+"))
        .and(query_param("cursor", "next+/=&"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "data":[], "meta":{"cursor":"another+/=&"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let page = api
        .batch_with_limit(
            "report-x",
            IocKind::File,
            Some("type:peexe AND positives:5+"),
            Some("next+/=&"),
            Some(100),
        )
        .await
        .unwrap();
    assert_eq!(page.meta.cursor.as_deref(), Some("another+/=&"));
    let before = server.received_requests().await.unwrap().len();
    assert!(matches!(
        api.batch_with_limit("report-x", IocKind::File, None, None, Some(0))
            .await,
        Err(Error::BadRequest(_))
    ));
    assert_eq!(server.received_requests().await.unwrap().len(), before);
}

#[tokio::test]
async fn delta_download_allows_consumer_pauses_but_bounds_stalled_reads() {
    let server = MockServer::start().await;
    let timeout = Duration::from_millis(500);
    let api = Client::new("fixture".into(), ApiTier::Premium)
        .unwrap()
        .with_timeout(timeout)
        .unwrap()
        .with_base_url(&server.uri())
        .unwrap()
        .gti("test/1")
        .unwrap();
    let mut writer = async_compression::tokio::write::BzEncoder::new(Vec::new());
    writer
        .write_all(
            br#"{"id":"example.org","type":"domain","attributes":{"last_modification_date":1}}"#,
        )
        .await
        .unwrap();
    writer.shutdown().await.unwrap();
    Mock::given(path("/collections/sync/ioc-deltas/2026032712"))
        .and(header("x-apikey", "fixture"))
        .and(header("x-tool", "test/1"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(writer.into_inner()))
        .expect(1)
        .mount(&server)
        .await;
    let mut stream = api.deltas("2026032712", IocKind::Domain).await.unwrap();
    tokio::time::sleep(timeout * 2).await;
    assert_eq!(
        stream.next_indicator().await.unwrap().unwrap().id,
        "example.org"
    );
    assert!(stream.next_indicator().await.unwrap().is_none());

    Mock::given(path("/collections/sync/ioc-deltas/2026032713"))
        .respond_with(ResponseTemplate::new(200).set_delay(timeout * 3))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        matches!(api.deltas("2026032713", IocKind::Domain).await, Err(Error::Http(error)) if error.is_timeout())
    );
}
