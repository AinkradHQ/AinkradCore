//! A person's Claude profile (API 116): the upload is vetted, stored once per user and audited, and only the
//! runner of one of that user's sessions can download it.

use std::io::Write;

use axum::http::{Method, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};

use super::*;

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// A `.tar.gz` of `(path, kind, data)`; the path is written raw, so `..` and absolute paths can be built.
fn bundle(entries: &[(&str, u8, &str)]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (path, kind, data) in entries {
        let mut h = tar::Header::new_old();
        h.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
        h.set_entry_type(tar::EntryType::new(*kind));
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        tar.extend_from_slice(h.as_bytes());
        tar.extend_from_slice(data.as_bytes());
        tar.resize(tar.len().div_ceil(512) * 512, 0);
    }
    tar.resize(tar.len() + 1024, 0);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar).unwrap();
    gz.finish().unwrap()
}

fn good() -> Vec<u8> {
    bundle(&[
        ("CLAUDE.md", b'0', "be brief"),
        ("skills/", b'5', ""),
        ("skills/x/SKILL.md", b'0', "skill"),
        ("agents/a.md", b'0', "agent"),
    ])
}

async fn put(fx: &Fx, data: &str) -> (StatusCode, Value) {
    let body = json!({ "data": data });
    send(
        &fx.app,
        req(
            Method::PUT,
            "/api/v1/claude-profile",
            Some(&fx.dev),
            Some(body),
        ),
    )
    .await
}

async fn get(fx: &Fx, dev: &TestDevice, uri: &str) -> (StatusCode, Value) {
    send(&fx.app, req(Method::GET, uri, Some(dev), None)).await
}

#[tokio::test]
async fn a_good_profile_is_stored_once_audited_and_readable() {
    let fx = fx().await;
    assert_eq!(
        get(&fx, &fx.dev, "/api/v1/claude-profile").await.0,
        StatusCode::NOT_FOUND
    );
    let bytes = good();
    let (status, first) = put(&fx, &b64(&bytes)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["bytes"], bytes.len());
    assert_eq!(
        first["sha256"],
        crate::store::claude_profiles::sha256_hex(&bytes)
    );
    let (_, read) = get(&fx, &fx.dev, "/api/v1/claude-profile").await;
    assert_eq!(read, first);
    // The same bytes later write nothing: same time, one audit row.
    fx.clock.advance(60);
    let (_, again) = put(&fx, &b64(&bytes)).await;
    assert_eq!(again["updated_at"], first["updated_at"]);
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'claude_profile.updated'",
    )
    .fetch_one(&fx.app.pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);
}

#[tokio::test]
async fn a_profile_outside_the_allowed_shape_is_refused() {
    let fx = fx().await;
    async fn refused(fx: &Fx, what: Vec<u8>) -> (StatusCode, String) {
        let (status, body) = put(fx, &b64(&what)).await;
        (status, body["code"].as_str().unwrap_or("").to_owned())
    }
    let bad = (StatusCode::BAD_REQUEST, "bad_profile".to_owned());
    for entries in [
        vec![("skills/../x", b'0', "x")],
        vec![("../x", b'0', "x")],
        vec![("/etc/x.md", b'0', "x")],
        vec![("settings.json", b'0', "{}")],
        vec![("skills/a", b'2', "")],
        vec![("hooks/h.md", b'0', "x")],
        vec![("notes.txt", b'0', "x")],
        vec![("plugins/", b'5', "")],
    ] {
        assert_eq!(refused(&fx, bundle(&entries)).await, bad, "{entries:?}");
    }
    assert_eq!(refused(&fx, b"not a tarball".to_vec()).await, bad);
    let (status, body) = put(&fx, "not base64!").await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_request"))
    );
    assert!(get(&fx, &fx.dev, "/api/v1/claude-profile").await.0 == StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_profile_over_8_mib_is_too_large() {
    let fx = fx().await;
    for len in [8 * 1024 * 1024 + 1, 9 * 1024 * 1024] {
        let (status, body) = put(&fx, &b64(&vec![0u8; len])).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::PAYLOAD_TOO_LARGE, Some("profile_too_large"))
        );
    }
}

#[tokio::test]
async fn only_the_runner_of_a_session_of_that_user_downloads_it() {
    let fx = fx().await;
    let bytes = good();
    let (_, meta) = put(&fx, &b64(&bytes)).await;
    let uri = format!(
        "/api/v1/runner/claude-profiles/{}",
        meta["sha256"].as_str().unwrap()
    );
    let vm = super::secrets::runner(&fx, "vm").await;
    let other = super::secrets::runner(&fx, "other").await;
    // No session yet: 404 for everyone.
    assert_eq!(get(&fx, &vm, &uri).await.0, StatusCode::NOT_FOUND);
    let s = super::folder::session(&fx, &vm.id).await;
    let (status, body) = get(&fx, &vm, &uri).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"], b64(&bytes));
    assert_eq!(get(&fx, &other, &uri).await.0, StatusCode::NOT_FOUND);
    // A person's device is not a runner.
    assert_eq!(get(&fx, &fx.dev, &uri).await.0, StatusCode::NOT_FOUND);
    let none = format!("/api/v1/runner/claude-profiles/{}", "0".repeat(64));
    assert_eq!(get(&fx, &vm, &none).await.0, StatusCode::NOT_FOUND);
    // Once the session is over, so is the runner's right to it.
    sqlx::query("UPDATE core_agent_sessions SET state = 'ended' WHERE id = ?")
        .bind(&s.id)
        .execute(&fx.app.pool)
        .await
        .unwrap();
    assert_eq!(get(&fx, &vm, &uri).await.0, StatusCode::NOT_FOUND);
}
