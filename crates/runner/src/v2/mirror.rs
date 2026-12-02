//! The runner's signed reads of the Core's repo copies (P3-02): what `workspace::relay` calls to
//! reach `/api/v1/mirrors/{repo}/…`, signed with this runner's own key like a lease redeem. The
//! Core answers only while this device holds a lease for the repo.
//!
//! One Core session serves every call: a session's clones make two calls a repo, and a
//! handshake per call ran past the Core's 30 handshakes a minute on a 22-repo project
//! (2026-12-02). A refused session (401) is replaced once and the call sent again.

use std::sync::{Arc, Mutex};

use super::client::{Client, Signer};
use super::key::{Enrolment, Key};
use crate::workspace::relay::{Call, Reply, Upstream};

pub fn http_upstream(
    client: Arc<Client>,
    key: Arc<Key>,
    enrolment: Arc<Mutex<Enrolment>>,
) -> Upstream {
    let held: Arc<Mutex<Option<String>>> = Arc::default();
    Arc::new(move |call: Call| {
        let (client, key, enrolment, held) = (
            Arc::clone(&client),
            Arc::clone(&key),
            Arc::clone(&enrolment),
            Arc::clone(&held),
        );
        Box::pin(async move {
            let (device, core_fp) = {
                let e = enrolment.lock().unwrap();
                (e.device_id.clone(), e.core_fp.clone())
            };
            let signer = Signer {
                key: &key,
                device: &device,
                core_fp: &core_fp,
            };
            let why = |e: super::client::LinkError| format!("reading a repo copy: {e}");
            let send = |session: String, body: Vec<u8>| {
                let client = Arc::clone(&client);
                let (path, query, headers) = (&call.path, &call.query, &call.headers);
                async move {
                    client
                        .raw(signer, &session, call.method, (path, query), headers, body)
                        .await
                }
            };
            let cached = held.lock().unwrap().clone();
            let first = match cached {
                Some(s) => Some(send(s, call.body.clone()).await.map_err(why)?),
                None => None,
            };
            let mut res = match first {
                Some(r) if r.status() != reqwest::StatusCode::UNAUTHORIZED => r,
                _ => {
                    let session = client.session(signer).await.map_err(why)?;
                    *held.lock().unwrap() = Some(session.clone());
                    send(session, call.body).await.map_err(why)?
                }
            };
            let status = res.status().as_u16();
            let content_type = res
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_owned();
            let (tx, body) = tokio::sync::mpsc::channel(8);
            tokio::spawn(async move {
                loop {
                    match res.chunk().await {
                        Ok(Some(c)) => {
                            if tx.send(Ok(c.to_vec())).await.is_err() {
                                return;
                            }
                        }
                        Ok(None) => return,
                        Err(e) => {
                            let _ = tx.send(Err(e.to_string())).await;
                            return;
                        }
                    }
                }
            });
            Ok(Reply {
                status,
                content_type,
                body,
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A fake Core: counts challenges; a mirror call is 200 unless `expire` is set, then 401
    /// once (a session the Core no longer knows).
    async fn core() -> (String, Arc<AtomicU32>, Arc<AtomicBool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (challenges, expire) = (
            Arc::new(AtomicU32::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        let (c, e) = (Arc::clone(&challenges), Arc::clone(&expire));
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0; 16 * 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (status, body) = if head.starts_with("POST /handshake/challenge ") {
                    c.fetch_add(1, Ordering::SeqCst);
                    (200, r#"{"challenge":"c"}"#)
                } else if head.starts_with("POST /handshake/session ") {
                    (200, r#"{"session_id":"s"}"#)
                } else if e.swap(false, Ordering::SeqCst) {
                    (401, r#"{"code":"auth_failed"}"#)
                } else {
                    (200, "pack")
                };
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/x-git\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(reply.as_bytes()).await;
            }
        });
        (url, challenges, expire)
    }

    fn call() -> Call {
        Call {
            method: "GET",
            path: "/api/v1/mirrors/1/info/refs".to_owned(),
            query: "service=git-upload-pack".to_owned(),
            headers: vec![],
            body: vec![],
        }
    }

    /// 2026-12-02: a 22-repo clone made 44 handshakes and the Core's 30 a minute refused one.
    #[tokio::test]
    async fn one_session_serves_every_call_and_a_refused_one_is_replaced() {
        let (url, challenges, expire) = core().await;
        let enrolment = Enrolment {
            url: url.clone(),
            device_id: "d_5v0v4qa7a8h2tb3219mtz5znvv".to_owned(),
            core_fp: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            rotation_seq: 0,
            next_fp: None,
        };
        let up = http_upstream(
            Arc::new(Client::new(&url, None).unwrap()),
            Arc::new(super::super::tests::new_key()),
            Arc::new(Mutex::new(enrolment)),
        );
        for _ in 0..40 {
            assert_eq!(up(call()).await.unwrap().status, 200);
        }
        assert_eq!(challenges.load(Ordering::SeqCst), 1);
        expire.store(true, Ordering::SeqCst);
        assert_eq!(up(call()).await.unwrap().status, 200);
        assert_eq!(challenges.load(Ordering::SeqCst), 2);
    }
}
