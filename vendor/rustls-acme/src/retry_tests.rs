//! Loopback-only CA regression tests. All account and TLS keys are ephemeral.
use super::*;
use futures_lite::future::block_on;
use futures_rustls::rustls::{self, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use ring::signature::{ECDSA_P256_SHA256_FIXED, KeyPair as _, UnparsedPublicKey};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
    time::{Duration, Instant},
};

const PROBLEM: &str = r#"{"type":"urn:ietf:params:acme:error:badNonce"}"#;

fn bad_nonce() -> Response<String> {
    Response::builder()
        .status(400)
        .header("Content-Type", "application/problem+json; charset=utf-8")
        .header("Replay-Nonce", "bmV4dA")
        .body(PROBLEM.to_owned())
        .unwrap()
}

#[test]
fn only_a_unique_fresh_nonce_on_an_explicit_rejection_can_resign() {
    let next = |r: &Response<String>| replacement_nonce(r, "Zmlyc3Q", false);
    let valid = bad_nonce();
    assert_eq!(next(&valid).as_deref(), Some("bmV4dA"));
    assert_eq!(replacement_nonce(&valid, "Zmlyc3Q", true), None);
    assert_eq!(replacement_nonce(&valid, "bmV4dA", false), None);
    for status in [200, 202, 403, 429, 503] {
        let mut r = bad_nonce();
        *r.status_mut() = http::StatusCode::from_u16(status).unwrap();
        assert_eq!(next(&r), None);
    }
    for field in ["replay-nonce", "content-type"] {
        let mut r = bad_nonce();
        let value = r.headers_mut().remove(field).unwrap();
        assert_eq!(next(&r), None);
        r.headers_mut().append(field, value.clone());
        r.headers_mut().append(field, value);
        assert_eq!(next(&r), None);
    }
    for (name, value) in [
        ("replay-nonce", ""),
        ("replay-nonce", "bmV4dA=="),
        ("replay-nonce", "not valid"),
        ("replay-nonce", "A"),
        ("content-type", "application/json"),
        ("retry-after", "5"),
        ("retry-after", "unknown"),
    ] {
        let mut r = bad_nonce();
        r.headers_mut().insert(name, value.parse().unwrap());
        assert_eq!(next(&r), None);
    }
    for body in [
        "not JSON",
        r#"{"detail":"urn:ietf:params:acme:error:badNonce"}"#,
        r#"{"type":"urn:ietf:params:acme:error:rateLimited"}"#,
        r#"{"type":"urn:ietf:params:acme:error:badNonce","type":"other"}"#,
        r#"["urn:ietf:params:acme:error:badNonce",null]"#,
    ] {
        let mut r = bad_nonce();
        *r.body_mut() = body.to_owned();
        assert_eq!(next(&r), None);
    }
}

#[test]
fn retry_after_is_a_single_bounded_redacted_http_field() {
    let mut response = Response::builder()
        .status(200)
        .body(r#"{"status":"processing","authorizations":[],"finalize":"https://ca.test/f","retryAfter":"untrusted"}"#.to_owned())
        .unwrap();
    assert!(Order::parse(&response).unwrap().retry_after.is_none());
    for value in ["", &"1".repeat(129)] {
        response
            .headers_mut()
            .insert("retry-after", value.parse().unwrap());
        assert!(RetryAfter::from_response(&response).is_none());
    }
    response
        .headers_mut()
        .insert("retry-after", "120".parse().unwrap());
    let order = Order::parse(&response).unwrap();
    assert_eq!(order.retry_after.unwrap().as_str(), "120");
    *response.status_mut() = http::StatusCode::TOO_MANY_REQUESTS;
    let err = checked(response.clone()).unwrap_err();
    let HttpsRequestError::Non2xxStatus {
        status_code: 429,
        retry_after: Some(hint),
    } = &err
    else {
        panic!("missing deferral");
    };
    assert_eq!(hint.as_str(), "120");
    for message in [format!("{err:?}"), err.to_string()] {
        assert!(!message.contains("120") && !message.contains("untrusted"));
    }
    response
        .headers_mut()
        .append("retry-after", "121".parse().unwrap());
    assert!(RetryAfter::from_response(&response).is_none());
}

#[derive(Clone, Copy, PartialEq)]
enum Reply {
    Recover,
    RejectTwice,
    Defer,
    LostResponse,
}

fn run_account_exchange(reply: Reply) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = Arc::new(
        ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap(),
    );
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    let directory = Directory {
        new_nonce: format!("{base}/nonce"),
        new_account: format!("{base}/account"),
        new_order: format!("{base}/order"),
    };
    let client = Arc::new(ClientConfig::new(&base, Arc::new(tls)).unwrap());
    let account_key = Account::generate_key_pair().unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(ALG, &account_key, &SystemRandom::new()).unwrap();
    let public = pair.public_key().as_ref().to_owned();
    let worker = thread::spawn(move || {
        let attempts = if matches!(reply, Reply::Recover | Reply::RejectTwice) {
            2
        } else {
            1
        };
        let mut original_payload = None;
        for i in 0..=attempts {
            let deadline = Instant::now() + Duration::from_secs(8);
            let socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "expected next ACME request");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("{e}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let conn = ServerConnection::new(server.clone()).unwrap();
            let stream = StreamOwned::new(conn, socket);
            let mut request = BufReader::new(stream);
            let mut line = String::new();
            request.read_line(&mut line).unwrap();
            assert_eq!(
                line,
                if i == 0 {
                    "HEAD /nonce HTTP/1.1\r\n"
                } else {
                    "POST /account HTTP/1.1\r\n"
                }
            );
            let mut size = None;
            loop {
                line.clear();
                assert!(request.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.strip_prefix("Content-Length: ") {
                    size = Some(value.trim().parse::<usize>().unwrap());
                }
            }
            let mut body = vec![0; size.unwrap()];
            request.read_exact(&mut body).unwrap();
            let response = if i == 0 {
                assert!(body.is_empty());
                "HTTP/1.1 200 OK\r\nReplay-Nonce: Zmlyc3Q\r\nContent-Length: 0\r\n\r\n".to_owned()
            } else {
                let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let protected = jws["protected"].as_str().unwrap();
                let payload = jws["payload"].as_str().unwrap();
                let signature = BASE64_URL_SAFE_NO_PAD
                    .decode(jws["signature"].as_str().unwrap())
                    .unwrap();
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public)
                    .verify(format!("{protected}.{payload}").as_bytes(), &signature)
                    .unwrap();
                let headers: serde_json::Value =
                    serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(protected).unwrap())
                        .unwrap();
                assert_eq!(headers["url"], format!("{base}/account"));
                assert_eq!(headers["nonce"], if i == 1 { "Zmlyc3Q" } else { "bmV4dA" });
                assert_eq!(
                    original_payload.get_or_insert_with(|| payload.to_owned()),
                    payload
                );
                if reply == Reply::LostResponse {
                    return;
                }
                if i == 2 && reply == Reply::Recover {
                    format!(
                        "HTTP/1.1 201 Created\r\nLocation: {base}/account/1\r\nContent-Length: 2\r\n\r\n{{}}"
                    )
                } else {
                    let nonce = if i == 1 { "bmV4dA" } else { "dGhpcmQ" };
                    let hint = if reply == Reply::Defer {
                        "Retry-After: 120\r\n"
                    } else {
                        ""
                    };
                    format!(
                        "HTTP/1.1 400 Bad Request\r\nReplay-Nonce: {nonce}\r\nContent-Type: application/problem+json\r\n{hint}Content-Length: {}\r\n\r\n{PROBLEM}",
                        PROBLEM.len()
                    )
                }
            };
            request.get_mut().write_all(response.as_bytes()).unwrap();
            request.get_mut().flush().unwrap();
        }
    });
    let result = block_on(Account::create_with_keypair(
        &client,
        directory,
        &[] as &[String],
        &account_key,
    ));
    worker.join().unwrap();
    match reply {
        Reply::Recover => assert!(result.unwrap().kid.ends_with("/account/1")),
        Reply::LostResponse => assert!(matches!(
            result,
            Err(AcmeError::HttpRequest(HttpsRequestError::Transport {
                phase: "response",
                ..
            }))
        )),
        _ => {
            let Err(AcmeError::HttpRequest(HttpsRequestError::Non2xxStatus {
                status_code: 400,
                retry_after,
            })) = result
            else {
                panic!("expected an explicit terminal rejection");
            };
            assert_eq!(
                retry_after.as_ref().map(RetryAfter::as_str),
                (reply == Reply::Defer).then_some("120")
            );
        }
    }
}

#[test]
fn verified_tls_re_signs_once_and_keeps_the_original_account_and_payload() {
    for reply in [
        Reply::Recover,
        Reply::RejectTwice,
        Reply::Defer,
        Reply::LostResponse,
    ] {
        run_account_exchange(reply);
    }
}
