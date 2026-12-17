use super::matches;
use std::io::Write;

fn paired(source: &[u8]) -> [(u8, Vec<u8>); 2] {
    // Distinct metadata makes accidental use of the dynamic encoder observable.
    let mut gzip = flate2::GzBuilder::new()
        .mtime(42)
        .write(Vec::new(), flate2::Compression::best());
    gzip.write_all(source).unwrap();
    let mut zstd = zstd::stream::write::Encoder::new(Vec::new(), 5).unwrap();
    zstd.include_checksum(true).unwrap();
    zstd.write_all(source).unwrap();
    [(1, gzip.finish().unwrap()), (2, zstd.finish().unwrap())]
}

#[test]
fn verification_requires_one_complete_frame_and_exact_output() {
    let source = b"/* public */\n".repeat(4096);
    for (mode, bytes) in paired(&source) {
        assert!(matches(mode, &source, &bytes).unwrap());
        let mut different = source.clone();
        *different.last_mut().unwrap() = b'x';
        assert!(!matches(mode, &different, &bytes).unwrap_or(false));
        assert!(!matches(mode, &source[..source.len() - 1], &bytes).unwrap_or(false));
        let mut corrupt = bytes.clone();
        *corrupt.last_mut().unwrap() ^= 0x80;
        for invalid in [
            corrupt,
            bytes[..bytes.len() - 1].to_vec(),
            [bytes.as_slice(), b"more"].concat(),
            [bytes.as_slice(), bytes.as_slice()].concat(),
        ] {
            assert!(
                !matches(mode, &source, &invalid).unwrap_or(false),
                "mode {mode}"
            );
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::{Server, delivery::Budget, multiplex};
    use pathward_config::ParsedConfig;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::AtomicBool,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct Assets(PathBuf);

    impl Drop for Assets {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const GZIP: &str = "publish \"/app.js.gz\" \"main.js.gz\"\n";
    const ZSTD: &str = "publish \"/app.js.zst\" \"main.js.zst\"\n";
    const SOURCE: &str = "publish \"/app.js\" \"main.js\"\n";

    impl Assets {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "pathward-precompressed-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
        fn config(&self, rules: &str) -> ParsedConfig {
            ParsedConfig::parse(&format!(
                "site \"example.com\" {{\ntls \"auto\"\nroot \"{}\"\nencode \"gzip,zstd\"\n{rules}}}",
                self.0.display()
            )).unwrap()
        }
        fn server(&self, rules: &str) -> Server {
            Server::new(&self.config(rules).compile().unwrap()).unwrap()
        }
    }

    fn fetch(
        server: &Server,
        method: &str,
        uri: &str,
        encoding: &str,
        extra: &[(&str, &str)],
    ) -> (http_types::Response<()>, Vec<u8>) {
        let mut request = http_types::Request::builder()
            .method(method)
            .uri(format!("https://example.com{uri}"))
            .header("accept-encoding", encoding);
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        let parts = request.body(()).unwrap().into_parts().0;
        let head = multiplex::request_head(server, parts, "example.com", 443).unwrap();
        futures_lite::future::block_on(async {
            let mut response = multiplex::respond(
                server,
                head,
                Vec::new(),
                "example.com",
                443,
                "127.0.0.1".parse().unwrap(),
                &Budget::default(),
                &AtomicBool::new(false),
                false,
            )
            .await
            .unwrap();
            let mut body = Vec::new();
            while let Some(chunk) = response.body.next().await.unwrap() {
                body.extend_from_slice(&chunk);
            }
            (response.head, body)
        })
    }

    #[test]
    fn paired_wire_bytes_headers_ranges_conditions_and_revocation() {
        let assets = Assets::new();
        let source = b"console.log('asset');\n".repeat(4096);
        let [(_, gz), (_, zst)] = paired(&source);
        fs::write(assets.0.join("main.js"), &source).unwrap();
        fs::write(assets.0.join("main.js.gz"), &gz).unwrap();
        fs::write(assets.0.join("main.js.zst"), &zst).unwrap();
        let server = assets.server(&format!("{SOURCE}{GZIP}{ZSTD}"));
        let (raw, identity) = fetch(&server, "GET", "/app.js", "identity", &[]);
        assert_eq!(identity, source);
        let etag = raw.headers()["etag"].to_str().unwrap();
        for (mode, variant) in [("gzip", &gz), ("zstd", &zst)] {
            let (head, body) = fetch(&server, "GET", "/app.js", mode, &[]);
            assert_eq!(head.status(), 200);
            assert_eq!(&body, variant);
            assert_eq!(head.headers()["content-encoding"], mode);
            assert_eq!(
                head.headers()["content-type"],
                raw.headers()["content-type"]
            );
            assert_eq!(head.headers()["content-length"], variant.len().to_string());
            assert_eq!(head.headers()["etag"], etag);
            assert!(etag.starts_with("W/"));
            assert_eq!(head.headers()["vary"], "Accept-Encoding");
            assert!(!head.headers().contains_key("accept-ranges"));
            let (h, b) = fetch(&server, "HEAD", "/app.js", mode, &[]);
            assert!(b.is_empty());
            assert_eq!(h.headers()["content-encoding"], mode);
            assert_eq!(h.headers()["content-length"], variant.len().to_string());
            let (h, b) = fetch(&server, "GET", "/app.js", mode, &[("if-none-match", etag)]);
            assert_eq!(h.status(), 304);
            assert_eq!(h.headers()["vary"], "Accept-Encoding");
            assert!(b.is_empty());
            let (h, b) = fetch(
                &server,
                "GET",
                "/app.js",
                mode,
                &[("range", "bytes=33-67549")],
            );
            assert_eq!(h.status(), 206);
            assert!(!h.headers().contains_key("content-encoding"));
            assert_eq!(b, source[33..67550]);
        }
        let (h, _) = fetch(
            &server,
            "GET",
            "/app.js",
            "gzip, identity;q=0",
            &[("range", "bytes=0-1")],
        );
        assert_eq!(h.status(), 406);
        let (_, b) = fetch(&server, "GET", "/app.js", "gzip, zstd", &[]);
        assert_eq!(b, zst);
        let (_, b) = fetch(&server, "GET", "/app.js?x=1", "gzip", &[]);
        assert_eq!(b, source);
        for extra in [("cache-control", "no-transform"), ("cookie", "id=x")] {
            let (_, b) = fetch(&server, "GET", "/app.js", "gzip", &[extra]);
            assert_eq!(b, source);
        }
        let reload = |rules: &str| {
            server
                .reload(
                    &assets.config(rules).compile().unwrap(),
                    &AtomicBool::new(false),
                )
                .unwrap();
        };
        for rules in [
            SOURCE.to_owned(),
            format!("{SOURCE}{GZIP}deny \"/app.js.gz\"\n"),
            format!("{SOURCE}publish \"/app.js.gz\" \"other.js.gz\"\n"),
        ] {
            reload(&rules);
            let (_, bytes) = fetch(&server, "GET", "/app.js", "gzip", &[]);
            assert_ne!(bytes, gz);
            assert!(matches(1, &source, &bytes).unwrap());
        }
        reload(GZIP);
        assert_eq!(
            fetch(&server, "GET", "/app.js", "gzip", &[]).0.status(),
            404
        );
    }

    #[test]
    fn changed_files_never_supply_stale_or_unchecked_variants() {
        let assets = Assets::new();
        let original = vec![b'a'; 8192];
        let changed = vec![b'b'; 8192];
        let [(_, gz), _] = paired(&original);
        let plain = assets.0.join("main.js");
        let side = assets.0.join("main.js.gz");
        fs::write(&plain, &original).unwrap();
        fs::write(&side, &gz).unwrap();
        let rules = format!("{SOURCE}{GZIP}");
        let server = assets.server(&rules);
        let get = |server: &Server| fetch(server, "GET", "/app.js", "gzip", &[]).1;
        assert_eq!(get(&server), gz);
        fs::write(&plain, &changed).unwrap();
        assert!(matches(1, &changed, &get(&server)).unwrap());
        fs::write(&plain, &original).unwrap();
        let [(_, wrong), _] = paired(&changed);
        fs::write(&side, wrong).unwrap();
        for body in [get(&server), get(&assets.server(&rules))] {
            assert_ne!(body, gz);
            assert!(matches(1, &original, &body).unwrap());
        }
        fs::remove_file(&side).unwrap();
        fs::write(assets.0.join("other.gz"), &gz).unwrap();
        std::os::unix::fs::symlink("other.gz", &side).unwrap();
        assert_ne!(get(&server), gz);
        fs::remove_file(&side).unwrap();
        fs::hard_link(assets.0.join("other.gz"), &side).unwrap();
        assert_ne!(get(&server), gz);
    }
}
