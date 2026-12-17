# HTTP/3 protocol extension

Based on the MIT-licensed [h3 0.0.8](https://crates.io/crates/h3/0.0.8)
archive with SHA-256 `10872b55cfb02a821b69dc7cf8dc6a71d6af25eb9a79662bec4a9d016056b3be`.
The normalized Cargo manifest, README, license and src tree were taken from that
archive. The lockfile of the upstream library is unnecessary for the server.

- `src/ext.rs` adds the exact lowercase WebSocket protocol identifier from
  [RFC 9220](https://www.rfc-editor.org/rfc/rfc9220).
- `src/proto/headers.rs` rejects repeated or late pseudo-headers and requires
  the extended CONNECT method, scheme, path and authority before converting to HTTP parts.
- `src/server/connection.rs` replies to a peer close with the next request
  index after the last accepted one (zero when none ran). The previous
  offset could mark an already processed POST safe to repeat. See the
  [GOAWAY boundary in RFC 9114 §5.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2)
  and the two control-stream tests in `server/src/http3.rs`.

The server and h3-quinn share this single patched crate. Recheck these changes
and both WebSocket integration tests at upgrade time. Remove the patch when
upstream provides these semantics. The dependency audit pins every local file
and also scans the original registry version.
