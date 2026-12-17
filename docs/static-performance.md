# Static file delivery

## Publish precompressed assets

Build gzip or zstd files alongside the original during publication. Enable the
encoding and publish each compressed file explicitly.

```kdl
site "example.com" {
    tls "auto"
    root "/srv/releases/example"
    encode "gzip,zstd"
    publish "/app.js" "assets/main.js"
    publish "/app.js.gz" "assets/main.js.gz"
    publish "/app.js.zst" "assets/main.js.zst"
}
```

Each suffix must match on both the URL and the file path. The compressed URLs
are themselves public. Include them in any explicit deployment manifest.
PathWard never scans directories or opens guessed filenames. A denied or
unpublished URL cannot supply a representation.

During startup or reload, PathWard uses the confined opener on both files.
It compares the decoded bytes with the original in 16 KiB chunks. A pair
qualifies only if it has exactly one complete frame, no trailing bytes, and
saves more than 32 bytes. The zstd decoder permits an 8 MiB window. Each
snapshot checks up to 128 candidate pairs in configuration order and reads
up to 32 MiB of original content for comparison. A failed or skipped match
leaves ordinary compression available. The regular publication preflight
still checks every listed file.

The snapshot records SHA-256 digests. At request time a file worker checks
the newly opened bytes against both digests before using the prepared
representation. This trades two bounded file reads and hashing for avoiding
repeated compression. The checks reject a change to either file. If a
representation is unavailable, the worker can compress the original.
Normal [encoding negotiation](modern-http.md#http-compression) still applies,
including the 1 KiB–4 MiB input range, privacy restrictions, a 16 MiB logical
workspace and a 406 response when no acceptable representation is available.

The original supplies the media type, weak validator and cache policy.
A successful compressed GET and HEAD share Content-Encoding and the encoded
Content-Length. HEAD has no body. Responses vary on Accept-Encoding. Range
requests use original bytes. Keep each release immutable and publish changes
by replacing the snapshot.

## File workers

Two process-wide threads share a queue of 256 jobs. In a Linux VM the
HTTP/3 soak with renewal, monitoring and publication reached 30 threads
before file work and 34 with the original four file workers. Two workers
keep the same queue depth while targeting the existing 32-thread limit.
The smaller pool can reduce parallelism on slow disks.

Workers open files, sample metadata, seek, read and compress. Only an
authorized target and a pinned root reach the file opener. The connection
owner retains responsibility for network writes. HTTP/1 delivery polls
readiness and HTTP/2 and HTTP/3 requests yield while waiting.

A streaming reader holds at most one 64 KiB block plus one 64 KiB read ahead.
It returns at most 16 KiB per transfer. Delivery credit covers both blocks and
one transfer chunk, reduced for shorter files. Queued jobs check cancellation
and their deadline before starting. A kernel call already in progress can
outlive the request. The job retains its storage credit until completion and
cannot write to a client. Saturation before response commitment returns 503.
A failure after sending headers ends the transfer. A hung filesystem can
still exhaust both file workers.

## Verification boundary

The extracted Rust gate `response::precompressed_allowed` requires both
grants, verified content, unchanged compressed bytes, successful negotiation
and no range. The file opener, hashing, codecs, worker scheduling, cancellation
and actual response framing remain adapter responsibilities. The server
library tests under `file_work` and `precompressed` exercise worker isolation,
partial delivery, cancellation and frame checks. On Linux they also check
the served bytes, headers, replacement handling and reload behavior.
