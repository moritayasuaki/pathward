//! Optional precompressed representations for explicitly published files.
//! Only offline snapshot preparation decodes local assets. At request time
//! both files must pass the serving opener and match the verified SHA-256 pair.
use crate::{files::DocumentRoot, http::Request, runtime::Site};
use pathward::{routing::Route, rules::Publication, serving::authorize};
use ring::digest::{Digest, SHA256, digest};
use std::io::{self, Read};

#[cfg(test)]
#[path = "precompressed_tests.rs"]
mod tests;

const LIMIT: usize = 128;
const VERIFY_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Default)]
pub struct Variants(Vec<Variant>);

struct Variant {
    url: Vec<u8>,
    target: String,
    mode: u8,
    source_hash: Digest,
    encoded_hash: Digest,
}

// No decoder can grow an output buffer. Compare in bounded chunks and read
// through the checksum and EOF. Reject concatenated streams and trailing data.
fn equal(stream: &mut impl Read, original: &[u8]) -> io::Result<bool> {
    let mut block = [0u8; 16384];
    for expected in original.chunks(block.len()) {
        stream.read_exact(&mut block[..expected.len()])?;
        if &block[..expected.len()] != expected {
            return Ok(false);
        }
    }
    Ok(stream.read(&mut block[..1])? == 0)
}

fn matches(mode: u8, original: &[u8], encoded: &[u8]) -> io::Result<bool> {
    match mode {
        1 => {
            let mut decoder = flate2::bufread::GzDecoder::new(encoded);
            Ok(equal(&mut decoder, original)? && decoder.into_inner().is_empty())
        }
        2 => {
            let mut decoder = zstd::stream::read::Decoder::with_buffer(encoded)?.single_frame();
            decoder.window_log_max(23)?;
            Ok(equal(&mut decoder, original)? && decoder.into_inner().is_empty())
        }
        _ => Ok(false),
    }
}

fn read_exact(mut file: crate::files::OpenedFile) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; file.length as usize];
    file.file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn verify(
    site: &Site,
    rules: &[Publication<'_>],
    side: &Publication<'_>,
    suffix: &[u8],
    mode: u8,
    left: &mut u64,
) -> Option<Variant> {
    let host = site.host.as_bytes();
    let root = site.root.as_ref()?;
    let url = side.path.strip_suffix(suffix)?;
    let original = side.target.strip_suffix(suffix)?;
    if site.route(url) != Route::Static
        || site.route(side.path) != Route::Static
        || authorize(b"GET", host, host, url, rules)?.target != original
        || authorize(b"GET", host, host, side.path, rules)?.target != side.target
    {
        return None;
    }
    let target = std::str::from_utf8(side.target).ok()?;
    let source = root.open_file(std::str::from_utf8(original).ok()?).ok()?;
    if !(1024..=4_194_304).contains(&source.length) || source.length > *left {
        return None;
    }
    let sidecar = root.open_file(target).ok()?;
    if sidecar.length + 32 >= source.length {
        return None;
    }
    *left -= source.length;
    let original = read_exact(source).ok()?;
    let encoded = read_exact(sidecar).ok()?;
    matches(mode, &original, &encoded).ok()?.then(|| Variant {
        url: url.to_owned(),
        target: target.to_owned(),
        mode,
        source_hash: digest(&SHA256, &original),
        encoded_hash: digest(&SHA256, &encoded),
    })
}

pub fn prepare(sites: &mut [Site]) {
    let mut slots = LIMIT;
    let mut left = VERIFY_BYTES;
    for site in sites.iter_mut().filter(|s| s.encoding != 0) {
        let rules = site.publications();
        let mut variants = Vec::new();
        for side in &rules {
            if slots == 0 || left < 1024 {
                break;
            }
            let (mode, suffix) = if site.encoding & 1 != 0 && side.path.ends_with(b".gz") {
                (1, b".gz".as_slice())
            } else if site.encoding & 2 != 0 && side.path.ends_with(b".zst") {
                (2, b".zst".as_slice())
            } else {
                continue;
            };
            slots -= 1;
            if let Some(checked) = verify(site, &rules, side, suffix, mode, &mut left) {
                variants.push(checked);
            }
        }
        site.precompressed = Variants(variants);
    }
}

pub struct Candidate {
    target: String,
    source_hash: Digest,
    encoded_hash: Digest,
    original: bool,
    sidecar: bool,
    negotiated: bool,
    ranged: bool,
}

pub fn candidate(
    site: &Site,
    req: &Request<'_>,
    rules: &[Publication<'_>],
    original_target: &[u8],
    selected: u8,
) -> Option<Candidate> {
    let v = site
        .precompressed
        .0
        .iter()
        .find(|v| v.url == req.target && v.mode == selected)?;
    let suffix = match selected {
        1 => ".gz",
        2 => ".zst",
        _ => return None,
    };
    let mut side_url = v.url.clone();
    side_url.extend_from_slice(suffix.as_bytes());
    let granted = |url: &[u8], target: &[u8]| {
        site.route(url) == Route::Static
            && authorize(
                req.method,
                req.host.as_bytes(),
                site.host.as_bytes(),
                url,
                rules,
            )
            .is_some_and(|g| g.target == target)
    };
    let original = v.target.as_bytes().strip_suffix(suffix.as_bytes()) == Some(original_target)
        && granted(req.target, original_target);
    let sidecar = granted(&side_url, v.target.as_bytes());
    let ranged = req
        .headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("range"));
    let negotiated = site.encoding & selected != 0 && v.mode == selected;
    if !original || !sidecar || ranged || !negotiated {
        return None;
    }
    Some(Candidate {
        target: v.target.clone(),
        source_hash: v.source_hash,
        encoded_hash: v.encoded_hash,
        original,
        sidecar,
        negotiated,
        ranged,
    })
}

impl Candidate {
    pub fn load(self, root: &DocumentRoot, input: &[u8]) -> Option<Vec<u8>> {
        let file = root.open_file(&self.target).ok()?;
        if file.length + 32 >= input.len() as u64 {
            return None;
        }
        let bytes = read_exact(file).ok()?;
        // The stored source digest came from exact bounded decompression
        // equality. A replacement of either side invalidates the pair.
        let same_content = digest(&SHA256, input).as_ref() == self.source_hash.as_ref();
        let unchanged = digest(&SHA256, &bytes).as_ref() == self.encoded_hash.as_ref();
        pathward::response::precompressed_allowed(
            self.original,
            self.sidecar,
            same_content,
            unchanged,
            self.negotiated,
            self.ranged,
        )
        .then_some(bytes)
    }
}
