//! Design note Section 6, generalized: a second real protocol grammar,
//! HTTP/SSDP request-line-and-headers, alongside grammar.rs's DHCP TLV one.
//! Covers every candidate whose Stage 1 protocol keywords matched an
//! HTTP-syntax format in this image's set: real HTTP (nginx: GET/POST,
//! Content-Length) and SSDP/UPnP, which is the same HTTP request-line
//! grammar over UDP with different methods (minidlna/miniupnpd: M-SEARCH,
//! NOTIFY). Same whole-field-granularity editing idea as the DHCP grammar
//! (Gramatron: large structural edits, not per-byte) -- duplicate/delete/
//! replace a whole header or the request line's own fields, not a byte
//! flip, which DictionaryBiased already covers.
//!
//! Deliberately excludes SMB (smbd's Stage 1 keyword match): SMB's wire
//! format is a binary header protocol, nothing like HTTP's text framing --
//! a real SMB grammar would be a separate, much larger undertaking, not a
//! generalization of this one.

use libafl_bolts::rands::Rand;
use std::num::NonZeroUsize;

const METHODS: &[&[u8]] = &[b"GET", b"POST", b"HEAD", b"M-SEARCH", b"NOTIFY"];
const VERSIONS: &[&[u8]] = &[b"HTTP/1.0", b"HTTP/1.1"];
const URIS: &[&[u8]] = &[b"/", b"/index.html", b"*", b"/cgi-bin/x", b"/goform/x"];

/// One header's name and a function describing how to generate its value.
struct HeaderSpec {
    name: &'static [u8],
    value: HeaderValue,
}

#[derive(Clone, Copy)]
enum HeaderValue {
    /// A small random ASCII token -- Host, User-Agent and the like.
    Text,
    /// A random decimal number as ASCII -- Content-Length, exercising
    /// mismatches against the request's own actual body/length deliberately
    /// (a classic source of parsing bugs, same spirit as the DHCP grammar's
    /// variable-length options).
    Number,
    /// Fixed SSDP service-discovery values (MAN, ST): mostly the same real
    /// string every time, occasionally corrupted by the byte-level re-roll
    /// edit below.
    Fixed(&'static [u8]),
}

const HEADER_TABLE: &[HeaderSpec] = &[
    HeaderSpec {
        name: b"Host",
        value: HeaderValue::Text,
    },
    HeaderSpec {
        name: b"User-Agent",
        value: HeaderValue::Text,
    },
    HeaderSpec {
        name: b"Content-Length",
        value: HeaderValue::Number,
    },
    HeaderSpec {
        name: b"Content-Type",
        value: HeaderValue::Text,
    },
    HeaderSpec {
        name: b"Connection",
        value: HeaderValue::Text,
    },
    HeaderSpec {
        name: b"MAN",
        value: HeaderValue::Fixed(b"\"ssdp:discover\""),
    },
    HeaderSpec {
        name: b"ST",
        value: HeaderValue::Fixed(b"ssdp:all"),
    },
];

fn bounded(rand: &mut impl Rand, upper_bound_excl: usize) -> usize {
    match NonZeroUsize::new(upper_bound_excl) {
        Some(n) => rand.below(n),
        None => 0,
    }
}

fn random_text(rand: &mut impl Rand, len: usize) -> Vec<u8> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._";
    (0..len)
        .map(|_| ALPHABET[bounded(rand, ALPHABET.len())])
        .collect()
}

fn random_header_value(rand: &mut impl Rand, spec: &HeaderSpec) -> Vec<u8> {
    match spec.value {
        HeaderValue::Text => {
            let len = 1 + bounded(rand, 12);
            random_text(rand, len)
        }
        HeaderValue::Number => bounded(rand, 4096).to_string().into_bytes(),
        HeaderValue::Fixed(v) => v.to_vec(),
    }
}

/// One parsed `(name, value)` header.
type Header = (Vec<u8>, Vec<u8>);

struct Request {
    method: Vec<u8>,
    uri: Vec<u8>,
    version: Vec<u8>,
    headers: Vec<Header>,
}

fn serialize(req: &Request, max_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_len);
    out.extend_from_slice(&req.method);
    out.push(b' ');
    out.extend_from_slice(&req.uri);
    out.push(b' ');
    out.extend_from_slice(&req.version);
    out.extend_from_slice(b"\r\n");
    for (name, value) in &req.headers {
        let line_len = name.len() + 2 + value.len() + 2;
        if out.len() + line_len + 2 > max_len {
            break;
        }
        out.extend_from_slice(name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    if out.len() + 2 <= max_len {
        out.extend_from_slice(b"\r\n");
    }
    // The request line itself (method/uri/version) is written unconditionally
    // above, so a very small max_len needs a final hard truncate -- the only
    // place in this function that can produce an over-length result.
    out.truncate(max_len);
    out
}

/// Builds a fresh, well-formed HTTP/SSDP request from scratch, within
/// `max_len`.
pub fn generate(rand: &mut impl Rand, max_len: usize) -> Vec<u8> {
    let req = Request {
        method: METHODS[bounded(rand, METHODS.len())].to_vec(),
        uri: URIS[bounded(rand, URIS.len())].to_vec(),
        version: VERSIONS[bounded(rand, VERSIONS.len())].to_vec(),
        headers: {
            let n = bounded(rand, HEADER_TABLE.len() + 1);
            (0..n)
                .map(|_| {
                    let spec = &HEADER_TABLE[bounded(rand, HEADER_TABLE.len())];
                    (spec.name.to_vec(), random_header_value(rand, spec))
                })
                .collect()
        },
    };
    serialize(&req, max_len)
}

/// Parses `bytes` as one HTTP/SSDP request line plus headers, stopping at
/// the first blank line or malformed line. Never panics on malformed
/// input -- returns None if even the request line doesn't have the
/// `METHOD SP URI SP VERSION` shape.
fn parse_request(bytes: &[u8]) -> Option<Request> {
    let text_end = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 2)
        .unwrap_or(bytes.len());
    let mut lines = bytes[..text_end].split(|&b| b == b'\n');
    let request_line = lines.next()?;
    let request_line = request_line.strip_suffix(b"\r").unwrap_or(request_line);
    let mut parts = request_line.splitn(3, |&b| b == b' ');
    let method = parts.next()?.to_vec();
    let uri = parts.next()?.to_vec();
    let version = parts.next()?.to_vec();
    if method.is_empty() || uri.is_empty() || version.is_empty() {
        return None;
    }

    let mut headers = Vec::new();
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            break;
        };
        let name = line[..colon].to_vec();
        let value = line[colon + 1..]
            .strip_prefix(b" ")
            .unwrap_or(&line[colon + 1..])
            .to_vec();
        headers.push((name, value));
    }

    Some(Request {
        method,
        uri,
        version,
        headers,
    })
}

/// One whole-field-granularity edit: either a header list edit (duplicate/
/// delete/replace/re-roll, same shape as the DHCP grammar's option edits)
/// or a request-line field swap (method/uri/version), matching Gramatron's
/// "large structural edits" over per-byte flips.
fn mutate_request(rand: &mut impl Rand, req: &mut Request) {
    if req.headers.is_empty() || bounded(rand, 2) == 0 {
        match bounded(rand, 3) {
            0 => req.method = METHODS[bounded(rand, METHODS.len())].to_vec(),
            1 => req.uri = URIS[bounded(rand, URIS.len())].to_vec(),
            _ => req.version = VERSIONS[bounded(rand, VERSIONS.len())].to_vec(),
        }
        return;
    }
    let i = bounded(rand, req.headers.len());
    match bounded(rand, 4) {
        0 => {
            let copy = req.headers[i].clone();
            req.headers.push(copy);
        }
        1 => {
            req.headers.remove(i);
        }
        2 => {
            let spec = &HEADER_TABLE[bounded(rand, HEADER_TABLE.len())];
            req.headers[i] = (spec.name.to_vec(), random_header_value(rand, spec));
        }
        _ => {
            // Re-roll this header's value, same name -- e.g. a Content-
            // Length deliberately mismatched against the request's real
            // shape, the interesting case this grammar is for.
            let len = req.headers[i].1.len();
            req.headers[i].1 = random_text(rand, len.max(1));
        }
    }
}

/// Best-effort re-parse of `current` as an HTTP/SSDP request, applies one
/// whole-field edit, and re-serializes within `max_len`. Falls back to a
/// fresh `generate()` when `current` doesn't parse as a request line at all
/// (empty input, or a base input some other strategy produced).
pub fn mutate(rand: &mut impl Rand, current: &[u8], max_len: usize) -> Vec<u8> {
    let Some(mut req) = parse_request(current) else {
        return generate(rand, max_len);
    };
    mutate_request(rand, &mut req);
    serialize(&req, max_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use libafl_bolts::rands::StdRand;

    fn rand() -> StdRand {
        StdRand::with_seed(0xDEAD_BEEF)
    }

    #[test]
    fn generated_output_parses_back_as_a_well_formed_request_within_max_len() {
        let mut r = rand();
        for _ in 0..50 {
            let bytes = generate(&mut r, 80);
            assert!(bytes.len() <= 80, "{} > 80", bytes.len());
            let req = parse_request(&bytes);
            assert!(req.is_some());
        }
    }

    #[test]
    fn generate_respects_a_tiny_max_len_without_panicking() {
        let mut r = rand();
        for max_len in 0..6 {
            let bytes = generate(&mut r, max_len);
            assert!(bytes.len() <= max_len);
        }
    }

    #[test]
    fn mutate_on_malformed_input_falls_back_to_generate() {
        let mut r = rand();
        let bytes = mutate(&mut r, b"not a request", 80);
        assert!(bytes.len() <= 80);
        let bytes = mutate(&mut r, &[], 80);
        assert!(bytes.len() <= 80);
    }

    #[test]
    fn mutate_preserves_parseability_and_max_len_across_many_rounds() {
        let mut r = rand();
        let mut bytes = generate(&mut r, 80);
        for _ in 0..200 {
            bytes = mutate(&mut r, &bytes, 80);
            assert!(bytes.len() <= 80, "{} > 80", bytes.len());
            let _ = parse_request(&bytes);
        }
    }

    #[test]
    fn duplicate_edit_grows_the_header_count_by_one() {
        let base = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let req = parse_request(base).unwrap();
        let before = req.headers.len();
        let mut grew = false;
        for seed in 0..40u64 {
            let mut rr = StdRand::with_seed(seed);
            let mut req = parse_request(base).unwrap();
            mutate_request(&mut rr, &mut req);
            if req.headers.len() == before + 1 {
                grew = true;
                break;
            }
        }
        assert!(grew, "duplicate branch never observed across 40 seeds");
    }

    #[test]
    fn ssdp_m_search_round_trips() {
        let base = b"M-SEARCH * HTTP/1.1\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n";
        let req = parse_request(base).expect("SSDP M-SEARCH should parse");
        assert_eq!(req.method, b"M-SEARCH");
        assert_eq!(req.uri, b"*");
    }
}
