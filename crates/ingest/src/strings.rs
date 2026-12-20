//! A small in-process ASCII string scanner. It walks the raw bytes of a
//! binary collecting runs of printable characters, then matches those runs
//! against a fixed list of protocol and daemon keywords that hint a binary
//! speaks a network protocol.

/// Shortest printable run worth keeping.
const MIN_STRING_LEN: usize = 4;

/// Protocol, daemon and header keywords that suggest network-facing logic.
/// Matched case-insensitively as substrings of extracted strings.
const PROTOCOL_KEYWORDS: [&str; 34] = [
    "SNMP",
    "community",
    "HTTP/1.",
    "Content-Length",
    "Content-Type",
    "GET ",
    "POST ",
    "Host:",
    "User-Agent",
    "Set-Cookie",
    "boundary=",
    "/goform",
    "/cgi-bin",
    "SOAP",
    "UPnP",
    "ssdp",
    "M-SEARCH",
    "DHCP",
    "dnsmasq",
    "udhcp",
    "telnet",
    "login:",
    "password",
    "ftp",
    "tftp",
    "samba",
    "smb",
    "RTSP",
    "SIP/2.0",
    "NOTIFY",
    "WWW-Authenticate",
    "Authorization",
    "multipart/form-data",
    "application/json",
];

/// Extract printable-ASCII runs of at least `MIN_STRING_LEN` characters.
pub fn scan_ascii_strings(bytes: &[u8]) -> Vec<String> {
    let mut strings = Vec::new();
    let mut current = Vec::new();
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            current.push(b);
        } else {
            flush(&mut current, &mut strings);
        }
    }
    flush(&mut current, &mut strings);
    strings
}

fn flush(current: &mut Vec<u8>, out: &mut Vec<String>) {
    if current.len() >= MIN_STRING_LEN {
        // Bytes are guaranteed printable ASCII, so this never fails.
        out.push(String::from_utf8_lossy(current).into_owned());
    }
    current.clear();
}

/// Return the distinct protocol keywords that appear in any extracted string.
pub fn match_protocol_keywords(strings: &[String]) -> Vec<String> {
    let lowered: Vec<String> = strings.iter().map(|s| s.to_ascii_lowercase()).collect();
    let mut matched = Vec::new();
    for keyword in PROTOCOL_KEYWORDS {
        let needle = keyword.to_ascii_lowercase();
        if lowered.iter().any(|s| s.contains(&needle)) {
            matched.push(keyword.to_string());
        }
    }
    matched
}
