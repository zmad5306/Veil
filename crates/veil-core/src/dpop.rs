//! Shared pure `DPoP` RFC 3986 canonicalization, header codecs, and signing transcript
//! builders (ADR-005 §2.3, §3.3.1, §3.3.3).
//!
//! Placing these pure, zero-I/O codecs in `veil-core` guarantees byte-for-byte parity
//! across `veil-server`, `veil-cli`, and `veil-desktop` while preserving `#![forbid(unsafe_code)]`.

use veil_crypto::{CryptoError, Ed25519Signature, sha256_hex_lower};

use crate::domain::DeviceKeyAlgorithm;
use crate::error::CoreError;

/// Verbatim domain separator for per-request HTTP `DPoP` transcripts (ADR-005 §2.3, §3.3.1).
pub const HTTP_DPOP_SIGNING_DOMAIN: &[u8] = veil_crypto::HTTP_DPOP_SIGNING_DOMAIN;

/// Verbatim domain separator for `POST /v1/devices/enroll` self-PoP transcripts (ADR-005 §2.3, §3.3.3).
pub const DEVICE_SELF_POP_SIGNING_DOMAIN: &[u8] = veil_crypto::DEVICE_SELF_POP_SIGNING_DOMAIN;

/// HTTP header name carrying the opaque caller device identifier.
pub const DEVICE_ID_HEADER: &str = "x-veil-device-id";

/// HTTP header name carrying the compact per-request Ed25519 `DPoP` proof (`v1.<ts>.<nonce>.<sig>`).
pub const DPOP_HEADER: &str = "x-veil-dpop";

/// Protocol version tag for `X-Veil-DPoP` proofs.
pub const DPOP_HEADER_VERSION: &str = "v1";

/// Byte length of the random per-request / self-PoP nonce (128 bits).
pub const DPOP_NONCE_LEN: usize = 16;

/// Exact unpadded URL-safe Base64 character length of a 16-byte nonce.
pub const DPOP_NONCE_B64URL_LEN: usize = 22;

/// Exact unpadded URL-safe Base64 character length of a 64-byte Ed25519 signature.
pub const DPOP_SIGNATURE_B64URL_LEN: usize = 86;

/// Binary format version (`u16 BE`) for `device_self_pop_sig_b64` transcripts.
pub const DEVICE_SELF_POP_FORMAT_VERSION: u16 = 1;

/// Wire identifier for classical `X25519` KEM in `device_self_pop_sig_b64` transcripts.
pub const DEVICE_SELF_POP_KEM_ALG_X25519: u8 = 1;

/// Wire identifier for hybrid `X25519 + ML-KEM-768` KEM in `device_self_pop_sig_b64` transcripts.
pub const DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768: u8 = 2;

/// Lowercase hex digest of `SHA-256(b"")` used for absent tokens or empty HTTP bodies.
pub const EMPTY_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";

/// Parsed components of an `X-Veil-DPoP: v1.<ts>.<nonce_b64url>.<sig_b64url>` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDpopProof {
    /// Canonical UTC Unix timestamp in seconds.
    pub timestamp_secs: i64,
    /// Exact canonical base-10 ASCII timestamp string (`"0"` or `[1-9][0-9]*`).
    pub timestamp_ascii: String,
    /// Exact unpadded URL-safe Base64 nonce string (22 ASCII chars).
    pub nonce_b64url: String,
    /// Decoded 16-byte nonce.
    pub nonce: [u8; DPOP_NONCE_LEN],
    /// Decoded 64-byte Ed25519 signature.
    pub signature: Ed25519Signature,
}

fn dpop_err(msg: impl Into<String>) -> CoreError {
    CoreError::Crypto(CryptoError::InvalidSignature(msg.into()))
}

/// Maps a [`DeviceKeyAlgorithm`] to its canonical ADR-005 §3.3.3 self-PoP wire identifier.
#[must_use]
pub const fn device_self_pop_kem_alg_id(algorithm: DeviceKeyAlgorithm) -> u8 {
    match algorithm {
        DeviceKeyAlgorithm::X25519 => DEVICE_SELF_POP_KEM_ALG_X25519,
        DeviceKeyAlgorithm::X25519MlKem768 => DEVICE_SELF_POP_KEM_ALG_X25519_MLKEM768,
    }
}

/// Returns `true` iff `byte` is an RFC 3986 §2.3 unreserved character (`A-Za-z0-9-._~`).
#[must_use]
const fn is_rfc3986_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Returns `true` iff `byte` is allowed unencoded inside an RFC 3986 §3.3 `pchar` segment
/// (`unreserved / sub-delims / ":" / "@"`).
#[must_use]
const fn is_rfc3986_pchar_unencoded(byte: u8) -> bool {
    is_rfc3986_unencoded_subdelim(byte)
        || is_rfc3986_unreserved(byte)
        || matches!(byte, b':' | b'@')
}

#[must_use]
const fn is_rfc3986_unencoded_subdelim(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

#[must_use]
const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn push_upper_pct(out: &mut String, byte: u8) {
    out.push('%');
    out.push(char::from(UPPER_HEX[usize::from(byte >> 4)]));
    out.push(char::from(UPPER_HEX[usize::from(byte & 0x0F)]));
}

fn percent_encode_rfc3986_unreserved(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if is_rfc3986_unreserved(b) {
            out.push(char::from(b));
        } else {
            push_upper_pct(&mut out, b);
        }
    }
    out
}

fn canonicalize_dpop_path(raw_path: &str) -> Result<String, CoreError> {
    if !raw_path.starts_with('/') {
        return Err(dpop_err(
            "DPoP request path must be origin-form starting with `/`",
        ));
    }
    if raw_path.contains("//") {
        return Err(dpop_err("DPoP request path contains duplicate slash `//`"));
    }
    if raw_path
        .bytes()
        .any(|b| !(0x21..=0x7E).contains(&b) || b == b'?' || b == b'#')
    {
        return Err(dpop_err(
            "DPoP request path contains forbidden control, whitespace, `?`, `#`, or non-ASCII byte",
        ));
    }
    if raw_path == "/" {
        return Ok("/".to_owned());
    }

    let mut canonical = String::with_capacity(raw_path.len());
    for raw_seg in raw_path[1..].split('/') {
        let seg_bytes = raw_seg.as_bytes();
        let mut decoded_bytes = Vec::with_capacity(seg_bytes.len());
        let mut canon_seg = String::with_capacity(seg_bytes.len());
        let mut idx = 0usize;

        while idx < seg_bytes.len() {
            let b = seg_bytes[idx];
            if b == b'%' {
                if idx + 2 >= seg_bytes.len() {
                    return Err(dpop_err("truncated percent-encoding in DPoP request path"));
                }
                let hi = hex_nibble(seg_bytes[idx + 1])
                    .ok_or_else(|| dpop_err("invalid hex digit in DPoP request path"))?;
                let lo = hex_nibble(seg_bytes[idx + 2])
                    .ok_or_else(|| dpop_err("invalid hex digit in DPoP request path"))?;
                let decoded = (hi << 4) | lo;
                decoded_bytes.push(decoded);
                if is_rfc3986_unreserved(decoded) {
                    canon_seg.push(char::from(decoded));
                } else {
                    push_upper_pct(&mut canon_seg, decoded);
                }
                idx += 3;
            } else if is_rfc3986_pchar_unencoded(b) {
                decoded_bytes.push(b);
                canon_seg.push(char::from(b));
                idx += 1;
            } else {
                return Err(dpop_err(
                    "DPoP request path contains unencoded non-pchar byte",
                ));
            }
        }

        if std::str::from_utf8(&decoded_bytes).is_err() {
            return Err(dpop_err(
                "percent-decoded DPoP request path segment is not valid UTF-8",
            ));
        }
        if canon_seg == "." || canon_seg == ".." {
            return Err(dpop_err("DPoP request path contains forbidden dot segment"));
        }

        canonical.push('/');
        canonical.push_str(&canon_seg);
    }

    Ok(canonical)
}

fn canonicalize_query_component(raw: &str) -> Result<String, CoreError> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;

    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(dpop_err("truncated percent-encoding in DPoP query"));
            }
            let hi = hex_nibble(bytes[idx + 1])
                .ok_or_else(|| dpop_err("invalid hex digit in DPoP query"))?;
            let lo = hex_nibble(bytes[idx + 2])
                .ok_or_else(|| dpop_err("invalid hex digit in DPoP query"))?;
            decoded.push((hi << 4) | lo);
            idx += 3;
        } else {
            // Literal `+` MUST stay 0x2B (later encoded as `%2B`), never decoded as space.
            decoded.push(b);
            idx += 1;
        }
    }

    if std::str::from_utf8(&decoded).is_err() {
        return Err(dpop_err(
            "percent-decoded DPoP query component is not valid UTF-8",
        ));
    }

    Ok(percent_encode_rfc3986_unreserved(&decoded))
}

fn canonicalize_dpop_query(raw_query: &str) -> Result<String, CoreError> {
    if raw_query
        .bytes()
        .any(|b| !(0x21..=0x7E).contains(&b) || b == b'#')
    {
        return Err(dpop_err(
            "DPoP query string contains forbidden control, whitespace, `#`, or non-ASCII byte",
        ));
    }

    let mut pairs = Vec::new();
    for segment in raw_query.split('&') {
        if segment.is_empty() {
            return Err(dpop_err("DPoP query string contains empty `&` segment"));
        }
        // Split strictly on the first `=`; any subsequent literal `=` belongs to the value
        // and encodes as `%3D`. Key-only parameters (`?foo`) serialize as `foo=`.
        let (raw_key, raw_val) = segment.split_once('=').unwrap_or((segment, ""));
        let canon_key = canonicalize_query_component(raw_key)?;
        let canon_val = canonicalize_query_component(raw_val)?;
        pairs.push((canon_key, canon_val));
    }

    pairs.sort_unstable();

    let mut out = String::with_capacity(raw_query.len());
    for (idx, (k, v)) in pairs.into_iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&k);
        out.push('=');
        out.push_str(&v);
    }
    Ok(out)
}

/// Canonicalizes an origin-form HTTP request path and optional raw query string strictly
/// according to ADR-005 §3.3.1 (RFC 3986).
///
/// Fails closed on:
/// - non-origin-form paths (missing leading `/`), `?` or `#` in `raw_path`,
/// - invalid `%XX` sequences or non-UTF-8 percent-decoded bytes,
/// - dot segments (`/./`, `/../`, trailing `/.` or `/..`, including `%2e`/`%2E`),
/// - duplicate slashes (`//`),
/// - empty `&` query segments (`?&`, `&&`, trailing `&`).
pub fn canonicalize_dpop_path_and_query(
    raw_path: &str,
    raw_query: Option<&str>,
) -> Result<String, CoreError> {
    let mut out = canonicalize_dpop_path(raw_path)?;
    if let Some(q) = raw_query
        && !q.is_empty()
    {
        let canon_q = canonicalize_dpop_query(q)?;
        out.push('?');
        out.push_str(&canon_q);
    }
    Ok(out)
}

/// Encodes and sorts logical `(key, value)` query parameter pairs into the exact canonical
/// RFC 3986 query string (without leading `?`) signed by [`canonicalize_dpop_path_and_query`].
///
/// Clients (`VeilApiClient`) emit this exact query string on the wire so the signed
/// transcript and server-received request target match byte-for-byte.
#[must_use]
pub fn canonicalize_dpop_query_pairs(pairs: &[(&str, &str)]) -> String {
    if pairs.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| {
            (
                percent_encode_rfc3986_unreserved(k.as_bytes()),
                percent_encode_rfc3986_unreserved(v.as_bytes()),
            )
        })
        .collect();
    encoded.sort_unstable();

    let mut out = String::new();
    for (idx, (k, v)) in encoded.into_iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&k);
        out.push('=');
        out.push_str(&v);
    }
    out
}

/// Parses a canonical base-10 UTC Unix timestamp (`"0"` or `[1-9][0-9]*`) per ADR-005 §3.3.1.
///
/// Rejects leading zeros (`"01"`, `"00"`), `+`/`-` signs, whitespace, non-digits, and `i64` overflow.
pub fn parse_canonical_dpop_timestamp(raw: &str) -> Result<i64, CoreError> {
    if raw.is_empty() {
        return Err(dpop_err("DPoP timestamp must not be empty"));
    }
    if raw == "0" {
        return Ok(0);
    }
    let bytes = raw.as_bytes();
    if !(b'1'..=b'9').contains(&bytes[0]) || !bytes[1..].iter().all(u8::is_ascii_digit) {
        return Err(dpop_err(
            "DPoP timestamp must be canonical base-10 ASCII (`0` or `[1-9][0-9]*`)",
        ));
    }
    raw.parse::<i64>()
        .map_err(|_| dpop_err("DPoP timestamp overflows signed 64-bit integer"))
}

/// Encodes `input` as canonical unpadded URL-safe Base64 (RFC 4648 §5, `URL_SAFE_NO_PAD`).
#[must_use]
pub fn encode_b64url_nopad(input: &[u8]) -> String {
    let out_len = (input.len() / 3) * 4
        + match input.len() % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        };
    let mut out = String::with_capacity(out_len);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize]));
        out.push(char::from(B64URL_ALPHABET[((n >> 6) & 0x3F) as usize]));
        out.push(char::from(B64URL_ALPHABET[(n & 0x3F) as usize]));
    }
    match chunks.remainder() {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(char::from(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize]));
            out.push(char::from(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize]));
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(char::from(B64URL_ALPHABET[((n >> 18) & 0x3F) as usize]));
            out.push(char::from(B64URL_ALPHABET[((n >> 12) & 0x3F) as usize]));
            out.push(char::from(B64URL_ALPHABET[((n >> 6) & 0x3F) as usize]));
        }
        _ => {}
    }
    out
}

#[must_use]
const fn decode_b64url_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strictly decodes an unpadded URL-safe Base64 string into an exact `[u8; N]` array,
/// rejecting padding (`=`), standard Base64 (`+`/`/`), non-canonical trailing bits
/// (RFC 4648 §3.5), or mismatched lengths fail-closed.
pub fn decode_b64url_nopad_exact<const N: usize>(raw: &str) -> Result<[u8; N], CoreError> {
    let expected_chars = (N / 3) * 4
        + match N % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        };
    let bytes = raw.as_bytes();
    if bytes.len() != expected_chars {
        return Err(dpop_err(format!(
            "invalid unpadded base64url length: expected {expected_chars} chars for {N} bytes, got {}",
            bytes.len()
        )));
    }

    let mut out = [0u8; N];
    let mut in_idx = 0usize;
    let mut out_idx = 0usize;

    while in_idx + 4 <= bytes.len() {
        let s0 = decode_b64url_sextet(bytes[in_idx])
            .ok_or_else(|| dpop_err("invalid base64url character"))?;
        let s1 = decode_b64url_sextet(bytes[in_idx + 1])
            .ok_or_else(|| dpop_err("invalid base64url character"))?;
        let s2 = decode_b64url_sextet(bytes[in_idx + 2])
            .ok_or_else(|| dpop_err("invalid base64url character"))?;
        let s3 = decode_b64url_sextet(bytes[in_idx + 3])
            .ok_or_else(|| dpop_err("invalid base64url character"))?;

        out[out_idx] = (s0 << 2) | (s1 >> 4);
        out[out_idx + 1] = (s1 << 4) | (s2 >> 2);
        out[out_idx + 2] = (s2 << 6) | s3;
        in_idx += 4;
        out_idx += 3;
    }

    match bytes.len() - in_idx {
        0 => {}
        2 => {
            let s0 = decode_b64url_sextet(bytes[in_idx])
                .ok_or_else(|| dpop_err("invalid base64url character"))?;
            let s1 = decode_b64url_sextet(bytes[in_idx + 1])
                .ok_or_else(|| dpop_err("invalid base64url character"))?;
            if (s1 & 0x0F) != 0 {
                return Err(dpop_err(
                    "non-canonical trailing bits in base64url encoding",
                ));
            }
            out[out_idx] = (s0 << 2) | (s1 >> 4);
        }
        3 => {
            let s0 = decode_b64url_sextet(bytes[in_idx])
                .ok_or_else(|| dpop_err("invalid base64url character"))?;
            let s1 = decode_b64url_sextet(bytes[in_idx + 1])
                .ok_or_else(|| dpop_err("invalid base64url character"))?;
            let s2 = decode_b64url_sextet(bytes[in_idx + 2])
                .ok_or_else(|| dpop_err("invalid base64url character"))?;
            if (s2 & 0x03) != 0 {
                return Err(dpop_err(
                    "non-canonical trailing bits in base64url encoding",
                ));
            }
            out[out_idx] = (s0 << 2) | (s1 >> 4);
            out[out_idx + 1] = (s1 << 4) | (s2 >> 2);
        }
        _ => return Err(dpop_err("invalid base64url remainder length")),
    }

    Ok(out)
}

/// Parses an `X-Veil-DPoP` header value (`v1.<ts>.<nonce_b64url>.<sig_b64url>`) fail-closed.
pub fn parse_dpop_proof_header(raw: &str) -> Result<ParsedDpopProof, CoreError> {
    let mut parts = raw.split('.');
    let version = parts
        .next()
        .ok_or_else(|| dpop_err("missing X-Veil-DPoP version segment"))?;
    let ts_raw = parts
        .next()
        .ok_or_else(|| dpop_err("missing X-Veil-DPoP timestamp segment"))?;
    let nonce_b64url = parts
        .next()
        .ok_or_else(|| dpop_err("missing X-Veil-DPoP nonce segment"))?;
    let sig_b64url = parts
        .next()
        .ok_or_else(|| dpop_err("missing X-Veil-DPoP signature segment"))?;
    if parts.next().is_some() {
        return Err(dpop_err("unexpected extra `.` segment in X-Veil-DPoP"));
    }
    if version != DPOP_HEADER_VERSION {
        return Err(dpop_err(format!(
            "unsupported X-Veil-DPoP version `{version}` (expected `{DPOP_HEADER_VERSION}`)"
        )));
    }

    let timestamp_secs = parse_canonical_dpop_timestamp(ts_raw)?;
    let nonce = decode_b64url_nopad_exact::<DPOP_NONCE_LEN>(nonce_b64url)?;
    let sig_bytes =
        decode_b64url_nopad_exact::<{ veil_crypto::ED25519_SIGNATURE_LEN }>(sig_b64url)?;

    Ok(ParsedDpopProof {
        timestamp_secs,
        timestamp_ascii: ts_raw.to_owned(),
        nonce_b64url: nonce_b64url.to_owned(),
        nonce,
        signature: Ed25519Signature::from_bytes(sig_bytes),
    })
}

/// Formats an `X-Veil-DPoP` header value (`v1.<ts>.<nonce_b64url>.<sig_b64url>`).
pub fn format_dpop_proof_header(
    ts_unix_secs: i64,
    nonce: &[u8; DPOP_NONCE_LEN],
    signature: &Ed25519Signature,
) -> Result<String, CoreError> {
    if ts_unix_secs < 0 {
        return Err(dpop_err("DPoP timestamp must be non-negative"));
    }
    let nonce_b64url = encode_b64url_nopad(nonce);
    let sig_b64url = encode_b64url_nopad(signature.as_bytes());
    Ok(format!(
        "{DPOP_HEADER_VERSION}.{ts_unix_secs}.{nonce_b64url}.{sig_b64url}"
    ))
}

/// Builds the exact canonical ASCII HTTP `DPoP` signing transcript per ADR-005 §3.3.1:
///
/// ```text
/// b"veil-v1-http-dpop\n"
/// || UPPERCASE(method)                         || b"\n"
/// || canonical_path_and_sorted_query           || b"\n"
/// || device_id                                 || b"\n"
/// || ts_unix_secs_ascii                        || b"\n"
/// || nonce_b64url                              || b"\n"
/// || hex_lower(SHA-256(raw_access_token_utf8)) || b"\n"
/// || hex_lower(SHA-256(raw_step_up_or_empty))  || b"\n"
/// || hex_lower(SHA-256(raw_request_body_bytes))
/// ```
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_http_dpop_transcript(
    method: &str,
    canonical_path_and_query: &str,
    device_id: &str,
    ts_unix_secs_ascii: &str,
    nonce_b64url: &str,
    raw_access_token_utf8: &[u8],
    raw_step_up_token_or_empty: &[u8],
    raw_request_body_bytes: &[u8],
) -> Vec<u8> {
    let method_upper = method.to_ascii_uppercase();
    let access_hash = sha256_hex_lower(raw_access_token_utf8);
    let step_up_hash = sha256_hex_lower(raw_step_up_token_or_empty);
    let body_hash = sha256_hex_lower(raw_request_body_bytes);

    let total_len = HTTP_DPOP_SIGNING_DOMAIN.len()
        + method_upper.len()
        + 1
        + canonical_path_and_query.len()
        + 1
        + device_id.len()
        + 1
        + ts_unix_secs_ascii.len()
        + 1
        + nonce_b64url.len()
        + 1
        + access_hash.len()
        + 1
        + step_up_hash.len()
        + 1
        + body_hash.len();

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(HTTP_DPOP_SIGNING_DOMAIN);
    out.extend_from_slice(method_upper.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(canonical_path_and_query.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(device_id.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(ts_unix_secs_ascii.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(nonce_b64url.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(access_hash.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(step_up_hash.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(body_hash.as_bytes());
    out
}

fn append_u64_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Builds the exact canonical binary self-PoP transcript for `POST /v1/devices/enroll`
/// per ADR-005 §3.3.3:
///
/// ```text
/// domain              = b"veil-v1-device-self-pop\0"   (24 bytes)
/// format_ver          = u16 BE (1)
/// user_id             = u64_be(len) || utf8(user_id)
/// device_id           = u64_be(len) || utf8(device_id)
/// kem_alg             = u8 (1 = X25519, 2 = X25519MlKem768)
/// pk_x25519           = [u8; 32]
/// pk_mlkem768         = u64_be(len) || bytes (0B iff X25519; 1,184B iff X25519MlKem768)
/// device_signing_pk   = [u8; 32] (DPK_d, Ed25519)
/// access_token_sha256 = sha256_raw(raw_access_token_utf8) (32B)
/// step_up_sha256      = sha256_raw(raw_step_up_token_utf8) (32B)
/// ts_unix_secs        = i64 BE
/// nonce               = [u8; 16]
/// ```
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_device_self_pop_transcript(
    user_id: &str,
    device_id: &str,
    kem_alg: u8,
    pk_x25519: &[u8; 32],
    pk_mlkem768: &[u8],
    device_signing_pk: &[u8; 32],
    access_token_sha256: &[u8; 32],
    step_up_sha256: &[u8; 32],
    ts_unix_secs: i64,
    nonce: &[u8; DPOP_NONCE_LEN],
) -> Vec<u8> {
    let total_len = DEVICE_SELF_POP_SIGNING_DOMAIN.len()
        + 2
        + 8
        + user_id.len()
        + 8
        + device_id.len()
        + 1
        + 32
        + 8
        + pk_mlkem768.len()
        + 32
        + 32
        + 32
        + 8
        + DPOP_NONCE_LEN;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(DEVICE_SELF_POP_SIGNING_DOMAIN);
    out.extend_from_slice(&DEVICE_SELF_POP_FORMAT_VERSION.to_be_bytes());
    append_u64_len_prefixed(&mut out, user_id.as_bytes());
    append_u64_len_prefixed(&mut out, device_id.as_bytes());
    out.push(kem_alg);
    out.extend_from_slice(pk_x25519);
    append_u64_len_prefixed(&mut out, pk_mlkem768);
    out.extend_from_slice(device_signing_pk);
    out.extend_from_slice(access_token_sha256);
    out.extend_from_slice(step_up_sha256);
    out.extend_from_slice(&ts_unix_secs.to_be_bytes());
    out.extend_from_slice(nonce);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use veil_crypto::{Ed25519SigningKey, MemoryLockPolicy, sha256_digest};

    use super::*;

    #[test]
    fn canonicalize_path_handles_valid_paths_and_percent_normalization() {
        assert_eq!(canonicalize_dpop_path_and_query("/", None).unwrap(), "/");
        assert_eq!(
            canonicalize_dpop_path_and_query("/v1/keys/rotate", None).unwrap(),
            "/v1/keys/rotate"
        );
        assert_eq!(
            canonicalize_dpop_path_and_query("/v1/keys/rotate", Some("")).unwrap(),
            "/v1/keys/rotate"
        );
        // Unreserved percent-encodings decoded; reserved delimiters kept uppercase.
        assert_eq!(
            canonicalize_dpop_path_and_query(
                "/v1/users/%75%73%72%5f%31%2d%2e%7e/devices%2fkeys",
                None
            )
            .unwrap(),
            "/v1/users/usr_1-.~/devices%2Fkeys"
        );
        // Valid multibyte UTF-8 percent-encoding normalized to uppercase.
        assert_eq!(
            canonicalize_dpop_path_and_query("/v1/caf%c3%a9", None).unwrap(),
            "/v1/caf%C3%A9"
        );
        // Dots embedded inside a segment name are allowed (not standalone dot segments).
        assert_eq!(
            canonicalize_dpop_path_and_query("/v1/a.b/..c/d..", None).unwrap(),
            "/v1/a.b/..c/d.."
        );
    }

    #[test]
    fn canonicalize_path_rejects_dot_segments_double_slashes_and_malformed_escapes() {
        let bad_paths = [
            "",
            "v1/keys",
            "https://example.com/v1/keys",
            "//v1/keys",
            "/v1//keys",
            "/v1/keys//",
            "/.",
            "/..",
            "/./v1",
            "/../v1",
            "/v1/./keys",
            "/v1/../keys",
            "/v1/keys/.",
            "/v1/keys/..",
            "/v1/%2e/keys",
            "/v1/%2E%2e/keys",
            "/v1/.%2e/keys",
            "/v1/%2e./keys",
            "/v1/keys/%2e",
            "/v1/keys/%2e%2e",
            "/v1/keys%2",
            "/v1/keys%ZZ",
            "/v1/keys%FF",
            "/v1/keys%C3%28",
            "/v1/keys?a=1",
            "/v1/keys#frag",
            "/v1/keys space",
            "/v1/keys\n",
        ];

        for bad in bad_paths {
            assert!(
                canonicalize_dpop_path_and_query(bad, None).is_err(),
                "expected error for malformed path `{bad}`"
            );
        }
    }

    #[test]
    fn canonicalize_query_enforces_rfc3986_first_equals_plus_and_sorting() {
        // Unsorted pairs sorted lexicographically by (encoded_key, encoded_value).
        assert_eq!(
            canonicalize_dpop_path_and_query("/v1/roles", Some("b=2&a=1&a=0")).unwrap(),
            "/v1/roles?a=0&a=1&b=2"
        );
        // First-`=` splitting: subsequent literal `=` belongs to value and encodes as `%3D`.
        assert_eq!(
            canonicalize_dpop_path_and_query("/v1/q", Some("k=a=b=c")).unwrap(),
            "/v1/q?k=a%3Db%3Dc"
        );
        // Key-only parameter serializes as `foo=`.
        assert_eq!(
            canonicalize_dpop_path_and_query("/v1/q", Some("foo&bar=1")).unwrap(),
            "/v1/q?bar=1&foo="
        );
        // Literal `+` MUST encode as `%2B` (never space); `%20` stays `%20`.
        assert_eq!(
            canonicalize_dpop_path_and_query("/v1/q", Some("p=a+b&s=a%20b&u=%41%2d%2e%5f%7e"))
                .unwrap(),
            "/v1/q?p=a%2Bb&s=a%20b&u=A-._~"
        );
        // Lowercase `%3d` and literal `=` canonicalize identically.
        assert_eq!(
            canonicalize_dpop_path_and_query("/v1/q", Some("k=a%3db")).unwrap(),
            canonicalize_dpop_path_and_query("/v1/q", Some("k=a=b")).unwrap()
        );
        // Valid UTF-8 multibyte query values normalize to uppercase `%XX`.
        assert_eq!(
            canonicalize_dpop_path_and_query("/v1/q", Some("name=caf%c3%a9")).unwrap(),
            "/v1/q?name=caf%C3%A9"
        );
    }

    #[test]
    fn canonicalize_query_rejects_empty_segments_invalid_pct_and_non_utf8() {
        let bad_queries = [
            "&",
            "&a=1",
            "a=1&",
            "a=1&&b=2",
            "a=%",
            "a=%2",
            "a=%GG",
            "a=%FF",
            "a=%C0%AF",
            "%FF=1",
            "a=1#frag",
            "a=hello world",
        ];

        for bad in bad_queries {
            assert!(
                canonicalize_dpop_path_and_query("/v1/q", Some(bad)).is_err(),
                "expected error for malformed query `{bad}`"
            );
        }
    }

    #[test]
    fn canonicalize_dpop_query_pairs_matches_server_canonicalizer_bit_for_bit() {
        let pairs = [
            ("cursor", "tok=abc+def/123=="),
            ("limit", "50"),
            ("filter", "hello world & café"),
            ("empty_val", ""),
            ("dup", "z"),
            ("dup", "a"),
        ];
        let encoded_query = canonicalize_dpop_query_pairs(&pairs);
        assert_eq!(
            encoded_query,
            "cursor=tok%3Dabc%2Bdef%2F123%3D%3D&dup=a&dup=z&empty_val=&filter=hello%20world%20%26%20caf%C3%A9&limit=50"
        );
        let server_canonical =
            canonicalize_dpop_path_and_query("/v1/users/u1/devices", Some(&encoded_query)).unwrap();
        assert_eq!(
            server_canonical,
            format!("/v1/users/u1/devices?{encoded_query}")
        );
    }

    #[test]
    fn parse_canonical_dpop_timestamp_enforces_strict_base10_grammar() {
        assert_eq!(parse_canonical_dpop_timestamp("0").unwrap(), 0);
        assert_eq!(parse_canonical_dpop_timestamp("1").unwrap(), 1);
        assert_eq!(
            parse_canonical_dpop_timestamp("1765369800").unwrap(),
            1_765_369_800
        );
        assert_eq!(
            parse_canonical_dpop_timestamp(&i64::MAX.to_string()).unwrap(),
            i64::MAX
        );

        for bad in [
            "",
            "00",
            "01",
            "01765369800",
            "+1765369800",
            "-1",
            " 1765369800",
            "1765369800 ",
            "17653a9800",
            "9223372036854775808",
        ] {
            assert!(
                parse_canonical_dpop_timestamp(bad).is_err(),
                "expected timestamp rejection for `{bad}`"
            );
        }
    }

    #[test]
    fn dpop_header_format_parse_and_http_transcript_round_trip() {
        let sk = Ed25519SigningKey::generate(MemoryLockPolicy::BestEffort).unwrap();
        let vk = sk.verifying_key().unwrap();
        let ts = 1_765_369_857i64;
        let ts_ascii = ts.to_string();
        let nonce = [0x11u8; DPOP_NONCE_LEN];
        let nonce_b64url = encode_b64url_nopad(&nonce);
        assert_eq!(nonce_b64url.len(), DPOP_NONCE_B64URL_LEN);

        let canonical_target = canonicalize_dpop_path_and_query(
            "/v1/policies/ws_1/roles",
            Some("limit=20&cursor=a=b"),
        )
        .unwrap();
        let transcript = build_http_dpop_transcript(
            "post",
            &canonical_target,
            "dev_1",
            &ts_ascii,
            &nonce_b64url,
            b"access_tok_123",
            b"",
            b"{\"role\":\"editor\"}",
        );

        let expected_prefix = format!(
            "veil-v1-http-dpop\nPOST\n/v1/policies/ws_1/roles?cursor=a%3Db&limit=20\ndev_1\n{ts_ascii}\n{nonce_b64url}\n"
        );
        assert!(transcript.starts_with(expected_prefix.as_bytes()));
        assert!(
            std::str::from_utf8(&transcript)
                .unwrap()
                .contains(EMPTY_SHA256_HEX)
        );
        assert!(!transcript.ends_with(b"\n"));

        let sig = sk.sign(&transcript).unwrap();
        let header = format_dpop_proof_header(ts, &nonce, &sig).unwrap();
        let parsed = parse_dpop_proof_header(&header).unwrap();
        assert_eq!(parsed.timestamp_secs, ts);
        assert_eq!(parsed.timestamp_ascii, ts_ascii);
        assert_eq!(parsed.nonce_b64url, nonce_b64url);
        assert_eq!(parsed.nonce, nonce);
        assert_eq!(parsed.signature, sig);
        assert!(vk.verify_strict(&transcript, &parsed.signature).is_ok());

        // Non-canonical trailing bits in base64url MUST be rejected fail-closed.
        let mut bad_nonce_b64 = nonce_b64url.into_bytes();
        // Flip lowest bit (trailing padding bit) of the 22nd character.
        let last_idx = bad_nonce_b64.len() - 1;
        let orig_val = decode_b64url_sextet(bad_nonce_b64[last_idx]).unwrap();
        bad_nonce_b64[last_idx] = B64URL_ALPHABET[usize::from(orig_val ^ 0x01)];
        let bad_header = format!(
            "v1.{ts_ascii}.{}.{}",
            std::str::from_utf8(&bad_nonce_b64).unwrap(),
            encode_b64url_nopad(sig.as_bytes())
        );
        assert!(parse_dpop_proof_header(&bad_header).is_err());

        // Padded base64url or wrong version MUST be rejected.
        assert!(parse_dpop_proof_header(&format!("{header}=")).is_err());
        assert!(parse_dpop_proof_header(&header.replacen("v1.", "v2.", 1)).is_err());
        assert!(parse_dpop_proof_header(&format!("{header}.extra")).is_err());
    }

    #[test]
    fn build_device_self_pop_transcript_matches_exact_adr_005_binary_layout() {
        let pk_x25519 = [0x22u8; 32];
        let pk_mlkem = vec![0x33u8; 1184];
        let dpk = [0x44u8; 32];
        let access_sha = sha256_digest(b"tok_access");
        let step_up_sha = sha256_digest(b"tok_stepup");
        let ts = 1_765_369_900i64;
        let nonce = [0x55u8; DPOP_NONCE_LEN];

        let transcript = build_device_self_pop_transcript(
            "usr_alice",
            "dev_laptop",
            device_self_pop_kem_alg_id(DeviceKeyAlgorithm::X25519MlKem768),
            &pk_x25519,
            &pk_mlkem,
            &dpk,
            &access_sha,
            &step_up_sha,
            ts,
            &nonce,
        );

        let mut expected = Vec::new();
        expected.extend_from_slice(b"veil-v1-device-self-pop\0");
        expected.extend_from_slice(&1u16.to_be_bytes());
        expected.extend_from_slice(&9u64.to_be_bytes());
        expected.extend_from_slice(b"usr_alice");
        expected.extend_from_slice(&10u64.to_be_bytes());
        expected.extend_from_slice(b"dev_laptop");
        expected.push(2u8);
        expected.extend_from_slice(&pk_x25519);
        expected.extend_from_slice(&1184u64.to_be_bytes());
        expected.extend_from_slice(&pk_mlkem);
        expected.extend_from_slice(&dpk);
        expected.extend_from_slice(&access_sha);
        expected.extend_from_slice(&step_up_sha);
        expected.extend_from_slice(&ts.to_be_bytes());
        expected.extend_from_slice(&nonce);

        assert_eq!(transcript, expected);
    }
}
