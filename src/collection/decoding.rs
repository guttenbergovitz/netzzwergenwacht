//! Response body decoding: charset detection and content-encoding.

use crate::domain::HttpHeader;

pub(super) fn extract_charset_param(value: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    let idx = lower.find("charset=")?;
    let rest = value[idx + 8..].trim_start();
    let raw = if let Some(quoted) = rest.strip_prefix('"') {
        quoted.split('"').next().unwrap_or_default()
    } else if let Some(quoted) = rest.strip_prefix('\'') {
        quoted.split('\'').next().unwrap_or_default()
    } else {
        rest.split([';', ' ', '\t', '\r', '\n', '>'])
            .next()
            .unwrap_or_default()
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

pub(super) fn sniff_html_meta_charset(body: &[u8]) -> Option<String> {
    let head = &body[..body.len().min(2048)];
    let ascii = String::from_utf8_lossy(head);
    let lower = ascii.to_ascii_lowercase();
    let meta_pos = lower.find("<meta")?;
    let rest = &ascii[meta_pos..];
    extract_charset_param(rest)
}

/// Returns `true` when `content-type` is clearly binary/non-HTML (PDF, archive, media, font)
/// so page acquisition avoids downloading up to 10 MiB of non-document bytes.
pub(super) fn is_non_textual_content_type(headers: &[HttpHeader]) -> bool {
    let Some(ct) = headers
        .iter()
        .find(|h| h.name == "content-type")
        .map(|h| h.value.to_ascii_lowercase())
    else {
        return false;
    };
    ct.starts_with("image/")
        || ct.starts_with("audio/")
        || ct.starts_with("video/")
        || ct.starts_with("font/")
        || ct.contains("application/pdf")
        || ct.contains("application/zip")
        || ct.contains("application/octet-stream")
}

/// Decompresses `raw_body` when `content-encoding` specifies `gzip`, `br`, `zstd`, or `deflate`
/// (or when a `.gz` / `application/gzip` payload starts with the gzip magic header), bounding
/// output to `max_bytes` to prevent decompression bombs.
pub(super) fn decode_body_encoding(
    raw_body: &[u8],
    headers: &[HttpHeader],
    url: &str,
    max_bytes: usize,
) -> (Vec<u8>, bool) {
    use std::io::Read as _;

    let encoding = headers
        .iter()
        .find(|h| h.name == "content-encoding")
        .map(|h| h.value.to_ascii_lowercase());
    let is_gzip_payload = encoding.as_deref().is_some_and(|e| e.contains("gzip"))
        || (encoding.is_none()
            && raw_body.starts_with(&[0x1f, 0x8b])
            && (url.to_ascii_lowercase().ends_with(".gz")
                || headers.iter().any(|h| {
                    h.name == "content-type" && h.value.to_ascii_lowercase().contains("gzip")
                })));

    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let mut out = Vec::new();
    let res = if is_gzip_payload {
        let decoder = flate2::read::GzDecoder::new(raw_body);
        decoder.take(cap.saturating_add(1)).read_to_end(&mut out)
    } else if let Some(ref enc) = encoding {
        if enc.contains("br") {
            let decoder = brotli::Decompressor::new(raw_body, 4096);
            decoder.take(cap.saturating_add(1)).read_to_end(&mut out)
        } else if enc.contains("zstd") {
            match zstd::stream::read::Decoder::new(raw_body) {
                Ok(decoder) => decoder.take(cap.saturating_add(1)).read_to_end(&mut out),
                Err(e) => Err(e),
            }
        } else if enc.contains("deflate") {
            let decoder = flate2::read::ZlibDecoder::new(raw_body);
            decoder.take(cap.saturating_add(1)).read_to_end(&mut out)
        } else {
            return (raw_body.to_vec(), false);
        }
    } else {
        return (raw_body.to_vec(), false);
    };

    match res {
        Ok(_) => {
            let truncated = out.len() > max_bytes;
            if truncated {
                out.truncate(max_bytes);
            }
            (out, truncated)
        }
        Err(_) if !out.is_empty() => {
            if out.len() > max_bytes {
                out.truncate(max_bytes);
            }
            (out, true)
        }
        Err(_) => (raw_body.to_vec(), false),
    }
}
