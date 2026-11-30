//! Content sniffing: binary MIME types and image dimensions.

pub(super) fn fold_fnv1a(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Parses intrinsic `(width, height)` pixel dimensions from PNG, GIF, WebP, or
/// JPEG binary headers without decoding pixel data.
#[must_use]
pub fn sniff_image_dimensions(head: &[u8]) -> Option<(u32, u32)> {
    if head.len() >= 24
        && head[..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
        && &head[12..16] == b"IHDR"
    {
        let w = u32::from_be_bytes([head[16], head[17], head[18], head[19]]);
        let h = u32::from_be_bytes([head[20], head[21], head[22], head[23]]);
        return (w > 0 && h > 0).then_some((w, h));
    }
    if head.len() >= 10 && (head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a")) {
        let w = u32::from(u16::from_le_bytes([head[6], head[7]]));
        let h = u32::from(u16::from_le_bytes([head[8], head[9]]));
        return (w > 0 && h > 0).then_some((w, h));
    }
    if head.len() >= 16 && head.starts_with(b"RIFF") && &head[8..12] == b"WEBP" {
        return sniff_webp_dimensions(head);
    }
    if head.len() >= 4 && head[..2] == [0xFF, 0xD8] {
        return sniff_jpeg_dimensions(head);
    }
    None
}

pub(super) fn sniff_webp_dimensions(head: &[u8]) -> Option<(u32, u32)> {
    match &head[12..16] {
        b"VP8 " if head.len() >= 30 => {
            let w = u32::from(u16::from_le_bytes([head[26], head[27]]) & 0x3FFF);
            let h = u32::from(u16::from_le_bytes([head[28], head[29]]) & 0x3FFF);
            (w > 0 && h > 0).then_some((w, h))
        }
        b"VP8L" if head.len() >= 25 => {
            let bits = u32::from_le_bytes([head[21], head[22], head[23], head[24]]);
            let w = (bits & 0x3FFF) + 1;
            let h = ((bits >> 14) & 0x3FFF) + 1;
            Some((w, h))
        }
        b"VP8X" if head.len() >= 30 => {
            let w =
                (u32::from(head[24]) | (u32::from(head[25]) << 8) | (u32::from(head[26]) << 16))
                    + 1;
            let h =
                (u32::from(head[27]) | (u32::from(head[28]) << 8) | (u32::from(head[29]) << 16))
                    + 1;
            Some((w, h))
        }
        _ => None,
    }
}

pub(super) fn sniff_jpeg_dimensions(head: &[u8]) -> Option<(u32, u32)> {
    let mut pos = 2usize;
    while pos + 3 < head.len() {
        if head[pos] != 0xFF {
            pos += 1;
            continue;
        }
        while pos < head.len() && head[pos] == 0xFF {
            pos += 1;
        }
        if pos >= head.len() {
            break;
        }
        let marker = head[pos];
        pos += 1;
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD9).contains(&marker) {
            continue;
        }
        if pos + 1 >= head.len() {
            break;
        }
        let seg_len = usize::from(u16::from_be_bytes([head[pos], head[pos + 1]]));
        if seg_len < 2 || pos + seg_len > head.len() {
            break;
        }
        let is_sof = matches!(
            marker,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
        );
        if is_sof && seg_len >= 7 && pos + 6 < head.len() {
            let h = u32::from(u16::from_be_bytes([head[pos + 3], head[pos + 4]]));
            let w = u32::from(u16::from_be_bytes([head[pos + 5], head[pos + 6]]));
            return (w > 0 && h > 0).then_some((w, h));
        }
        pos += seg_len;
    }
    None
}

/// Reads a response header as bounded text, dropping control characters and capping the length.
pub(super) fn header_text(
    headers: &reqwest::header::HeaderMap,
    name: reqwest::header::HeaderName,
) -> Option<String> {
    let value = headers.get(name)?.to_str().ok()?;
    let cleaned: String = value
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}
