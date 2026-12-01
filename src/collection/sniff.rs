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

#[cfg(test)]
mod tests {
    use super::sniff_image_dimensions;

    fn png(w: u32, h: u32) -> Vec<u8> {
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13];
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&w.to_be_bytes());
        out.extend_from_slice(&h.to_be_bytes());
        out.extend_from_slice(&[8, 6, 0, 0, 0]);
        out
    }

    fn jpeg_with_app1(app1_len: usize, w: u16, h: u16) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let len = u16::try_from(app1_len + 2).expect("segment length fits");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend(std::iter::repeat_n(0u8, app1_len));
        // SOF0: length 17 = 2 (length) + 1 (precision) + 4 (size) + 1 (components) + 3 * 3.
        out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 0x08]);
        out.extend_from_slice(&h.to_be_bytes());
        out.extend_from_slice(&w.to_be_bytes());
        out.extend_from_slice(&[0x03, 0x01, 0x22, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01]);
        out
    }

    #[test]
    fn reads_png_gif_and_jpeg_dimensions() {
        assert_eq!(sniff_image_dimensions(&png(1920, 1080)), Some((1920, 1080)));
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&640u16.to_le_bytes());
        gif.extend_from_slice(&480u16.to_le_bytes());
        assert_eq!(sniff_image_dimensions(&gif), Some((640, 480)));
        // A large EXIF block before the frame header is common in camera images.
        assert_eq!(
            sniff_image_dimensions(&jpeg_with_app1(4096, 4032, 3024)),
            Some((4032, 3024))
        );
    }

    #[test]
    fn reads_webp_variants() {
        let riff = |chunk: &[u8; 4], payload: &[u8]| {
            let mut out = b"RIFF\0\0\0\0WEBP".to_vec();
            out.extend_from_slice(chunk);
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.extend_from_slice(payload);
            out
        };
        // VP8 (lossy): frame tag, start code, then 14-bit width and height.
        let mut vp8 = vec![0, 0, 0, 0x9D, 0x01, 0x2A];
        vp8.extend_from_slice(&800u16.to_le_bytes());
        vp8.extend_from_slice(&600u16.to_le_bytes());
        assert_eq!(
            sniff_image_dimensions(&riff(b"VP8 ", &vp8)),
            Some((800, 600))
        );
        // VP8L (lossless): signature 0x2F, then width-1 and height-1 in 14 bits each.
        let bits: u32 = (300 - 1) | ((200 - 1) << 14);
        let mut lossless = vec![0x2F];
        lossless.extend_from_slice(&bits.to_le_bytes());
        assert_eq!(
            sniff_image_dimensions(&riff(b"VP8L", &lossless)),
            Some((300, 200))
        );
        // VP8X (extended): flags, reserved, then 24-bit width-1 and height-1.
        let mut extended = vec![0, 0, 0, 0];
        extended.extend_from_slice(&(5000u32 - 1).to_le_bytes()[..3]);
        extended.extend_from_slice(&(3000u32 - 1).to_le_bytes()[..3]);
        assert_eq!(
            sniff_image_dimensions(&riff(b"VP8X", &extended)),
            Some((5000, 3000))
        );
    }

    #[test]
    fn unknown_or_truncated_input_has_no_dimensions() {
        // Absence of a readable header is not a zero-sized image.
        assert_eq!(sniff_image_dimensions(b"<svg width=\"10\"/>"), None);
        assert_eq!(sniff_image_dimensions(&png(10, 10)[..20]), None);
        assert_eq!(sniff_image_dimensions(&png(0, 10)), None);
        let jpeg = jpeg_with_app1(4096, 100, 100);
        assert_eq!(sniff_image_dimensions(&jpeg[..2048]), None);
        assert_eq!(sniff_image_dimensions(&[]), None);
    }
}
