const SOI: [u8; 2] = [0xff, 0xd8];

/// O(1) framing fast path for standard single-frame V4L2 MJPEG buffers:
/// verifies leading `SOI` (`0xFF 0xD8`), trailing `EOI` (`0xFF 0xD9`) ignoring any
/// trailing zero padding, and valid length-prefixed JPEG header segments up to `SOS`
/// (`0xFF 0xDA`) without scanning the entropy-coded image body.
///
/// Returns `Some((0, eoi_end))` when the buffer matches a standard single-frame JPEG,
/// or `None` when the caller should fall back to [`ranges`].
pub fn fast_single_frame_range(payload: &[u8]) -> Option<(usize, usize)> {
    if payload.len() < 4 || !payload.starts_with(&SOI) {
        return None;
    }
    // Strip optional trailing zero padding (V4L2/UVC alignment) and verify EOI.
    let mut end = payload.len();
    while end > 2 && payload[end - 1] == 0x00 {
        end -= 1;
    }
    if end < 4 || payload[end - 2] != 0xff || payload[end - 1] != 0xd9 {
        return None;
    }
    let eoi_start = end - 2;

    // Walk only pre-SOS header segments (~6 jumps, <1 KiB) so embedded APP1/EXIF
    // thumbnails or malformed headers cannot spoof the outer EOI.
    let mut cursor = 2;
    while cursor < eoi_start {
        if payload[cursor] != 0xff {
            return None;
        }
        while cursor < eoi_start && payload[cursor] == 0xff {
            cursor += 1;
        }
        if cursor >= eoi_start {
            return None;
        }
        let marker = payload[cursor];
        cursor += 1;
        match marker {
            // Standalone markers with no length field (TEM / RST0..RST7).
            0x01 | 0xd0..=0xd7 => continue,
            // Byte stuffing, nested SOI, or premature EOI before SOS -> fallback to full scan.
            0x00 | 0xd8 | 0xd9 => return None,
            // Start of Scan: verify 16-bit header fits before EOI, then accept without
            // scanning the ~500 KiB entropy-coded scan payload.
            0xda => {
                if cursor + 2 > eoi_start {
                    return None;
                }
                let len = usize::from(u16::from_be_bytes([payload[cursor], payload[cursor + 1]]));
                if len < 2 || cursor + len > eoi_start {
                    return None;
                }
                return Some((0, end));
            }
            // Length-prefixed marker segments (APPn, DQT, DHT, SOFn, DRI, COM, ...).
            _ => {
                if cursor + 2 > eoi_start {
                    return None;
                }
                let len = usize::from(u16::from_be_bytes([payload[cursor], payload[cursor + 1]]));
                if len < 2 || cursor + len > eoi_start {
                    return None;
                }
                cursor += len;
            }
        }
    }
    None
}

/// Validate that `payload` contains at least one complete JPEG (`SOI..EOI`).
///
/// Uses [`fast_single_frame_range`] in O(1) on standard V4L2 MJPEG buffers, falling back
/// to the full marker scanner [`ranges`] only when the fast path fails.
pub fn has_complete_frame(payload: &[u8]) -> bool {
    fast_single_frame_range(payload).is_some() || !ranges(payload).is_empty()
}

pub fn ranges(payload: &[u8]) -> Vec<(usize, usize)> {
    let mut result = Vec::new();
    let mut cursor = 0;
    while cursor + 1 < payload.len() {
        let Some(start_offset) = payload[cursor..]
            .windows(2)
            .position(|window| window == SOI)
        else {
            break;
        };
        let start = cursor + start_offset;
        match find_jpeg_end(payload, start) {
            Ok(end) => {
                result.push((start, end));
                cursor = end;
            }
            Err(resume_at) => {
                cursor = resume_at.max(start + 2);
            }
        }
    }
    result
}

/// Locate the outer EOI (`FF D9`) matching `SOI` at `start`, skipping 16-bit
/// length-prefixed marker segments (such as `APP1` EXIF thumbnails containing
/// nested `FF D8 ... FF D9` images) before `SOS` (`FF DA`).
fn find_jpeg_end(payload: &[u8], start: usize) -> Result<usize, usize> {
    let mut cursor = start + 2;
    while cursor < payload.len() {
        if payload[cursor] != 0xff {
            cursor += 1;
            continue;
        }
        let ff_start = cursor;
        while cursor < payload.len() && payload[cursor] == 0xff {
            cursor += 1;
        }
        let Some(&marker) = payload.get(cursor) else {
            return Err(payload.len());
        };
        cursor += 1;
        match marker {
            // Byte-stuffed 0xFF 0x00, TEM (0x01), or RST0..RST7: standalone, no length.
            0x00 | 0x01 | 0xd0..=0xd7 => continue,
            // Outer End of Image.
            0xd9 => return Ok(cursor),
            // Unescaped Start of Image outside a length-prefixed segment: prior JPEG had no EOI.
            0xd8 => return Err(ff_start),
            // Start of Scan: skip 16-bit SOS header, then scan entropy-coded data.
            0xda => {
                let (Some(&hi), Some(&lo)) = (payload.get(cursor), payload.get(cursor + 1)) else {
                    return Err(payload.len());
                };
                let len = usize::from(u16::from_be_bytes([hi, lo]));
                if len < 2 || cursor + len > payload.len() {
                    return Err(payload.len());
                }
                cursor += len;
            }
            // Length-prefixed marker segment (APP0..APP15, DQT, DHT, SOFn, COM, etc.).
            _ => {
                let (Some(&hi), Some(&lo)) = (payload.get(cursor), payload.get(cursor + 1)) else {
                    return Err(payload.len());
                };
                let len = usize::from(u16::from_be_bytes([hi, lo]));
                if len < 2 || cursor + len > payload.len() {
                    return Err(payload.len());
                }
                cursor += len;
            }
        }
    }
    Err(payload.len())
}

pub fn dimensions(payload: &[u8]) -> Option<(u16, u16)> {
    if !payload.starts_with(&SOI) {
        return None;
    }
    let mut cursor = 2;
    while cursor + 4 <= payload.len() {
        if payload[cursor] != 0xff {
            cursor += 1;
            continue;
        }
        while cursor < payload.len() && payload[cursor] == 0xff {
            cursor += 1;
        }
        let marker = *payload.get(cursor)?;
        cursor += 1;
        if matches!(marker, 0xd8 | 0xd9) {
            continue;
        }
        if marker == 0xda {
            return None;
        }
        let length = u16::from_be_bytes([*payload.get(cursor)?, *payload.get(cursor + 1)?]);
        let length = usize::from(length);
        if length < 2 || cursor + length > payload.len() {
            return None;
        }
        if matches!(
            marker,
            0xc0 | 0xc1
                | 0xc2
                | 0xc3
                | 0xc5
                | 0xc6
                | 0xc7
                | 0xc9
                | 0xca
                | 0xcb
                | 0xcd
                | 0xce
                | 0xcf
        ) {
            if length < 7 {
                return None;
            }
            let height = u16::from_be_bytes([payload[cursor + 3], payload[cursor + 4]]);
            let width = u16::from_be_bytes([payload[cursor + 5], payload[cursor + 6]]);
            return Some((width, height));
        }
        cursor += length;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{dimensions, fast_single_frame_range, has_complete_frame, ranges};

    fn make_standard_jpeg(scan_body_len: usize, with_exif_thumb: bool) -> Vec<u8> {
        let mut jpeg = Vec::with_capacity(128 + scan_body_len);
        jpeg.extend_from_slice(b"\xff\xd8");
        if with_exif_thumb {
            let thumb = b"Exif\0\0\xff\xd8thumb\xff\xd9";
            let app1_len = (2 + thumb.len()) as u16;
            jpeg.extend_from_slice(b"\xff\xe1");
            jpeg.extend_from_slice(&app1_len.to_be_bytes());
            jpeg.extend_from_slice(thumb);
        }
        jpeg.extend_from_slice(
            b"\xff\xc0\0\x11\x08\x04\x38\x0f\x00\x03\x01\x11\0\x02\x11\0\x03\x11\0",
        );
        jpeg.extend_from_slice(b"\xff\xda\0\x08\x01\x01\0\0\x3f\0");
        // Byte-stuffed entropy body (no unescaped 0xFF markers).
        for idx in 0..scan_body_len {
            let b = (idx % 251) as u8;
            jpeg.push(if b == 0xff { 0xfe } else { b });
        }
        jpeg.extend_from_slice(b"\xff\xd9");
        jpeg
    }

    #[test]
    fn marker_ranges_tolerate_padding_and_reject_incomplete_tail() {
        let payload = b"pad\xff\xd8left\xff\xd9\0\xff\xd8right\xff\xd9\xff\xd8bad";
        assert_eq!(ranges(payload), vec![(3, 11), (12, 21)]);
        assert_eq!(fast_single_frame_range(payload), None);
        assert!(has_complete_frame(payload));
    }

    #[test]
    fn sof_dimensions_are_read_without_decoding() {
        let payload =
            b"\xff\xd8\xff\xc0\0\x11\x08\x04\x38\x07\x80\x03\x01\x11\0\x02\x11\0\x03\x11\0\xff\xd9";
        assert_eq!(dimensions(payload), Some((1920, 1080)));
        assert_eq!(dimensions(b"not-jpeg"), None);
    }

    #[test]
    fn ranges_skip_embedded_app1_exif_thumbnail_eoi_markers() {
        // APP1 segment containing an embedded thumbnail JPEG (\xff\xd8...\xff\xd9)
        let thumb = b"Exif\0\0\xff\xd8thumb\xff\xd9";
        let app1_len = (2 + thumb.len()) as u16;
        let mut jpeg = Vec::new();
        jpeg.extend_from_slice(b"\xff\xd8\xff\xe1");
        jpeg.extend_from_slice(&app1_len.to_be_bytes());
        jpeg.extend_from_slice(thumb);
        jpeg.extend_from_slice(
            b"\xff\xc0\0\x11\x08\x04\x38\x0f\x00\x03\x01\x11\0\x02\x11\0\x03\x11\0",
        );
        jpeg.extend_from_slice(b"\xff\xda\0\x08\x01\x01\0\0\x3f\0\x12\xff\x00\x34\xff\xd9");

        assert_eq!(ranges(&jpeg), vec![(0, jpeg.len())]);
        assert_eq!(fast_single_frame_range(&jpeg), Some((0, jpeg.len())));
        assert!(has_complete_frame(&jpeg));
        assert_eq!(dimensions(&jpeg), Some((3840, 1080)));

        // Truncated outer scan must NOT fall back to extracting the embedded thumbnail
        let truncated = &jpeg[..jpeg.len() - 2];
        assert!(ranges(truncated).is_empty());
        assert_eq!(fast_single_frame_range(truncated), None);
        assert!(!has_complete_frame(truncated));

        // Even if truncated immediately after the embedded EXIF thumbnail's FF D9, the
        // fast path rejects it and falls back cleanly to ranges() -> false.
        let mut truncated_at_thumb = Vec::new();
        truncated_at_thumb.extend_from_slice(b"\xff\xd8\xff\xe1");
        truncated_at_thumb.extend_from_slice(&app1_len.to_be_bytes());
        truncated_at_thumb.extend_from_slice(thumb);
        assert_eq!(fast_single_frame_range(&truncated_at_thumb), None);
        assert!(ranges(&truncated_at_thumb).is_empty());
        assert!(!has_complete_frame(&truncated_at_thumb));
    }

    #[test]
    fn fast_path_handles_valid_jpegs_trailing_zeros_concatenated_and_malformed() {
        // 1. Standard 512 KiB single-frame MJPEG matches ranges() exactly in O(1).
        let big = make_standard_jpeg(512 * 1024, true);
        assert_eq!(fast_single_frame_range(&big), Some((0, big.len())));
        assert_eq!(ranges(&big), vec![(0, big.len())]);
        assert!(has_complete_frame(&big));

        // 2. Trailing zero padding (V4L2 DMA alignment) returns exact EOI end.
        for pad_len in [1_usize, 7, 64, 512] {
            let mut padded = make_standard_jpeg(4096, false);
            let eoi_end = padded.len();
            padded.resize(eoi_end + pad_len, 0x00);
            assert_eq!(fast_single_frame_range(&padded), Some((0, eoi_end)));
            assert_eq!(ranges(&padded), vec![(0, eoi_end)]);
            assert!(has_complete_frame(&padded));
        }

        // 3. Concatenated dual JPEGs: ranges() preserves both spans, has_complete_frame is true.
        let left = make_standard_jpeg(1024, false);
        let right = make_standard_jpeg(2048, true);
        let mut concat = Vec::with_capacity(left.len() + right.len());
        concat.extend_from_slice(&left);
        concat.extend_from_slice(&right);
        assert_eq!(
            ranges(&concat),
            vec![(0, left.len()), (left.len(), concat.len())]
        );
        assert!(has_complete_frame(&concat));

        // 4. Malformed / truncated / edge buffers match `!ranges(buf).is_empty()` identically.
        let cases: &[&[u8]] = &[
            b"",
            b"\xff",
            b"\xff\xd8",
            b"\xff\xd8\xff\xd9",
            b"\xff\xd8truncated-no-eoi",
            b"\xff\xd8\xff\xda\x00\x04\xff\xd9", // truncated inside SOS header
            b"\xff\xd8\xff\xe0\x00\x04\x00\x00\xff\xda\x00\x02\xff\x00", // stuffed FF, no EOI
            b"\xff\xd8first\xff\xd9",            // minimal synthetic JPEG without SOS
            b"prefix\xff\xd8payload\xff\xd9suffix",
            b"\xff\xd8\xff\xda\x00\x02\x11\x22\xff\xff\xd9", // fill byte before EOI
            b"not-a-jpeg-at-all",
        ];
        for case in cases {
            assert_eq!(
                has_complete_frame(case),
                !ranges(case).is_empty(),
                "mismatch for case: {case:?}"
            );
        }
    }

    #[test]
    fn fast_path_is_o1_on_large_single_frame_mjpeg() {
        let big = make_standard_jpeg(512 * 1024, false);
        let start = std::time::Instant::now();
        for _ in 0..1_000 {
            assert_eq!(fast_single_frame_range(&big), Some((0, big.len())));
        }
        let elapsed = start.elapsed();
        // 1,000 O(1) checks on a 512 KiB buffer inspect ~20 bytes each (<1ms typical);
        // keep a very generous ceiling so debug/CI load never flakes.
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "1000 O(1) fast-path checks unexpectedly slow: {elapsed:?}"
        );
    }
}
