//! View-only document rendering IPC bridge, magic-byte format verification,
//! managed viewer session tracking, and zero-write purge lifecycle (`#40`, `#41`).
//!
//! # Zero-Knowledge & DLP Boundary (HLR §6, §7)
//! - Strictly supports view-only formats `.pdf`, `.png`, `.jpg`/`.jpeg`, and `.webp`
//!   (`application/pdf`, `image/png`, `image/jpeg`, `image/webp`).
//! - Validates BOTH file extension / decrypted `DocumentMetadata::mime_hint` AND
//!   actual payload magic bytes (`%PDF-`, PNG signature + `IHDR`, JPEG SOI + marker,
//!   WebP `RIFF....WEBP` + VP8/VP8L/VP8X) before streaming bytes over IPC.
//! - Transfers decrypted payloads strictly as raw binary bytes via
//!   [`tauri::ipc::Response`] (`InvokeResponseBody::Raw(Vec<u8>)`) — NEVER Base64
//!   or JSON, NEVER written to temporary files or browser cache, and NEVER cached
//!   inside [`ViewerState`].
//! - Source plaintexts stay swap-pinned inside [`DesktopAppState`]'s
//!   `SharedSecretHandle<ZeroizingPlaintext>` tracked by per-document
//!   [`veil_crypto::PurgeRegistry`]. Staging reads use [`zeroize::Zeroizing<Vec<u8>>`]
//!   which is scrubbed immediately on error or right after handing the owned raw
//!   frame `Vec<u8>` to [`tauri::ipc::Response::new`].
//! - [`ViewerState`] hooks into [`DesktopAppState::session_purge_registry`] so
//!   lock, logout, workspace switch, window close, and application exit
//!   deterministically clear all active viewer session records.
//! - Closing a view-only document invokes [`DesktopAppState::close_document_session`]
//!   (`PurgeRegistry::on_file_close()`) with ZERO filesystem writes and ZERO
//!   `StorageBackend` put/delete/sync operations.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;
use veil_cli::CapabilityAccessMode;
use zeroize::Zeroizing;

use crate::error::DesktopError;
use crate::state::DesktopAppState;

/// Hard upper bound (128 MiB) on view-only binary IPC payload transfer to prevent
/// unbounded `WebView` memory exhaustion from malformed blobs.
pub const MAX_VIEW_ONLY_PAYLOAD_BYTES: usize = 128 * 1024 * 1024;

/// Maximum permitted width or height (in pixels) for view-only raster images.
pub const MAX_VIEW_ONLY_IMAGE_DIMENSION: u32 = 16_384;

/// Maximum permitted decoded pixel count (`width * height`) for view-only raster images
/// (64 MP ≈ 256 MiB RGBA).
pub const MAX_VIEW_ONLY_IMAGE_PIXELS: u64 = 64 * 1024 * 1024;

/// Maximum JPEG marker segments scanned before failing closed on malformed/adversarial headers.
const MAX_JPEG_HEADER_MARKERS: usize = 4_096;

/// Maximum WebP RIFF subchunks inspected under a `VP8X` container before failing closed.
const MAX_WEBP_SUBCHUNKS: usize = 64;

/// Verified non-zero pixel dimensions parsed from a raster image header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageDimensions {
    /// Image width in pixels.
    pub width: u32,
    /// Image height in pixels.
    pub height: u32,
}

/// Strictly supported view-only document formats rendered inside the hardened `WebView`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewOnlyFormat {
    /// Portable Document Format (`.pdf`) rendered via bundled offline PDF.js onto `<canvas>`.
    Pdf,
    /// Portable Network Graphics (`.png`) rendered via WebGL2 / `Canvas2D` pipeline.
    Png,
    /// JPEG image (`.jpg` / `.jpeg`) rendered via WebGL2 / `Canvas2D` pipeline.
    Jpeg,
    /// WebP image (`.webp`) rendered via WebGL2 / `Canvas2D` pipeline.
    Webp,
    /// Collectives-compatible UTF-8 Markdown (`.md` / `.markdown`) rendered strictly read-only.
    Markdown,
}

impl ViewOnlyFormat {
    /// Canonical IANA MIME type for this verified view-only format.
    #[must_use]
    pub const fn canonical_mime(self) -> &'static str {
        match self {
            Self::Pdf => "application/pdf",
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
            Self::Markdown => "text/markdown",
        }
    }

    /// Renderer pipeline identifier consumed by the `WebView` secure viewer.
    #[must_use]
    pub const fn renderer_kind(self) -> &'static str {
        match self {
            Self::Pdf => "pdfjs_canvas",
            Self::Png | Self::Jpeg | Self::Webp => "webgl_canvas",
            Self::Markdown => "markdown_wiki",
        }
    }

    /// Parses a file extension (without leading dot, case-insensitive) into a supported format.
    #[must_use]
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.trim().to_ascii_lowercase().as_str() {
            "pdf" => Some(Self::Pdf),
            "png" => Some(Self::Png),
            "jpg" | "jpeg" => Some(Self::Jpeg),
            "webp" => Some(Self::Webp),
            "md" | "markdown" => Some(Self::Markdown),
            _ => None,
        }
    }

    /// Parses a MIME type hint (ignoring optional `;parameters`) into a supported format.
    #[must_use]
    pub fn from_mime_hint(mime_hint: &str) -> Option<Self> {
        let base = mime_hint
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        match base.as_str() {
            "application/pdf" => Some(Self::Pdf),
            "image/png" => Some(Self::Png),
            "image/jpeg" | "image/jpg" => Some(Self::Jpeg),
            "image/webp" => Some(Self::Webp),
            "text/markdown" | "text/x-markdown" => Some(Self::Markdown),
            _ => None,
        }
    }
}

/// Extracts the final extension from a virtual path or filename, rejecting control chars and
/// empty-stem/dot-only dotfiles (e.g. `.pdf`, `.md`, `..md`).
fn extract_extension(name_or_path: &str) -> Option<&str> {
    if name_or_path.chars().any(char::is_control) {
        return None;
    }
    let basename = name_or_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name_or_path)
        .trim();
    let (stem, ext) = basename.rsplit_once('.')?;
    if stem
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .is_empty()
        || ext.is_empty()
    {
        None
    } else {
        Some(ext)
    }
}

/// Validates decrypted filename, virtual path, and MIME hint against the strict
/// view-only format allowlist (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`, `.md`, `.markdown`).
pub fn validate_view_only_metadata(
    virtual_path: &str,
    original_filename: &str,
    mime_hint: &str,
) -> Result<ViewOnlyFormat, DesktopError> {
    let filename_ext = extract_extension(original_filename).ok_or_else(|| {
        DesktopError::InvalidInput(
            "view-only renderer requires a supported file extension (.pdf, .png, .jpg, .webp, .md, .markdown)"
                .to_owned(),
        )
    })?;
    let filename_format = ViewOnlyFormat::from_extension(filename_ext).ok_or_else(|| {
        DesktopError::InvalidInput(format!(
            "unsupported view-only file extension `.{filename_ext}`; allowed: .pdf, .png, .jpg, .webp, .md, .markdown"
        ))
    })?;

    if virtual_path.chars().any(char::is_control) {
        return Err(DesktopError::InvalidInput(
            "view-only virtual path cannot contain control characters".to_owned(),
        ));
    }

    if !virtual_path.trim().is_empty() {
        let path_ext = extract_extension(virtual_path).ok_or_else(|| {
            DesktopError::InvalidInput(
                "view-only virtual path must have a valid supported file extension".to_owned(),
            )
        })?;
        let path_format = ViewOnlyFormat::from_extension(path_ext).ok_or_else(|| {
            DesktopError::InvalidInput(format!(
                "unsupported view-only virtual path extension `.{path_ext}`"
            ))
        })?;
        if path_format != filename_format {
            return Err(DesktopError::InvalidInput(
                "virtual path extension does not match original filename format".to_owned(),
            ));
        }
    }

    let base_mime = mime_hint
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    let mime_format = if filename_format == ViewOnlyFormat::Markdown
        && matches!(
            base_mime.as_str(),
            "text/markdown" | "text/x-markdown" | "text/plain" | "application/octet-stream"
        ) {
        ViewOnlyFormat::Markdown
    } else {
        ViewOnlyFormat::from_mime_hint(mime_hint).ok_or_else(|| {
            DesktopError::InvalidInput(format!(
                "unsupported view-only MIME type `{mime_hint}`; allowed: application/pdf, image/png, image/jpeg, image/webp, text/markdown"
            ))
        })?
    };

    if mime_format != filename_format {
        return Err(DesktopError::InvalidInput(format!(
            "MIME type `{mime_hint}` conflicts with file extension `.{filename_ext}`"
        )));
    }

    Ok(filename_format)
}

/// Inspects raw decrypted payload header bytes to determine the true binary format.
///
/// Rejects empty, truncated, HTML/SVG/text/OOXML, or spoofed payloads.
pub fn detect_magic_format(bytes: &[u8]) -> Result<ViewOnlyFormat, DesktopError> {
    if bytes.is_empty() {
        return Err(DesktopError::InvalidInput(
            "view-only payload is empty".to_owned(),
        ));
    }

    // PDF: `%PDF-X.Y` (ISO 32000 header, minimum 8 bytes).
    if bytes.len() >= 8
        && bytes.starts_with(b"%PDF-")
        && bytes[5].is_ascii_digit()
        && bytes[6] == b'.'
        && bytes[7].is_ascii_digit()
    {
        return Ok(ViewOnlyFormat::Pdf);
    }

    // PNG: 8-byte PNG signature followed immediately by 4-byte length + `IHDR` chunk type.
    if bytes.len() >= 16 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") && &bytes[12..16] == b"IHDR" {
        return Ok(ViewOnlyFormat::Png);
    }

    // JPEG: SOI (`FF D8`) + start of first marker (`FF <non-zero, non-FF marker>`).
    if bytes.len() >= 4
        && bytes[0] == 0xFF
        && bytes[1] == 0xD8
        && bytes[2] == 0xFF
        && bytes[3] != 0x00
        && bytes[3] != 0xFF
    {
        return Ok(ViewOnlyFormat::Jpeg);
    }

    // WebP: `RIFF` + 4-byte LE size + `WEBP` + known bitstream chunk (`VP8 `, `VP8L`, `VP8X`).
    if bytes.len() >= 16
        && &bytes[0..4] == b"RIFF"
        && &bytes[8..12] == b"WEBP"
        && matches!(&bytes[12..16], b"VP8 " | b"VP8L" | b"VP8X")
    {
        return Ok(ViewOnlyFormat::Webp);
    }

    Err(DesktopError::InvalidInput(
        "payload magic bytes do not match a valid .pdf, .png, .jpg, or .webp binary header"
            .to_owned(),
    ))
}

/// Validates parsed raster image dimensions against non-zero, maximum side length
/// ([`MAX_VIEW_ONLY_IMAGE_DIMENSION`]), and maximum decoded pixel area
/// ([`MAX_VIEW_ONLY_IMAGE_PIXELS`]) safety ceilings.
pub fn validate_image_dimensions(width: u32, height: u32) -> Result<ImageDimensions, DesktopError> {
    if width == 0 || height == 0 {
        return Err(DesktopError::InvalidInput(
            "view-only raster image declares zero width or height".to_owned(),
        ));
    }
    if width > MAX_VIEW_ONLY_IMAGE_DIMENSION || height > MAX_VIEW_ONLY_IMAGE_DIMENSION {
        return Err(DesktopError::InvalidInput(format!(
            "view-only raster image dimensions ({width}x{height}) exceed maximum side limit ({MAX_VIEW_ONLY_IMAGE_DIMENSION} px)"
        )));
    }
    let total_pixels = u64::from(width)
        .checked_mul(u64::from(height))
        .ok_or_else(|| {
            DesktopError::InvalidInput("view-only raster image pixel count overflow".to_owned())
        })?;
    if total_pixels > MAX_VIEW_ONLY_IMAGE_PIXELS {
        return Err(DesktopError::InvalidInput(format!(
            "view-only raster image pixel count ({total_pixels}) exceeds maximum safety budget ({MAX_VIEW_ONLY_IMAGE_PIXELS} pixels)"
        )));
    }
    Ok(ImageDimensions { width, height })
}

fn read_u16_be(bytes: &[u8], offset: usize) -> Result<u16, DesktopError> {
    let slice = bytes
        .get(offset..offset.saturating_add(2))
        .ok_or_else(|| DesktopError::InvalidInput("truncated binary image header".to_owned()))?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, DesktopError> {
    let slice = bytes
        .get(offset..offset.saturating_add(2))
        .ok_or_else(|| DesktopError::InvalidInput("truncated binary image header".to_owned()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Result<u32, DesktopError> {
    let slice = bytes
        .get(offset..offset.saturating_add(4))
        .ok_or_else(|| DesktopError::InvalidInput("truncated binary image header".to_owned()))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, DesktopError> {
    let slice = bytes
        .get(offset..offset.saturating_add(4))
        .ok_or_else(|| DesktopError::InvalidInput("truncated binary image header".to_owned()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u24_le(bytes: &[u8], offset: usize) -> Result<u32, DesktopError> {
    let slice = bytes
        .get(offset..offset.saturating_add(3))
        .ok_or_else(|| DesktopError::InvalidInput("truncated binary WebP header".to_owned()))?;
    Ok(u32::from(slice[0]) | (u32::from(slice[1]) << 8) | (u32::from(slice[2]) << 16))
}

/// Parses and validates PNG `IHDR` pixel dimensions without decoding pixel data.
pub fn parse_png_dimensions(bytes: &[u8]) -> Result<ImageDimensions, DesktopError> {
    if bytes.len() < 24
        || !bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.get(12..16) != Some(b"IHDR".as_slice())
    {
        return Err(DesktopError::InvalidInput(
            "malformed PNG header (missing signature or IHDR chunk)".to_owned(),
        ));
    }
    let ihdr_len = read_u32_be(bytes, 8)?;
    if ihdr_len != 13 {
        return Err(DesktopError::InvalidInput(format!(
            "invalid PNG IHDR chunk length ({ihdr_len}, expected 13)"
        )));
    }
    let width = read_u32_be(bytes, 16)?;
    let height = read_u32_be(bytes, 20)?;
    validate_image_dimensions(width, height)
}

/// Parses and validates JPEG Start-Of-Frame (`SOF0..SOF15`) pixel dimensions without
/// decoding scan data, bounding header marker iterations against adversarial payloads.
pub fn parse_jpeg_dimensions(bytes: &[u8]) -> Result<ImageDimensions, DesktopError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(DesktopError::InvalidInput(
            "malformed JPEG payload (missing SOI marker)".to_owned(),
        ));
    }

    let mut pos = 2_usize;
    let mut markers_seen = 0_usize;

    while pos < bytes.len() {
        if markers_seen >= MAX_JPEG_HEADER_MARKERS {
            return Err(DesktopError::InvalidInput(format!(
                "JPEG header exceeds maximum marker segment limit ({MAX_JPEG_HEADER_MARKERS})"
            )));
        }
        markers_seen += 1;

        if bytes[pos] != 0xFF {
            return Err(DesktopError::InvalidInput(
                "malformed JPEG marker stream".to_owned(),
            ));
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        let Some(&marker) = bytes.get(pos) else {
            return Err(DesktopError::InvalidInput(
                "truncated JPEG marker stream".to_owned(),
            ));
        };
        pos += 1;

        match marker {
            0x00 => {
                return Err(DesktopError::InvalidInput(
                    "unexpected byte-stuffed 0x00 in JPEG header".to_owned(),
                ));
            }
            0xD8 => {
                return Err(DesktopError::InvalidInput(
                    "unexpected nested JPEG SOI marker".to_owned(),
                ));
            }
            0xD9 | 0xDA => {
                return Err(DesktopError::InvalidInput(
                    "JPEG payload missing Start-Of-Frame (SOF) dimension header before scan/EOI"
                        .to_owned(),
                ));
            }
            0x01 | 0xD0..=0xD7 => {
                // Standalone restart/TEM markers have no length payload.
            }
            _ => {
                let seg_len = usize::from(read_u16_be(bytes, pos)?);
                if seg_len < 2 {
                    return Err(DesktopError::InvalidInput(
                        "invalid JPEG marker segment length (< 2)".to_owned(),
                    ));
                }
                let next_pos = pos.checked_add(seg_len).ok_or_else(|| {
                    DesktopError::InvalidInput("JPEG marker segment offset overflow".to_owned())
                })?;
                if next_pos > bytes.len() {
                    return Err(DesktopError::InvalidInput(
                        "truncated JPEG marker segment".to_owned(),
                    ));
                }

                // SOF markers exclude 0xC4 (DHT), 0xC8 (JPG), and 0xCC (DAC).
                let is_sof = matches!(
                    marker,
                    0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
                );
                if is_sof {
                    if seg_len < 7 {
                        return Err(DesktopError::InvalidInput(
                            "truncated JPEG SOF dimension segment".to_owned(),
                        ));
                    }
                    let height = u32::from(read_u16_be(bytes, pos + 3)?);
                    let width = u32::from(read_u16_be(bytes, pos + 5)?);
                    return validate_image_dimensions(width, height);
                }

                pos = next_pos;
            }
        }
    }

    Err(DesktopError::InvalidInput(
        "JPEG payload missing Start-Of-Frame (SOF) dimension header".to_owned(),
    ))
}

fn parse_webp_vp8_payload(payload: &[u8]) -> Result<ImageDimensions, DesktopError> {
    if payload.len() < 10 {
        return Err(DesktopError::InvalidInput(
            "truncated WebP VP8 frame header".to_owned(),
        ));
    }
    if (payload[0] & 0x01) != 0 {
        return Err(DesktopError::InvalidInput(
            "WebP VP8 payload must begin with a keyframe".to_owned(),
        ));
    }
    if payload.get(3..6) != Some([0x9D, 0x01, 0x2A].as_slice()) {
        return Err(DesktopError::InvalidInput(
            "invalid WebP VP8 start code".to_owned(),
        ));
    }
    let width = u32::from(read_u16_le(payload, 6)? & 0x3FFF);
    let height = u32::from(read_u16_le(payload, 8)? & 0x3FFF);
    validate_image_dimensions(width, height)
}

fn parse_webp_vp8l_payload(payload: &[u8]) -> Result<ImageDimensions, DesktopError> {
    if payload.len() < 5 || payload[0] != 0x2F {
        return Err(DesktopError::InvalidInput(
            "invalid or truncated WebP VP8L lossless header".to_owned(),
        ));
    }
    let bits = read_u32_le(payload, 1)?;
    let width = (bits & 0x3FFF).saturating_add(1);
    let height = ((bits >> 14) & 0x3FFF).saturating_add(1);
    validate_image_dimensions(width, height)
}

/// Parses and validates WebP (`VP8 `, `VP8L`, and `VP8X` + subchunks) pixel dimensions
/// without decoding pixel data.
#[allow(clippy::too_many_lines)]
pub fn parse_webp_dimensions(bytes: &[u8]) -> Result<ImageDimensions, DesktopError> {
    if bytes.len() < 20
        || bytes.get(0..4) != Some(b"RIFF".as_slice())
        || bytes.get(8..12) != Some(b"WEBP".as_slice())
    {
        return Err(DesktopError::InvalidInput(
            "malformed WebP RIFF header".to_owned(),
        ));
    }

    let chunk_tag = bytes
        .get(12..16)
        .ok_or_else(|| DesktopError::InvalidInput("truncated WebP chunk tag".to_owned()))?;
    let chunk_size = usize::try_from(read_u32_le(bytes, 16)?)
        .map_err(|_| DesktopError::InvalidInput("WebP chunk size overflow".to_owned()))?;

    match chunk_tag {
        b"VP8 " => {
            if chunk_size < 10 || bytes.len() < 30 {
                return Err(DesktopError::InvalidInput(
                    "truncated WebP VP8 chunk".to_owned(),
                ));
            }
            let payload = bytes
                .get(20..30)
                .ok_or_else(|| DesktopError::InvalidInput("truncated WebP VP8 chunk".to_owned()))?;
            parse_webp_vp8_payload(payload)
        }
        b"VP8L" => {
            if chunk_size < 5 || bytes.len() < 25 {
                return Err(DesktopError::InvalidInput(
                    "truncated WebP VP8L chunk".to_owned(),
                ));
            }
            let payload = bytes.get(20..25).ok_or_else(|| {
                DesktopError::InvalidInput("truncated WebP VP8L chunk".to_owned())
            })?;
            parse_webp_vp8l_payload(payload)
        }
        b"VP8X" => {
            if chunk_size != 10
                || 20_usize
                    .checked_add(chunk_size)
                    .is_none_or(|end| end > bytes.len())
            {
                return Err(DesktopError::InvalidInput(
                    "invalid or truncated WebP VP8X chunk".to_owned(),
                ));
            }
            let w_minus_1 = read_u24_le(bytes, 24)?;
            let h_minus_1 = read_u24_le(bytes, 27)?;
            let width = w_minus_1
                .checked_add(1)
                .ok_or_else(|| DesktopError::InvalidInput("WebP VP8X width overflow".to_owned()))?;
            let height = h_minus_1.checked_add(1).ok_or_else(|| {
                DesktopError::InvalidInput("WebP VP8X height overflow".to_owned())
            })?;
            let canvas_dims = validate_image_dimensions(width, height)?;

            // Defense-in-depth: inspect subsequent RIFF subchunks (up to MAX_WEBP_SUBCHUNKS)
            // so a VP8X container with a small canvas cannot hide an oversized VP8/VP8L/ANMF frame.
            let padded_vp8x = chunk_size
                .checked_add(chunk_size & 1)
                .and_then(|n| 20_usize.checked_add(n))
                .ok_or_else(|| {
                    DesktopError::InvalidInput("WebP VP8X subchunk offset overflow".to_owned())
                })?;
            let mut pos = padded_vp8x;
            let mut subchunks = 0_usize;
            while pos < bytes.len() {
                if subchunks >= MAX_WEBP_SUBCHUNKS {
                    return Err(DesktopError::InvalidInput(format!(
                        "WebP container exceeds maximum subchunk count ({MAX_WEBP_SUBCHUNKS})"
                    )));
                }
                subchunks += 1;
                if pos
                    .checked_add(8)
                    .is_none_or(|hdr_end| hdr_end > bytes.len())
                {
                    break;
                }
                let tag = &bytes[pos..pos + 4];
                let sub_size = usize::try_from(read_u32_le(bytes, pos + 4)?).map_err(|_| {
                    DesktopError::InvalidInput("WebP subchunk size overflow".to_owned())
                })?;
                let data_start = pos + 8;
                let data_end = data_start.checked_add(sub_size).ok_or_else(|| {
                    DesktopError::InvalidInput("WebP subchunk end overflow".to_owned())
                })?;
                if data_end > bytes.len() {
                    return Err(DesktopError::InvalidInput(
                        "truncated WebP subchunk payload".to_owned(),
                    ));
                }
                let sub_payload = &bytes[data_start..data_end];
                match tag {
                    b"VP8 " => {
                        let _ = parse_webp_vp8_payload(sub_payload)?;
                    }
                    b"VP8L" => {
                        let _ = parse_webp_vp8l_payload(sub_payload)?;
                    }
                    b"ANMF" => {
                        if sub_payload.len() < 16 {
                            return Err(DesktopError::InvalidInput(
                                "truncated WebP ANMF frame header".to_owned(),
                            ));
                        }
                        let fw = read_u24_le(sub_payload, 6)?.checked_add(1).ok_or_else(|| {
                            DesktopError::InvalidInput("WebP ANMF width overflow".to_owned())
                        })?;
                        let fh = read_u24_le(sub_payload, 9)?.checked_add(1).ok_or_else(|| {
                            DesktopError::InvalidInput("WebP ANMF height overflow".to_owned())
                        })?;
                        let _ = validate_image_dimensions(fw, fh)?;
                    }
                    _ => {}
                }
                pos = data_end.checked_add(sub_size & 1).ok_or_else(|| {
                    DesktopError::InvalidInput("WebP subchunk padding overflow".to_owned())
                })?;
            }

            Ok(canvas_dims)
        }
        _ => Err(DesktopError::InvalidInput(
            "unsupported WebP bitstream chunk".to_owned(),
        )),
    }
}

/// Enforces size bounds (`max_bytes`), extension/MIME agreement, binary magic-byte
/// verification, and raster image dimension/pixel safety ceilings before any decrypted
/// payload may cross the raw binary view-only IPC channel.
pub fn validate_view_only_payload_with_limit(
    virtual_path: &str,
    original_filename: &str,
    mime_hint: &str,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<ViewOnlyFormat, DesktopError> {
    if bytes.len() > max_bytes {
        return Err(DesktopError::InvalidInput(format!(
            "view-only payload exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }

    let meta_format = validate_view_only_metadata(virtual_path, original_filename, mime_hint)?;
    if meta_format == ViewOnlyFormat::Markdown {
        let md_max = max_bytes.min(crate::editor_runtime::DEFAULT_MAX_EDITOR_DOCUMENT_BYTES);
        if bytes.len() > md_max {
            return Err(DesktopError::InvalidInput(format!(
                "view-only markdown payload exceeds maximum allowed size of {md_max} bytes"
            )));
        }
        if bytes.contains(&0) {
            return Err(DesktopError::InvalidInput(
                "view-only markdown payload cannot contain NUL bytes".to_owned(),
            ));
        }
        if std::str::from_utf8(bytes).is_err() {
            return Err(DesktopError::InvalidInput(
                "view-only markdown payload is not valid UTF-8".to_owned(),
            ));
        }
        if detect_magic_format(bytes).is_ok() {
            return Err(DesktopError::InvalidInput(
                "view-only markdown payload cannot start with a binary document magic header"
                    .to_owned(),
            ));
        }
        return Ok(ViewOnlyFormat::Markdown);
    }

    let magic_format = detect_magic_format(bytes)?;
    if meta_format != magic_format {
        return Err(DesktopError::InvalidInput(format!(
            "payload magic bytes ({}) do not match declared document format ({})",
            magic_format.canonical_mime(),
            meta_format.canonical_mime(),
        )));
    }

    match magic_format {
        ViewOnlyFormat::Png => {
            let _ = parse_png_dimensions(bytes)?;
        }
        ViewOnlyFormat::Jpeg => {
            let _ = parse_jpeg_dimensions(bytes)?;
        }
        ViewOnlyFormat::Webp => {
            let _ = parse_webp_dimensions(bytes)?;
        }
        ViewOnlyFormat::Pdf | ViewOnlyFormat::Markdown => {}
    }

    Ok(magic_format)
}

/// Enforces [`MAX_VIEW_ONLY_PAYLOAD_BYTES`], extension/MIME agreement, and binary
/// magic-byte verification before any decrypted payload may cross the raw binary
/// view-only IPC channel.
pub fn validate_view_only_payload(
    virtual_path: &str,
    original_filename: &str,
    mime_hint: &str,
    bytes: &[u8],
) -> Result<ViewOnlyFormat, DesktopError> {
    validate_view_only_payload_with_limit(
        virtual_path,
        original_filename,
        mime_hint,
        bytes,
        MAX_VIEW_ONLY_PAYLOAD_BYTES,
    )
}

// ---------------------------------------------------------------------------
// IPC DTOs
// ---------------------------------------------------------------------------

/// Request identifying an open Rust-side document session for view-only operations.
#[derive(Debug, Clone, Deserialize)]
pub struct ViewOnlyDocumentRequest {
    /// Unique Rust-side document session identifier from `open_document_session`.
    pub document_session_id: Uuid,
    /// Optional expected active desktop authentication session ID for continuity enforcement.
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

/// Enforced view-only Data Leak Prevention (DLP) policy exported to the `WebView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ViewOnlyDlpPolicyDto {
    /// Blocks `Ctrl/Cmd+S` save shortcuts.
    pub block_save: bool,
    /// Blocks `Ctrl/Cmd+P`, `window.print()`, `beforeprint`, and `@media print`.
    pub block_print: bool,
    /// Blocks right-click / keyboard context menus.
    pub block_context_menu: bool,
    /// Blocks clipboard copy/cut events and shortcuts.
    pub block_clipboard: bool,
    /// Blocks drag-and-drop exfiltration of canvas or text elements.
    pub block_drag_drop: bool,
    /// Blocks text selection inside the viewer stage.
    pub block_selection: bool,
    /// True in production/release builds (`!cfg!(debug_assertions)`), disabling `WebView` `DevTools`.
    pub devtools_disabled: bool,
    /// Mandates immediate `Uint8Array.fill(0)` + canvas/WebGL clear + Rust zeroization on close.
    pub zeroize_on_close: bool,
    /// Guarantees closing a view-only session performs zero filesystem or storage writes.
    pub zero_disk_writes: bool,
}

impl ViewOnlyDlpPolicyDto {
    /// Returns the active DLP policy for the current build profile.
    #[must_use]
    pub const fn for_current_build() -> Self {
        Self::for_profile(cfg!(debug_assertions))
    }

    /// Deterministic constructor parameterized by `is_debug_build` for testing both
    /// debug and production/release `DevTools` enforcement policies.
    #[must_use]
    pub const fn for_profile(is_debug_build: bool) -> Self {
        Self {
            block_save: true,
            block_print: true,
            block_context_menu: true,
            block_clipboard: true,
            block_drag_drop: true,
            block_selection: true,
            devtools_disabled: !is_debug_build,
            zeroize_on_close: true,
            zero_disk_writes: true,
        }
    }
}

/// Non-secret verified descriptor returned before transferring raw binary payload bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewOnlyDocumentDescriptorDto {
    /// Rust-side document session identifier.
    pub document_session_id: Uuid,
    /// Opaque workspace identifier.
    pub workspace_id: String,
    /// Opaque resource identifier.
    pub resource_id: String,
    /// Decrypted display filename.
    pub display_name: String,
    /// Decrypted virtual document path.
    pub virtual_path: String,
    /// Verified canonical MIME type (`application/pdf`, `image/png`, `image/jpeg`, `image/webp`).
    pub mime_type: String,
    /// Verified view-only format enum.
    pub format: ViewOnlyFormat,
    /// Target `WebView` rendering pipeline (`pdfjs_canvas` or `webgl_canvas`).
    pub renderer_kind: String,
    /// Exact plaintext length in bytes.
    pub byte_length: u64,
    /// Lowercase hex SHA-256 digest of the decrypted plaintext.
    pub plaintext_sha256: String,
    /// Verified server capability access mode (`view_only` or `editable`).
    pub access_mode: CapabilityAccessMode,
    /// Whether dynamic watermarking is mandated by policy.
    pub watermark_required: bool,
    /// Optional policy watermark label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark_label: Option<String>,
    /// Active view-only DLP lockdown policy.
    pub dlp_policy: ViewOnlyDlpPolicyDto,
}

/// Structured confirmation returned after closing and scrubbing a view-only document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct CloseViewOnlyDocumentResponseDto {
    /// Closed Rust-side document session identifier.
    pub document_session_id: Uuid,
    /// Always `true` when the Rust document session was closed and zeroized.
    pub closed: bool,
    /// Whether an active [`ViewerState`] record was cleared for this document.
    pub viewer_session_cleared: bool,
    /// Number of registered [`veil_crypto::Purgeable`] targets scrubbed on close.
    pub purged_targets: usize,
    /// Remaining open Rust-side document sessions in [`DesktopAppState`].
    pub remaining_open_sessions: usize,
    /// Remaining tracked view-only render sessions in [`ViewerState`].
    pub remaining_viewer_sessions: usize,
    /// Confirms zero filesystem writes occurred during view-only closure.
    pub zero_filesystem_writes: bool,
    /// Confirms zero `StorageBackend` put/delete/sync events occurred during view-only closure.
    pub zero_storage_sync_events: bool,
}

// ---------------------------------------------------------------------------
// Managed ViewerState (Metadata Only — ZERO Plaintext Cached)
// ---------------------------------------------------------------------------

/// Non-secret metadata tracking an active `WebView` render session.
///
/// Plaintext bytes are NEVER stored in [`ActiveViewerSession`] or [`ViewerState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveViewerSession {
    /// Associated Rust document session identifier.
    pub document_session_id: Uuid,
    /// Authenticated desktop session identifier that opened this view.
    pub auth_session_id: Uuid,
    /// Verified view-only document format.
    pub format: ViewOnlyFormat,
    /// Verified canonical MIME type.
    pub mime_type: String,
    /// Exact decrypted byte length.
    pub byte_length: u64,
    /// Number of raw binary IPC payload deliveries served for this session.
    pub payload_fetches: u64,
    /// Timestamp when the view-only session was registered.
    pub opened_at: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct ViewerStateInner {
    sessions: BTreeMap<Uuid, ActiveViewerSession>,
    total_purges: u64,
    total_cleared_entries: usize,
}

/// Tauri-managed registry of active view-only rendering sessions.
///
/// Holds ONLY non-secret session metadata & audit counters (never plaintext bytes)
/// and registers a [`veil_crypto::PurgeRegistry`] hook so lock, logout, workspace
/// switch, window close, and app exit automatically clear all tracked viewer records.
#[derive(Debug, Default)]
pub struct ViewerState {
    inner: Mutex<ViewerStateInner>,
}

impl ViewerState {
    /// Creates an empty [`ViewerState`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or refreshes a verified view-only session record.
    pub fn register_or_refresh(&self, record: ActiveViewerSession) {
        let mut inner = lock_unpoisoned(&self.inner);
        if let Some(existing) = inner.sessions.get_mut(&record.document_session_id) {
            existing.auth_session_id = record.auth_session_id;
            existing.format = record.format;
            existing.mime_type = record.mime_type;
            existing.byte_length = record.byte_length;
        } else {
            inner.sessions.insert(record.document_session_id, record);
        }
    }

    /// Records a verified raw binary payload fetch against an active viewer session.
    pub fn record_payload_fetch(
        &self,
        document_session_id: Uuid,
        auth_session_id: Uuid,
        format: ViewOnlyFormat,
        byte_length: u64,
        now: DateTime<Utc>,
    ) {
        let mut inner = lock_unpoisoned(&self.inner);
        let entry = inner
            .sessions
            .entry(document_session_id)
            .or_insert_with(|| ActiveViewerSession {
                document_session_id,
                auth_session_id,
                format,
                mime_type: format.canonical_mime().to_owned(),
                byte_length,
                payload_fetches: 0,
                opened_at: now,
            });
        entry.auth_session_id = auth_session_id;
        entry.format = format;
        format.canonical_mime().clone_into(&mut entry.mime_type);
        entry.byte_length = byte_length;
        entry.payload_fetches = entry.payload_fetches.saturating_add(1);
    }

    /// Removes a single viewer session record, returning `(was_present, remaining_count)`.
    #[must_use]
    pub fn remove_session(&self, document_session_id: Uuid) -> (bool, usize) {
        let mut inner = lock_unpoisoned(&self.inner);
        let was_present = inner.sessions.remove(&document_session_id).is_some();
        if was_present {
            inner.total_cleared_entries = inner.total_cleared_entries.saturating_add(1);
        }
        (was_present, inner.sessions.len())
    }

    /// Clears all tracked viewer sessions (invoked by `PurgeRegistry` lifecycle hooks).
    #[must_use]
    pub fn clear_all(&self) -> usize {
        let mut inner = lock_unpoisoned(&self.inner);
        let cleared = inner.sessions.len();
        inner.sessions.clear();
        inner.total_purges = inner.total_purges.saturating_add(1);
        inner.total_cleared_entries = inner.total_cleared_entries.saturating_add(cleared);
        cleared
    }

    /// Returns the number of currently tracked active view-only sessions.
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        lock_unpoisoned(&self.inner).sessions.len()
    }

    /// Returns `true` if `document_session_id` is currently tracked in [`ViewerState`].
    #[must_use]
    pub fn contains(&self, document_session_id: Uuid) -> bool {
        lock_unpoisoned(&self.inner)
            .sessions
            .contains_key(&document_session_id)
    }

    /// Returns the cumulative number of `PurgeRegistry` purge hook invocations observed.
    #[must_use]
    pub fn total_purge_events(&self) -> u64 {
        lock_unpoisoned(&self.inner).total_purges
    }

    /// Returns a snapshot of an active viewer session record, if present.
    #[must_use]
    pub fn get_session(&self, document_session_id: Uuid) -> Option<ActiveViewerSession> {
        lock_unpoisoned(&self.inner)
            .sessions
            .get(&document_session_id)
            .cloned()
    }
}

/// Registers lifecycle purge hooks on `state` so lock, logout, window close,
/// application exit, and display-capture protection loss automatically clear
/// all [`ViewerState`] records.
pub fn attach_viewer_purge_hook(state: &DesktopAppState, viewer: &Arc<ViewerState>) -> u64 {
    let weak_viewer = Arc::downgrade(viewer);
    state.register_document_close_hook(move |doc_id| {
        if let Some(v) = weak_viewer.upgrade() {
            let (was_present, _) = v.remove_session(doc_id);
            if was_present {
                tracing::debug!(
                    document_session_id = %doc_id,
                    "cleared view-only viewer session record via per-document close hook"
                );
                return 1;
            }
        }
        0
    });

    let viewer_for_display_loss = Arc::clone(viewer);
    state.register_document_loss_hook(move || {
        let cleared = viewer_for_display_loss.clear_all();
        tracing::debug!(
            cleared_viewer_sessions = cleared,
            "cleared view-only viewer session registry on display-capture protection loss"
        );
        cleared
    });

    let viewer_ref = Arc::clone(viewer);
    state
        .session_purge_registry()
        .register_hook(move |_reason| {
            let cleared = viewer_ref.clear_all();
            tracing::debug!(
                cleared_viewer_sessions = cleared,
                "cleared view-only viewer session registry via PurgeRegistry hook"
            );
        })
}

// ---------------------------------------------------------------------------
// Core Testable Service Operations
// ---------------------------------------------------------------------------

/// Validates an open Rust document session for view-only rendering (checking active
/// session continuity, capability claim expiry, extension/MIME metadata, and actual
/// payload magic bytes without copying the full plaintext) and registers it atomically
/// in [`ViewerState`] under canonical lock order (`session` -> `active_documents` ->
/// `viewer`).
pub fn open_view_only_descriptor_inner(
    state: &DesktopAppState,
    viewer: &ViewerState,
    request: &ViewOnlyDocumentRequest,
) -> Result<ViewOnlyDocumentDescriptorDto, DesktopError> {
    open_view_only_descriptor_with_limit_inner(state, viewer, request, MAX_VIEW_ONLY_PAYLOAD_BYTES)
}

/// Limit-parameterized companion to [`open_view_only_descriptor_inner`] for deterministic
/// oversized-payload boundary testing.
pub fn open_view_only_descriptor_with_limit_inner(
    state: &DesktopAppState,
    viewer: &ViewerState,
    request: &ViewOnlyDocumentRequest,
    max_bytes: usize,
) -> Result<ViewOnlyDocumentDescriptorDto, DesktopError> {
    let now = state.now();
    let (_auth_session_id, (summary, format)) = state.with_active_document_plaintext(
        request.document_session_id,
        request.expected_session_id,
        |auth_session_id, summary, bytes| {
            let format = validate_view_only_payload_with_limit(
                &summary.virtual_path,
                &summary.original_filename,
                &summary.mime_hint,
                bytes,
                max_bytes,
            )?;

            // Register inside the `session` -> `active_documents` lock scope so a concurrent
            // `lock_session`, `logout`, or window/app purge (which drops `session` and
            // `active_documents` before running `PurgeRegistry` hooks) cannot race with
            // `ViewerState::clear_all()`.
            viewer.register_or_refresh(ActiveViewerSession {
                document_session_id: summary.document_session_id,
                auth_session_id,
                format,
                mime_type: format.canonical_mime().to_owned(),
                byte_length: summary.plaintext_bytes,
                payload_fetches: 0,
                opened_at: now,
            });

            Ok((summary.clone(), format))
        },
    )?;

    tracing::info!(
        document_session_id = %summary.document_session_id,
        format = ?format,
        byte_length = summary.plaintext_bytes,
        "verified view-only document descriptor for secure renderer"
    );

    Ok(ViewOnlyDocumentDescriptorDto {
        document_session_id: summary.document_session_id,
        workspace_id: summary.workspace_id,
        resource_id: summary.resource_id,
        display_name: summary.original_filename,
        virtual_path: summary.virtual_path,
        mime_type: format.canonical_mime().to_owned(),
        format,
        renderer_kind: format.renderer_kind().to_owned(),
        byte_length: summary.plaintext_bytes,
        plaintext_sha256: summary.plaintext_sha256,
        access_mode: summary.access_mode,
        watermark_required: summary.watermark_required,
        watermark_label: summary.watermark_label,
        dlp_policy: ViewOnlyDlpPolicyDto::for_current_build(),
    })
}

/// Validates active session continuity, size bounds, and binary magic headers *before*
/// allocating any staging buffer, then streams the decrypted view-only document strictly
/// as raw binary bytes inside [`tauri::ipc::Response`] (`InvokeResponseBody::Raw(Vec<u8>)`).
///
/// # Memory Hygiene
/// - Source plaintext remains swap-pinned in `ActiveDocumentSession`'s
///   `SharedSecretHandle<ZeroizingPlaintext>`, tracked by its dedicated `PurgeRegistry`.
/// - Validation executes directly against the locked plaintext slice so rejected or
///   oversized (`> MAX_VIEW_ONLY_PAYLOAD_BYTES`) payloads allocate **0 bytes**.
/// - Valid payloads are copied once into [`Zeroizing<Vec<u8>>`] and moved without a
///   second copy (`std::mem::take`) into [`tauri::ipc::Response::new`] only after all
///   fallible steps succeed; any error path still zeroizes the staging buffer on drop.
/// - No Base64, JSON serialization, temporary files, or [`ViewerState`] plaintext
///   caches are ever created.
pub fn fetch_view_only_payload_inner(
    state: &DesktopAppState,
    viewer: &ViewerState,
    request: &ViewOnlyDocumentRequest,
) -> Result<tauri::ipc::Response, DesktopError> {
    fetch_view_only_payload_with_limit_inner(state, viewer, request, MAX_VIEW_ONLY_PAYLOAD_BYTES)
}

/// Limit-parameterized companion to [`fetch_view_only_payload_inner`] for deterministic
/// oversized-payload boundary testing.
pub fn fetch_view_only_payload_with_limit_inner(
    state: &DesktopAppState,
    viewer: &ViewerState,
    request: &ViewOnlyDocumentRequest,
    max_bytes: usize,
) -> Result<tauri::ipc::Response, DesktopError> {
    let now = state.now();
    // Clone shared `Arc<WatermarkState>` BEFORE entering `with_active_document_plaintext`
    // so `DesktopAppState::watermark_state` lock never nests under `session`/`active_documents`.
    let watermark = state.watermark_state();
    let (_auth_session_id, (summary, format, mut staging)) = state.with_active_document_plaintext(
        request.document_session_id,
        request.expected_session_id,
        |auth_session_id, summary, bytes| {
            // Enforce mandatory `#44` server-verified watermark & fail-closed state
            // BEFORE copying any plaintext bytes into a heap staging buffer.
            watermark.ensure_document_watermark_verified_for_summary(
                auth_session_id,
                summary,
                now,
                true,
            )?;

            // Validate size, metadata, and magic bytes BEFORE allocating any heap copy.
            let format = validate_view_only_payload_with_limit(
                &summary.virtual_path,
                &summary.original_filename,
                &summary.mime_hint,
                bytes,
                max_bytes,
            )?;

            // Single validated staging copy wrapped in Zeroizing<Vec<u8>>.
            let staging = Zeroizing::new(bytes.to_vec());
            let byte_length = u64::try_from(staging.len()).unwrap_or(u64::MAX);

            // Record inside the `session` -> `active_documents` lock scope to eliminate
            // concurrent lock/logout/purge races against `ViewerState::clear_all()`.
            viewer.record_payload_fetch(
                summary.document_session_id,
                auth_session_id,
                format,
                byte_length,
                now,
            );

            Ok((summary.clone(), format, staging))
        },
    )?;

    let byte_length = u64::try_from(staging.len()).unwrap_or(u64::MAX);

    tracing::info!(
        document_session_id = %summary.document_session_id,
        format = ?format,
        byte_length = byte_length,
        "dispatched raw binary view-only payload via tauri::ipc::Response"
    );

    // All fallible steps have succeeded: move the single validated buffer into Tauri's
    // owned raw IPC response frame with zero double-copy overhead.
    let raw_frame = std::mem::take(&mut *staging);
    drop(staging);

    Ok(tauri::ipc::Response::new(raw_frame))
}

/// Closes a view-only document session, removes its [`ViewerState`] entry, and
/// immediately triggers [`DesktopAppState::close_document_session`]
/// (`PurgeRegistry::on_file_close()`) with ZERO filesystem writes and ZERO
/// `StorageBackend` operations.
pub fn close_view_only_document_inner(
    state: &DesktopAppState,
    viewer: &ViewerState,
    request: &ViewOnlyDocumentRequest,
) -> Result<CloseViewOnlyDocumentResponseDto, DesktopError> {
    // Capture whether `ViewerState` tracked this document BEFORE `close_document_session`
    // triggers the per-document close hook that removes it.
    let was_tracked_before_close = viewer.contains(request.document_session_id);
    // Close the Rust document session first so no concurrent `open_view_only_descriptor`
    // or `fetch_view_only_payload` can re-insert into `ViewerState`, then always clear
    // any remaining `ViewerState` entry before propagating any error.
    let close_result = state.close_document_session(request.document_session_id);
    let (removed_after_close, remaining_viewer_sessions) =
        viewer.remove_session(request.document_session_id);
    let viewer_session_cleared = was_tracked_before_close || removed_after_close;
    let close_res = close_result?;

    tracing::info!(
        document_session_id = %request.document_session_id,
        viewer_session_cleared = viewer_session_cleared,
        purged_targets = close_res.purged_targets,
        "closed view-only document session with zero disk or storage writes"
    );

    Ok(CloseViewOnlyDocumentResponseDto {
        document_session_id: close_res.document_session_id,
        closed: close_res.closed,
        viewer_session_cleared,
        purged_targets: close_res.purged_targets,
        remaining_open_sessions: close_res.remaining_open_sessions,
        remaining_viewer_sessions,
        zero_filesystem_writes: true,
        zero_storage_sync_events: true,
    })
}

// ---------------------------------------------------------------------------
// Tauri v2 IPC Command Handlers
// ---------------------------------------------------------------------------

/// Returns verified non-secret format, MIME, watermark, and DLP metadata for an
/// open view-only document session prior to fetching its raw binary payload.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn open_view_only_descriptor(
    state: State<'_, Arc<DesktopAppState>>,
    viewer: State<'_, Arc<ViewerState>>,
    request: ViewOnlyDocumentRequest,
) -> Result<ViewOnlyDocumentDescriptorDto, DesktopError> {
    open_view_only_descriptor_inner(&state, &viewer, &request)
}

/// Streams the decrypted view-only document payload strictly as raw binary bytes
/// (`ArrayBuffer` in `WebView`) via [`tauri::ipc::Response`].
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn fetch_view_only_payload(
    state: State<'_, Arc<DesktopAppState>>,
    viewer: State<'_, Arc<ViewerState>>,
    request: ViewOnlyDocumentRequest,
) -> Result<tauri::ipc::Response, DesktopError> {
    fetch_view_only_payload_inner(&state, &viewer, &request)
}

/// Closes a view-only document session, clears its [`ViewerState`] record, and
/// invokes immediate Rust `PurgeRegistry::on_file_close()` zeroization with zero
/// filesystem or storage backend writes.
#[tauri::command]
#[allow(clippy::needless_pass_by_value)]
pub fn close_view_only_document(
    state: State<'_, Arc<DesktopAppState>>,
    viewer: State<'_, Arc<ViewerState>>,
    request: ViewOnlyDocumentRequest,
) -> Result<CloseViewOnlyDocumentResponseDto, DesktopError> {
    close_view_only_document_inner(&state, &viewer, &request)
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SAMPLE_PDF: &[u8] = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<<>>\nendobj\n%%EOF\n";
    const SAMPLE_PNG: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
        0x00, 0x00, 0x00, 0x0D, // IHDR length
        b'I', b'H', b'D', b'R', // IHDR chunk
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    ];
    const SAMPLE_JPEG: &[u8] = &[
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01,
        0x01, 0x11, 0x00, 0xFF, 0xD9,
    ];
    const SAMPLE_WEBP: &[u8] = b"RIFF\x11\x00\x00\x00WEBPVP8L\x05\x00\x00\x00\x2f\x00\x00\x00\x00";

    #[test]
    fn validates_all_supported_formats_and_magic_headers() {
        assert_eq!(
            validate_view_only_payload("/Docs/memo.pdf", "memo.pdf", "application/pdf", SAMPLE_PDF)
                .unwrap(),
            ViewOnlyFormat::Pdf
        );
        assert_eq!(
            validate_view_only_payload("/Img/diagram.PNG", "diagram.PNG", "image/png", SAMPLE_PNG)
                .unwrap(),
            ViewOnlyFormat::Png
        );
        assert_eq!(
            validate_view_only_payload("/Img/photo.jpg", "photo.jpg", "image/jpeg", SAMPLE_JPEG)
                .unwrap(),
            ViewOnlyFormat::Jpeg
        );
        assert_eq!(
            validate_view_only_payload(
                "/Img/photo.jpeg",
                "photo.jpeg",
                "image/jpeg; charset=binary",
                SAMPLE_JPEG
            )
            .unwrap(),
            ViewOnlyFormat::Jpeg
        );
        assert_eq!(
            validate_view_only_payload(
                "/Img/banner.webp",
                "banner.webp",
                "image/webp",
                SAMPLE_WEBP
            )
            .unwrap(),
            ViewOnlyFormat::Webp
        );
    }

    #[test]
    fn rejects_unsupported_extensions_and_mime_types() {
        for (path, name, mime, bytes) in [
            (
                "/Docs/report.docx",
                "report.docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                b"PK\x03\x04dummy".as_slice(),
            ),
            ("/Docs/notes.txt", "notes.txt", "text/plain", b"hello"),
            (
                "/Docs/page.html",
                "page.html",
                "text/html",
                b"<html><script>alert(1)</script></html>",
            ),
            (
                "/Img/vector.svg",
                "vector.svg",
                "image/svg+xml",
                b"<svg xmlns='http://www.w3.org/2000/svg'></svg>",
            ),
            ("/Docs/noext", "noext", "application/pdf", SAMPLE_PDF),
            ("/Docs/.pdf", ".pdf", "application/pdf", SAMPLE_PDF),
            (".pdf", ".pdf", "application/pdf", SAMPLE_PDF),
            ("/Img/.png", ".png", "image/png", SAMPLE_PNG),
        ] {
            let err = validate_view_only_payload(path, name, mime, bytes).unwrap_err();
            assert!(
                matches!(err, DesktopError::InvalidInput(_)),
                "expected InvalidInput for {name}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_empty_stem_dotfiles_and_oversized_payloads() {
        assert_eq!(extract_extension(".pdf"), None);
        assert_eq!(extract_extension("/Docs/.pdf"), None);
        assert_eq!(extract_extension("report."), None);
        assert_eq!(extract_extension("/Docs/report.pdf"), Some("pdf"));
        assert_eq!(extract_extension("/Docs/.hidden.pdf"), Some("pdf"));

        // Exceeding MAX_VIEW_ONLY_PAYLOAD_BYTES must be rejected immediately.
        let mut oversized = vec![0u8; MAX_VIEW_ONLY_PAYLOAD_BYTES + 1];
        oversized[..SAMPLE_PDF.len()].copy_from_slice(SAMPLE_PDF);
        let err =
            validate_view_only_payload("/Docs/huge.pdf", "huge.pdf", "application/pdf", &oversized)
                .unwrap_err();
        assert!(matches!(err, DesktopError::InvalidInput(_)));

        // Boundary check with small custom limit.
        let limit_err = validate_view_only_payload_with_limit(
            "/Docs/memo.pdf",
            "memo.pdf",
            "application/pdf",
            SAMPLE_PDF,
            SAMPLE_PDF.len() - 1,
        )
        .unwrap_err();
        assert!(matches!(limit_err, DesktopError::InvalidInput(_)));
    }

    #[test]
    fn rejects_spoofed_magic_bytes_and_truncated_headers() {
        // Spoofed PDF containing HTML
        let html_as_pdf = validate_view_only_payload(
            "/Docs/evil.pdf",
            "evil.pdf",
            "application/pdf",
            b"<html><body>not a pdf</body></html>",
        );
        assert!(matches!(html_as_pdf, Err(DesktopError::InvalidInput(_))));

        // PNG bytes disguised as PDF
        let png_as_pdf = validate_view_only_payload(
            "/Docs/wrong.pdf",
            "wrong.pdf",
            "application/pdf",
            SAMPLE_PNG,
        );
        assert!(matches!(png_as_pdf, Err(DesktopError::InvalidInput(_))));

        // Mismatched MIME vs extension
        let mime_mismatch =
            validate_view_only_payload("/Img/pic.png", "pic.png", "image/jpeg", SAMPLE_PNG);
        assert!(matches!(mime_mismatch, Err(DesktopError::InvalidInput(_))));

        // Mismatched virtual_path vs original_filename extension
        let path_mismatch =
            validate_view_only_payload("/Img/pic.jpg", "pic.png", "image/png", SAMPLE_PNG);
        assert!(matches!(path_mismatch, Err(DesktopError::InvalidInput(_))));

        // Truncated headers
        for (name, mime, truncated) in [
            ("t.pdf", "application/pdf", b"%PDF-".as_slice()),
            ("t.png", "image/png", b"\x89PNG\r\n\x1a\n".as_slice()),
            ("t.jpg", "image/jpeg", &[0xFF, 0xD8, 0xFF]),
            ("t.webp", "image/webp", b"RIFF\x00\x00\x00\x00WEBP"),
            ("empty.pdf", "application/pdf", b""),
        ] {
            let res = validate_view_only_payload(&format!("/{name}"), name, mime, truncated);
            assert!(
                matches!(res, Err(DesktopError::InvalidInput(_))),
                "expected truncated {name} to fail, got {res:?}"
            );
        }
    }

    #[test]
    fn dlp_policy_disables_devtools_in_release_profile() {
        let release = ViewOnlyDlpPolicyDto::for_profile(false);
        assert!(release.devtools_disabled);
        assert!(release.block_save);
        assert!(release.block_print);
        assert!(release.block_context_menu);
        assert!(release.block_clipboard);
        assert!(release.block_drag_drop);
        assert!(release.block_selection);
        assert!(release.zeroize_on_close);
        assert!(release.zero_disk_writes);

        let debug = ViewOnlyDlpPolicyDto::for_profile(true);
        assert!(!debug.devtools_disabled);
        assert!(debug.block_save);
        assert!(debug.block_print);
    }

    #[test]
    fn viewer_state_tracks_and_clears_sessions_without_caching_plaintext() {
        let state = ViewerState::new();
        let doc_id = Uuid::new_v4();
        let auth_id = Uuid::new_v4();
        let now = Utc::now();

        state.register_or_refresh(ActiveViewerSession {
            document_session_id: doc_id,
            auth_session_id: auth_id,
            format: ViewOnlyFormat::Pdf,
            mime_type: "application/pdf".to_owned(),
            byte_length: 128,
            payload_fetches: 0,
            opened_at: now,
        });
        assert_eq!(state.active_session_count(), 1);
        assert!(state.contains(doc_id));

        state.record_payload_fetch(doc_id, auth_id, ViewOnlyFormat::Pdf, 128, now);
        assert_eq!(state.get_session(doc_id).unwrap().payload_fetches, 1);

        let cleared = state.clear_all();
        assert_eq!(cleared, 1);
        assert_eq!(state.active_session_count(), 0);
        assert_eq!(state.total_purge_events(), 1);
    }

    #[test]
    fn validates_view_only_markdown_and_rejects_spoofed_or_non_markdown_payloads() {
        let md = validate_view_only_payload(
            "/Engineering/Readme.md",
            "Readme.md",
            "text/markdown",
            b"# Engineering Wiki\n\n- [x] Ready\n",
        )
        .expect("valid .md payload should pass");
        assert_eq!(md, ViewOnlyFormat::Markdown);
        assert_eq!(md.canonical_mime(), "text/markdown");
        assert_eq!(md.renderer_kind(), "markdown_wiki");

        let markdown_ext = validate_view_only_payload(
            "/Guides/Runbook.markdown",
            "Runbook.markdown",
            "text/plain",
            b"# Runbook\n",
        )
        .expect(".markdown with text/plain hint should pass");
        assert_eq!(markdown_ext, ViewOnlyFormat::Markdown);

        let x_md = validate_view_only_payload(
            "/Guides/Legacy.md",
            "Legacy.md",
            "text/x-markdown; charset=utf-8",
            b"",
        )
        .expect("empty valid UTF-8 .md should pass");
        assert_eq!(x_md, ViewOnlyFormat::Markdown);

        // `.txt`, `.html`, `.svg`, and dotfiles must remain rejected.
        for (path, name, mime, bytes) in [
            (
                "/Docs/notes.txt",
                "notes.txt",
                "text/plain",
                b"hello".as_slice(),
            ),
            (
                "/Docs/evil.html",
                "evil.html",
                "text/html",
                b"<h1>hi</h1>".as_slice(),
            ),
            (
                "/Docs/vec.svg",
                "vec.svg",
                "image/svg+xml",
                b"<svg/>".as_slice(),
            ),
            ("/.md", ".md", "text/markdown", b"# dotfile".as_slice()),
            (
                "/..markdown",
                "..markdown",
                "text/markdown",
                b"# dotfile".as_slice(),
            ),
            (
                "/Docs/page.md",
                "page.md",
                "text/html",
                b"# bad mime".as_slice(),
            ),
            (
                "/Docs/page.md",
                "page.md",
                "application/pdf",
                b"# bad mime".as_slice(),
            ),
            (
                "/Docs/nul.md",
                "nul.md",
                "text/markdown",
                b"# hi\0there".as_slice(),
            ),
            (
                "/Docs/badutf8.md",
                "badutf8.md",
                "text/markdown",
                &[0xFF, 0xFE, 0xFD],
            ),
            ("/Docs/spoof.md", "spoof.md", "text/markdown", SAMPLE_PNG),
            (
                "/Docs/spoof_pdf.md",
                "spoof_pdf.md",
                "text/markdown",
                SAMPLE_PDF,
            ),
        ] {
            let res = validate_view_only_payload(path, name, mime, bytes);
            assert!(
                matches!(res, Err(DesktopError::InvalidInput(_))),
                "expected {path} ({mime}) to be rejected, got {res:?}"
            );
        }
    }

    #[test]
    fn rejects_dotfile_control_char_and_extensionless_virtual_path_bypasses() {
        for (path, name, mime, bytes) in [
            ("/.md", "good.md", "text/markdown", b"# hi".as_slice()),
            ("/..md", "good.md", "text/markdown", b"# hi".as_slice()),
            (
                "/Docs/evil\0.md",
                "good.md",
                "text/markdown",
                b"# hi".as_slice(),
            ),
            (
                "/Docs/evil\n.md",
                "good.md",
                "text/markdown",
                b"# hi".as_slice(),
            ),
            (
                "/Docs/evil_noext",
                "good.md",
                "text/markdown",
                b"# hi".as_slice(),
            ),
            (
                "/Docs/evil_noext",
                "good.pdf",
                "application/pdf",
                SAMPLE_PDF,
            ),
            ("/\0", "good.pdf", "application/pdf", SAMPLE_PDF),
        ] {
            let res = validate_view_only_payload(path, name, mime, bytes);
            assert!(
                matches!(res, Err(DesktopError::InvalidInput(_))),
                "expected virtual_path `{path:?}` with filename `{name}` to be rejected, got {res:?}"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rejects_oversized_png_jpeg_and_webp_raster_dimensions_before_ipc() {
        // PNG helper builder
        let make_png = |ihdr_len: u32, w: u32, h: u32| -> Vec<u8> {
            let mut out = Vec::from(b"\x89PNG\r\n\x1a\n".as_slice());
            out.extend_from_slice(&ihdr_len.to_be_bytes());
            out.extend_from_slice(b"IHDR");
            out.extend_from_slice(&w.to_be_bytes());
            out.extend_from_slice(&h.to_be_bytes());
            out
        };

        assert!(
            validate_view_only_payload("/i/a.png", "a.png", "image/png", &make_png(13, 16_385, 1))
                .is_err()
        );
        assert!(
            validate_view_only_payload(
                "/i/a.png",
                "a.png",
                "image/png",
                &make_png(13, 10_000, 10_000)
            )
            .is_err()
        );
        assert!(
            validate_view_only_payload("/i/a.png", "a.png", "image/png", &make_png(13, 0, 100))
                .is_err()
        );
        assert!(
            validate_view_only_payload("/i/a.png", "a.png", "image/png", &make_png(12, 100, 100))
                .is_err()
        );
        assert_eq!(
            validate_view_only_payload(
                "/i/a.png",
                "a.png",
                "image/png",
                &make_png(13, 8_000, 8_000)
            )
            .unwrap(),
            ViewOnlyFormat::Png
        );

        // JPEG helper builder with optional DHT (0xC4) skipped properly before SOF
        let make_jpeg = |sof_marker: u8, w: u16, h: u16, include_dht: bool| -> Vec<u8> {
            let mut out = vec![0xFF, 0xD8];
            if include_dht {
                // DHT segment containing 0xFFFF bytes that must NOT be misread as SOF dimensions
                out.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x07, 0x00, 0xFF, 0xFF, 0xFF, 0xFF]);
            }
            out.extend_from_slice(&[0xFF, sof_marker, 0x00, 0x0B, 0x08]);
            out.extend_from_slice(&h.to_be_bytes());
            out.extend_from_slice(&w.to_be_bytes());
            out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9]);
            out
        };

        assert!(
            validate_view_only_payload(
                "/i/a.jpg",
                "a.jpg",
                "image/jpeg",
                &make_jpeg(0xC0, 16_385, 1, false)
            )
            .is_err()
        );
        assert!(
            validate_view_only_payload(
                "/i/a.jpg",
                "a.jpg",
                "image/jpeg",
                &make_jpeg(0xC2, 9_000, 9_000, true)
            )
            .is_err()
        );
        // Missing SOF before EOI rejected
        let no_sof = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x02, 0xFF, 0xD9];
        assert!(validate_view_only_payload("/i/a.jpg", "a.jpg", "image/jpeg", &no_sof).is_err());
        // Valid 1x1 JPEG with preceding DHT passes!
        assert_eq!(
            validate_view_only_payload(
                "/i/a.jpg",
                "a.jpg",
                "image/jpeg",
                &make_jpeg(0xC0, 1, 1, true)
            )
            .unwrap(),
            ViewOnlyFormat::Jpeg
        );

        // WebP VP8L 16384x16384 = 256 MP (> 64 MP) in 25 bytes rejected!
        let vp8l_bits: u32 = 0x3FFF | (0x3FFF << 14);
        let mut vp8l_bomb =
            Vec::from(b"RIFF\x11\x00\x00\x00WEBPVP8L\x05\x00\x00\x00\x2f".as_slice());
        vp8l_bomb.extend_from_slice(&vp8l_bits.to_le_bytes());
        assert!(
            validate_view_only_payload("/i/a.webp", "a.webp", "image/webp", &vp8l_bomb).is_err()
        );

        // WebP VP8X 100,000x100,000 in 30 bytes rejected!
        let mut extended_webp_bomb =
            Vec::from(b"RIFF\x16\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00".as_slice());
        let dim_m1: u32 = 99_999;
        extended_webp_bomb.extend_from_slice(&dim_m1.to_le_bytes()[..3]);
        extended_webp_bomb.extend_from_slice(&dim_m1.to_le_bytes()[..3]);
        assert!(
            validate_view_only_payload("/i/a.webp", "a.webp", "image/webp", &extended_webp_bomb)
                .is_err()
        );

        // WebP VP8 lossy 10000x10000 (100 MP > 64 MP) rejected; 100x100 accepted!
        let make_vp8 = |w: u16, h: u16| -> Vec<u8> {
            let mut out = Vec::from(b"RIFF\x16\x00\x00\x00WEBPVP8 \x0a\x00\x00\x00".as_slice());
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x9D, 0x01, 0x2A]);
            out.extend_from_slice(&w.to_le_bytes());
            out.extend_from_slice(&h.to_le_bytes());
            out
        };
        assert!(
            validate_view_only_payload(
                "/i/a.webp",
                "a.webp",
                "image/webp",
                &make_vp8(10_000, 10_000)
            )
            .is_err()
        );
        assert_eq!(
            validate_view_only_payload("/i/a.webp", "a.webp", "image/webp", &make_vp8(100, 100))
                .unwrap(),
            ViewOnlyFormat::Webp
        );

        // Forged WebP VP8X with chunk_size != 10 (trying to skip subsequent ANMF subchunks) rejected!
        let mut forged_vp8x =
            Vec::from(b"RIFF\x30\x00\x00\x00WEBPVP8X\xe8\x03\x00\x00\x00\x00\x00\x00".as_slice());
        // Valid 1x1 canvas dims (w-1=0, h-1=0)
        forged_vp8x.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert!(
            validate_view_only_payload("/i/a.webp", "a.webp", "image/webp", &forged_vp8x).is_err()
        );
    }
}
