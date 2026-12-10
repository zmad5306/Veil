//! Bounded pure-Rust pre-load OOXML/ZIP structural validator.
//!
//! Runs strictly **before** writing untrusted document bytes into an ephemeral
//! `LibreOfficeKit` workspace or invoking `documentLoad*`, ensuring:
//! - Non-ZIP inputs (random bytes, plaintext, HTML, CSV) are rejected fail-closed
//!   with [`LokError::InvalidArgument`] instead of triggering fallback import filters.
//! - Truncated, corrupted, CRC-mismatched, or unsupported-method ZIP archives are
//!   rejected fail-closed in microseconds instead of hanging headless `LibreOffice`
//!   on an interactive repair prompt.
//! - Decompression bombs (excessive entry count, declared or inflated uncompressed
//!   bytes > 128 MiB) are rejected with checked arithmetic and streaming bounds.
//! - Required OPC `[Content_Types].xml`, `_rels/.rels`, and format-specific
//!   OOXML root parts (`word/document.xml`, `xl/workbook.xml`, `ppt/presentation.xml`)
//!   must exist, and **every** `.xml` and `.rels` entry in the archive (case-insensitively)
//!   must decompress cleanly with verified CRC-32 and pass bounded XML
//!   well-formedness and DTD/XXE rejection checks.

use std::collections::HashSet;
use std::io::Read;

use flate2::read::DeflateDecoder;
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use zeroize::Zeroizing;

use crate::error::{LokError, LokResult};
use crate::protocol::{LokDocumentFormat, MAX_DOCUMENT_BYTES};

/// Maximum number of ZIP Central Directory entries permitted in an OOXML archive.
pub const MAX_ZIP_ENTRIES: usize = 4096;

/// Maximum cumulative uncompressed bytes permitted across all ZIP entries (128 MiB).
pub const MAX_TOTAL_UNCOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum uncompressed size of any single validated OOXML `.xml`/`.rels` part (32 MiB).
pub const MAX_VALIDATED_XML_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum XML element nesting depth permitted in validated OOXML `.xml`/`.rels` parts.
pub const MAX_XML_DEPTH: usize = 256;

/// Maximum XML parser events permitted per validated OOXML `.xml`/`.rels` part.
pub const MAX_XML_EVENTS: usize = 4_000_000;

const ZIP_LOCAL_HEADER_SIG: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];
const ZIP_CENTRAL_DIR_SIG: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
const ZIP_EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];

const ZIP_LOCAL_HEADER_FIXED_LEN: usize = 30;
const ZIP_CENTRAL_DIR_FIXED_LEN: usize = 46;
const ZIP_EOCD_MIN_LEN: usize = 22;
const ZIP_MAX_COMMENT_LEN: usize = 65_535;

const ZIP_METHOD_STORED: u16 = 0;
const ZIP_METHOD_DEFLATE: u16 = 8;

const ZIP_FLAG_ENCRYPTED: u16 = 0x0001;
const ZIP_FLAG_DATA_DESCRIPTOR: u16 = 0x0008;

const CONTENT_TYPES_PART: &str = "[Content_Types].xml";
const ROOT_RELS_PART: &str = "_rels/.rels";
const STREAM_CHUNK_BYTES: usize = 8 * 1024;
const INITIAL_XML_CAPTURE_CAP: usize = 64 * 1024;

/// Returns the required OOXML root part path for `format`.
#[must_use]
pub const fn expected_ooxml_root_part(format: LokDocumentFormat) -> &'static str {
    match format {
        LokDocumentFormat::Docx => "word/document.xml",
        LokDocumentFormat::Xlsx => "xl/workbook.xml",
        LokDocumentFormat::Pptx => "ppt/presentation.xml",
    }
}

/// Validates untrusted `bytes` as a structurally sound, bounded, non-corrupt
/// OOXML ZIP container matching `format`.
///
/// Rejects invalid inputs fail-closed with [`LokError::InvalidArgument`].
#[allow(clippy::too_many_lines)]
pub fn validate_ooxml_archive(format: LokDocumentFormat, bytes: &[u8]) -> LokResult<()> {
    if bytes.is_empty() || bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(LokError::InvalidArgument(format!(
            "document size {} out of bounds (1..={MAX_DOCUMENT_BYTES})",
            bytes.len()
        )));
    }

    if bytes.len() < ZIP_LOCAL_HEADER_FIXED_LEN + ZIP_EOCD_MIN_LEN {
        return Err(LokError::InvalidArgument(
            "document is too short to be a valid OOXML ZIP archive".to_owned(),
        ));
    }

    if bytes.get(0..4) != Some(&ZIP_LOCAL_HEADER_SIG) {
        return Err(LokError::InvalidArgument(
            "document does not start with ZIP local file header magic (PK\\x03\\x04)".to_owned(),
        ));
    }

    let eocd = find_valid_eocd(bytes)?;
    let root_part = expected_ooxml_root_part(format);

    let cd_end = eocd.cd_offset.checked_add(eocd.cd_size).ok_or_else(|| {
        LokError::InvalidArgument("ZIP central directory range overflow".to_owned())
    })?;
    if cd_end != eocd.eocd_offset {
        return Err(LokError::InvalidArgument(
            "ZIP central directory does not end directly at EOCD record".to_owned(),
        ));
    }

    let mut cur = eocd.cd_offset;
    let mut total_uncompressed: u64 = 0;
    let mut seen_content_types = false;
    let mut seen_root_rels = false;
    let mut seen_root_part = false;
    let mut seen_names: HashSet<&str> = HashSet::with_capacity(eocd.total_entries.min(256));
    let mut unchecked_entries: Vec<UncheckedZipEntry<'_>> = Vec::new();
    let mut xml_content_type_parts: HashSet<String> = HashSet::new();
    let mut xml_default_extensions: HashSet<String> = HashSet::new();
    let mut rels_xml_targets: HashSet<String> = HashSet::new();
    let mut rels_internal_targets: HashSet<String> = HashSet::new();
    let mut scratch_buf = Zeroizing::new([0u8; STREAM_CHUNK_BYTES]);

    for _ in 0..eocd.total_entries {
        let header_end = cur.checked_add(ZIP_CENTRAL_DIR_FIXED_LEN).ok_or_else(|| {
            LokError::InvalidArgument("ZIP central directory offset overflow".to_owned())
        })?;
        if header_end > cd_end {
            return Err(LokError::InvalidArgument(
                "truncated ZIP central directory header".to_owned(),
            ));
        }
        if bytes.get(cur..cur + 4) != Some(&ZIP_CENTRAL_DIR_SIG) {
            return Err(LokError::InvalidArgument(
                "invalid ZIP central directory entry signature".to_owned(),
            ));
        }

        let flags = read_u16_le(bytes, cur + 8)?;
        let method = read_u16_le(bytes, cur + 10)?;
        let expected_crc = read_u32_le(bytes, cur + 16)?;
        let comp_size_u32 = read_u32_le(bytes, cur + 20)?;
        let uncomp_size_u32 = read_u32_le(bytes, cur + 24)?;
        let name_len = usize::from(read_u16_le(bytes, cur + 28)?);
        let extra_len = usize::from(read_u16_le(bytes, cur + 30)?);
        let comment_len = usize::from(read_u16_le(bytes, cur + 32)?);
        let local_offset_u32 = read_u32_le(bytes, cur + 42)?;

        if (flags & ZIP_FLAG_ENCRYPTED) != 0 {
            return Err(LokError::InvalidArgument(
                "encrypted ZIP entries are not permitted".to_owned(),
            ));
        }
        if method != ZIP_METHOD_STORED && method != ZIP_METHOD_DEFLATE {
            return Err(LokError::InvalidArgument(format!(
                "unsupported ZIP compression method {method} (only Stored=0 and Deflate=8 allowed)"
            )));
        }

        let name_start = header_end;
        let name_end = name_start.checked_add(name_len).ok_or_else(|| {
            LokError::InvalidArgument("ZIP entry name length overflow".to_owned())
        })?;
        let next_cur = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| {
                LokError::InvalidArgument("ZIP central directory entry size overflow".to_owned())
            })?;
        if next_cur > cd_end {
            return Err(LokError::InvalidArgument(
                "truncated ZIP central directory entry metadata".to_owned(),
            ));
        }

        let name_bytes = &bytes[name_start..name_end];
        let name = validate_zip_entry_name(name_bytes)?;
        if !seen_names.insert(name) {
            return Err(LokError::InvalidArgument(
                "duplicate ZIP entry in OOXML archive".to_owned(),
            ));
        }

        total_uncompressed = total_uncompressed
            .checked_add(u64::from(uncomp_size_u32))
            .ok_or_else(|| {
                LokError::InvalidArgument("ZIP uncompressed size total overflow".to_owned())
            })?;
        if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES {
            return Err(LokError::InvalidArgument(format!(
                "ZIP cumulative uncompressed size {total_uncompressed} exceeds limit {MAX_TOTAL_UNCOMPRESSED_BYTES}"
            )));
        }

        let comp_size = usize::try_from(comp_size_u32).map_err(|_| {
            LokError::InvalidArgument("ZIP compressed entry size overflows usize".to_owned())
        })?;
        let local_offset = usize::try_from(local_offset_u32).map_err(|_| {
            LokError::InvalidArgument("ZIP local header offset overflows usize".to_owned())
        })?;

        let compressed_slice = validate_local_header_and_slice(
            bytes,
            local_offset,
            eocd.cd_offset,
            name_bytes,
            method,
            expected_crc,
            comp_size_u32,
            uncomp_size_u32,
            comp_size,
        )?;

        let needs_xml_check = is_xml_or_rels_part(name)
            || name == CONTENT_TYPES_PART
            || name == ROOT_RELS_PART
            || name == root_part;
        let captured_xml = verify_entry_payload(
            method,
            compressed_slice,
            expected_crc,
            u64::from(uncomp_size_u32),
            needs_xml_check,
            &mut scratch_buf,
        )?;

        if needs_xml_check {
            let xml = captured_xml.ok_or_else(|| {
                LokError::InvalidArgument(
                    "OOXML XML/rels part payload could not be captured for XML validation"
                        .to_owned(),
                )
            })?;
            validate_xml_well_formed(xml.as_slice())?;
            if name == CONTENT_TYPES_PART {
                seen_content_types = true;
                collect_xml_content_types(
                    xml.as_slice(),
                    &mut xml_content_type_parts,
                    &mut xml_default_extensions,
                )?;
            }
            if ends_with_ascii_case_insensitive(name.as_bytes(), b".rels") {
                collect_rels_internal_targets(
                    name,
                    xml.as_slice(),
                    &mut rels_xml_targets,
                    &mut rels_internal_targets,
                )?;
            }
            // Drop and zeroize the entry buffer immediately before moving to the next entry.
            drop(xml);
            if name == ROOT_RELS_PART {
                seen_root_rels = true;
            }
            if name == root_part {
                seen_root_part = true;
            }
        } else {
            unchecked_entries.push(UncheckedZipEntry {
                name,
                method,
                compressed_slice,
                expected_crc,
                expected_uncomp_size: u64::from(uncomp_size_u32),
            });
        }

        cur = next_cur;
    }

    if cur != cd_end {
        return Err(LokError::InvalidArgument(
            "ZIP central directory contains unexpected trailing bytes".to_owned(),
        ));
    }
    if !seen_content_types {
        return Err(LokError::InvalidArgument(
            "OOXML archive missing required `[Content_Types].xml`".to_owned(),
        ));
    }
    if !seen_root_rels {
        return Err(LokError::InvalidArgument(
            "OOXML archive missing required `_rels/.rels`".to_owned(),
        ));
    }
    if !seen_root_part {
        return Err(LokError::InvalidArgument(format!(
            "OOXML archive missing required {format:?} root part `{root_part}`"
        )));
    }

    // Pass 2: Validate any non-`.xml`/`.rels` entry that is declared as an XML
    // content type in `[Content_Types].xml`, targeted by an XML relationship in
    // `*.rels`, or targeted internally by `*.rels` with XML/DTD content.
    for entry in unchecked_entries {
        let Some(name_key) = normalize_zip_entry_match_key(entry.name) else {
            continue;
        };
        let ext_lower = part_extension_lower(&name_key);
        let must_be_xml = xml_content_type_parts.contains(&name_key)
            || ext_lower
                .as_deref()
                .is_some_and(|ext| xml_default_extensions.contains(ext))
            || rels_xml_targets.contains(&name_key);
        let is_rels_referenced = rels_internal_targets.contains(&name_key);

        if !must_be_xml && !is_rels_referenced {
            continue;
        }

        if !must_be_xml {
            // Sniff only the leading 512 bytes before deciding whether to buffer
            // and run full XML validation, avoiding unnecessary buffering or false
            // rejection of large binary media parts (> MAX_VALIDATED_XML_BYTES).
            let prefix = sniff_entry_prefix(entry.method, entry.compressed_slice)?;
            if !looks_like_xml_or_dtd(prefix.as_slice()) {
                continue;
            }
        }

        let captured = verify_entry_payload(
            entry.method,
            entry.compressed_slice,
            entry.expected_crc,
            entry.expected_uncomp_size,
            true,
            &mut scratch_buf,
        )?;
        let payload = captured.ok_or_else(|| {
            LokError::InvalidArgument(
                "OOXML XML part payload could not be captured for XML validation".to_owned(),
            )
        })?;
        validate_xml_well_formed(payload.as_slice())?;
        drop(payload);
    }

    Ok(())
}

struct UncheckedZipEntry<'a> {
    name: &'a str,
    method: u16,
    compressed_slice: &'a [u8],
    expected_crc: u32,
    expected_uncomp_size: u64,
}

struct ZipEocd {
    eocd_offset: usize,
    total_entries: usize,
    cd_size: usize,
    cd_offset: usize,
}

fn find_valid_eocd(bytes: &[u8]) -> LokResult<ZipEocd> {
    let max_offset = bytes.len().saturating_sub(ZIP_EOCD_MIN_LEN);
    let min_offset = max_offset.saturating_sub(ZIP_MAX_COMMENT_LEN);

    for pos in (min_offset..=max_offset).rev() {
        if bytes.get(pos..pos + 4) != Some(&ZIP_EOCD_SIG) {
            continue;
        }
        let comment_len = usize::from(read_u16_le(bytes, pos + 20)?);
        let expected_end = pos
            .checked_add(ZIP_EOCD_MIN_LEN)
            .and_then(|v| v.checked_add(comment_len));
        if expected_end != Some(bytes.len()) {
            continue;
        }

        let disk_num = read_u16_le(bytes, pos + 4)?;
        let cd_start_disk = read_u16_le(bytes, pos + 6)?;
        let entries_on_disk = read_u16_le(bytes, pos + 8)?;
        let total_entries_u16 = read_u16_le(bytes, pos + 10)?;
        let cd_size_u32 = read_u32_le(bytes, pos + 12)?;
        let cd_offset_u32 = read_u32_le(bytes, pos + 16)?;

        if disk_num != 0 || cd_start_disk != 0 || entries_on_disk != total_entries_u16 {
            return Err(LokError::InvalidArgument(
                "multi-disk ZIP archives are not permitted".to_owned(),
            ));
        }
        if total_entries_u16 == u16::MAX || cd_size_u32 == u32::MAX || cd_offset_u32 == u32::MAX {
            return Err(LokError::InvalidArgument(
                "ZIP64 sentinel values are not permitted within bounded document size".to_owned(),
            ));
        }

        let total_entries = usize::from(total_entries_u16);
        if !(2..=MAX_ZIP_ENTRIES).contains(&total_entries) {
            return Err(LokError::InvalidArgument(format!(
                "ZIP entry count {total_entries} out of bounds (2..={MAX_ZIP_ENTRIES})"
            )));
        }

        let cd_size = usize::try_from(cd_size_u32).map_err(|_| {
            LokError::InvalidArgument("ZIP central directory size overflows usize".to_owned())
        })?;
        let cd_offset = usize::try_from(cd_offset_u32).map_err(|_| {
            LokError::InvalidArgument("ZIP central directory offset overflows usize".to_owned())
        })?;
        if cd_size == 0 || cd_offset > pos {
            return Err(LokError::InvalidArgument(
                "invalid ZIP central directory offset or size".to_owned(),
            ));
        }

        let comment_start = pos.checked_add(ZIP_EOCD_MIN_LEN).ok_or_else(|| {
            LokError::InvalidArgument("ZIP EOCD comment offset overflow".to_owned())
        })?;
        if bytes[comment_start..]
            .windows(ZIP_EOCD_SIG.len())
            .any(|w| w == ZIP_EOCD_SIG)
        {
            return Err(LokError::InvalidArgument(
                "ZIP EOCD comment contains forbidden EOCD signature bytes".to_owned(),
            ));
        }

        return Ok(ZipEocd {
            eocd_offset: pos,
            total_entries,
            cd_size,
            cd_offset,
        });
    }

    Err(LokError::InvalidArgument(
        "ZIP End of Central Directory (EOCD) record missing or truncated".to_owned(),
    ))
}

#[allow(clippy::too_many_arguments)]
fn validate_local_header_and_slice<'a>(
    bytes: &'a [u8],
    local_offset: usize,
    cd_offset: usize,
    expected_name: &[u8],
    method: u16,
    expected_crc: u32,
    expected_comp_size_u32: u32,
    expected_uncomp_size_u32: u32,
    comp_size: usize,
) -> LokResult<&'a [u8]> {
    let fixed_end = local_offset
        .checked_add(ZIP_LOCAL_HEADER_FIXED_LEN)
        .ok_or_else(|| LokError::InvalidArgument("ZIP local header offset overflow".to_owned()))?;
    if fixed_end > cd_offset {
        return Err(LokError::InvalidArgument(
            "ZIP local file header extends past central directory".to_owned(),
        ));
    }
    if bytes.get(local_offset..local_offset + 4) != Some(&ZIP_LOCAL_HEADER_SIG) {
        return Err(LokError::InvalidArgument(
            "invalid ZIP local file header signature".to_owned(),
        ));
    }

    let l_flags = read_u16_le(bytes, local_offset + 6)?;
    let l_method = read_u16_le(bytes, local_offset + 8)?;
    let l_crc = read_u32_le(bytes, local_offset + 14)?;
    let l_comp_size = read_u32_le(bytes, local_offset + 18)?;
    let l_uncomp_size = read_u32_le(bytes, local_offset + 22)?;
    let l_name_len = usize::from(read_u16_le(bytes, local_offset + 26)?);
    let l_extra_len = usize::from(read_u16_le(bytes, local_offset + 28)?);

    if (l_flags & ZIP_FLAG_ENCRYPTED) != 0 {
        return Err(LokError::InvalidArgument(
            "encrypted ZIP local entry is not permitted".to_owned(),
        ));
    }
    if l_method != method {
        return Err(LokError::InvalidArgument(
            "ZIP local header compression method disagrees with central directory".to_owned(),
        ));
    }
    if (l_flags & ZIP_FLAG_DATA_DESCRIPTOR) == 0
        && (l_crc != expected_crc
            || l_comp_size != expected_comp_size_u32
            || l_uncomp_size != expected_uncomp_size_u32)
    {
        return Err(LokError::InvalidArgument(
            "ZIP local header metadata disagrees with central directory".to_owned(),
        ));
    }

    let l_name_end = fixed_end.checked_add(l_name_len).ok_or_else(|| {
        LokError::InvalidArgument("ZIP local filename length overflow".to_owned())
    })?;
    let data_start = l_name_end
        .checked_add(l_extra_len)
        .ok_or_else(|| LokError::InvalidArgument("ZIP local extra length overflow".to_owned()))?;
    let data_end = data_start.checked_add(comp_size).ok_or_else(|| {
        LokError::InvalidArgument("ZIP compressed data range overflow".to_owned())
    })?;
    if data_end > cd_offset {
        return Err(LokError::InvalidArgument(
            "ZIP entry compressed data is truncated or overlaps central directory".to_owned(),
        ));
    }

    if &bytes[fixed_end..l_name_end] != expected_name {
        return Err(LokError::InvalidArgument(
            "ZIP local filename disagrees with central directory".to_owned(),
        ));
    }

    Ok(&bytes[data_start..data_end])
}

enum CapturedXml<'a> {
    Borrowed(&'a [u8]),
    Owned(Zeroizing<Vec<u8>>),
}

impl CapturedXml<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(slice) => slice,
            Self::Owned(buf) => buf.as_slice(),
        }
    }
}

fn verify_entry_payload<'a>(
    method: u16,
    compressed_slice: &'a [u8],
    expected_crc: u32,
    expected_uncomp_size: u64,
    capture_xml: bool,
    scratch_buf: &mut [u8; STREAM_CHUNK_BYTES],
) -> LokResult<Option<CapturedXml<'a>>> {
    if capture_xml && expected_uncomp_size > MAX_VALIDATED_XML_BYTES {
        return Err(LokError::InvalidArgument(format!(
            "OOXML XML/rels part size {expected_uncomp_size} exceeds limit {MAX_VALIDATED_XML_BYTES}"
        )));
    }

    match method {
        ZIP_METHOD_STORED => {
            let actual_len = u64::try_from(compressed_slice.len()).unwrap_or(u64::MAX);
            if actual_len != expected_uncomp_size {
                return Err(LokError::InvalidArgument(format!(
                    "Stored ZIP entry size mismatch (compressed={actual_len}, uncompressed={expected_uncomp_size})"
                )));
            }
            let actual_crc = crc32fast::hash(compressed_slice);
            if actual_crc != expected_crc {
                return Err(LokError::InvalidArgument(
                    "Stored ZIP entry CRC-32 mismatch".to_owned(),
                ));
            }
            Ok(capture_xml.then_some(CapturedXml::Borrowed(compressed_slice)))
        }
        ZIP_METHOD_DEFLATE => {
            let limit = expected_uncomp_size.saturating_add(1);
            let mut decoder = DeflateDecoder::new(compressed_slice).take(limit);
            let mut hasher = crc32fast::Hasher::new();
            let mut total_read: u64 = 0;
            let mut captured = if capture_xml {
                let initial_cap = usize::try_from(expected_uncomp_size)
                    .unwrap_or(INITIAL_XML_CAPTURE_CAP)
                    .min(INITIAL_XML_CAPTURE_CAP);
                Some(Zeroizing::new(Vec::with_capacity(initial_cap)))
            } else {
                None
            };

            loop {
                let n = decoder.read(scratch_buf).map_err(|err| {
                    LokError::InvalidArgument(format!("corrupt Deflate stream in ZIP entry: {err}"))
                })?;
                if n == 0 {
                    break;
                }
                let chunk = &scratch_buf[..n];
                hasher.update(chunk);
                total_read = total_read.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                if total_read > expected_uncomp_size {
                    return Err(LokError::InvalidArgument(
                        "Deflate ZIP entry inflated past declared uncompressed size".to_owned(),
                    ));
                }
                if let Some(buf) = captured.as_mut() {
                    buf.extend_from_slice(chunk);
                }
            }

            if total_read != expected_uncomp_size {
                return Err(LokError::InvalidArgument(format!(
                    "Deflate ZIP entry truncated (inflated {total_read} bytes, expected {expected_uncomp_size})"
                )));
            }
            let actual_crc = hasher.finalize();
            if actual_crc != expected_crc {
                return Err(LokError::InvalidArgument(
                    "Deflate ZIP entry CRC-32 mismatch".to_owned(),
                ));
            }
            Ok(captured.map(CapturedXml::Owned))
        }
        other => Err(LokError::InvalidArgument(format!(
            "unsupported ZIP compression method {other}"
        ))),
    }
}

fn validate_zip_entry_name(name_bytes: &[u8]) -> LokResult<&str> {
    let name = std::str::from_utf8(name_bytes).map_err(|_| {
        LokError::InvalidArgument("ZIP entry filename is not valid UTF-8".to_owned())
    })?;
    if name.is_empty()
        || name.starts_with('/')
        || name.contains('\\')
        || name.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(LokError::InvalidArgument(
            "ZIP entry filename contains forbidden path syntax or control characters".to_owned(),
        ));
    }
    if name.split('/').any(|seg| seg == "..") {
        return Err(LokError::InvalidArgument(
            "ZIP entry filename contains parent traversal (`..`)".to_owned(),
        ));
    }
    Ok(name)
}

#[allow(clippy::too_many_lines)]
fn validate_xml_well_formed(raw_bytes: &[u8]) -> LokResult<()> {
    let without_bom = raw_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(raw_bytes);
    if without_bom.is_empty() {
        return Err(LokError::InvalidArgument(
            "OOXML XML part is empty".to_owned(),
        ));
    }
    if std::str::from_utf8(without_bom).is_err() {
        return Err(LokError::InvalidArgument(
            "OOXML XML part is not valid UTF-8 XML".to_owned(),
        ));
    }
    if contains_ascii_case_insensitive(without_bom, b"<!doctype")
        || contains_ascii_case_insensitive(without_bom, b"<!entity")
    {
        return Err(LokError::InvalidArgument(
            "OOXML XML part contains forbidden DTD/ENTITY declaration".to_owned(),
        ));
    }

    let mut reader = Reader::from_reader(without_bom);
    {
        let cfg = reader.config_mut();
        cfg.check_end_names = true;
        cfg.check_comments = true;
    }

    let mut depth: usize = 0;
    let mut root_count: usize = 0;
    let mut event_count: usize = 0;

    loop {
        event_count = event_count.saturating_add(1);
        if event_count > MAX_XML_EVENTS {
            return Err(LokError::InvalidArgument(format!(
                "OOXML XML part exceeds XML event limit ({MAX_XML_EVENTS})"
            )));
        }

        let event = reader.read_event().map_err(|_| {
            LokError::InvalidArgument("OOXML XML part contains malformed XML".to_owned())
        })?;

        match event {
            Event::Start(e) => {
                if depth == 0 {
                    if root_count >= 1 {
                        return Err(LokError::InvalidArgument(
                            "OOXML XML part contains multiple root elements".to_owned(),
                        ));
                    }
                    root_count = 1;
                }
                depth = depth.saturating_add(1);
                if depth > MAX_XML_DEPTH {
                    return Err(LokError::InvalidArgument(format!(
                        "OOXML XML part exceeds XML nesting depth ({MAX_XML_DEPTH})"
                    )));
                }
                validate_xml_attributes(&e)?;
            }
            Event::Empty(e) => {
                if depth == 0 {
                    if root_count >= 1 {
                        return Err(LokError::InvalidArgument(
                            "OOXML XML part contains multiple root elements".to_owned(),
                        ));
                    }
                    root_count = 1;
                }
                if depth.saturating_add(1) > MAX_XML_DEPTH {
                    return Err(LokError::InvalidArgument(format!(
                        "OOXML XML part exceeds XML nesting depth ({MAX_XML_DEPTH})"
                    )));
                }
                validate_xml_attributes(&e)?;
            }
            Event::End(_) => {
                let Some(next_depth) = depth.checked_sub(1) else {
                    return Err(LokError::InvalidArgument(
                        "OOXML XML part has unexpected closing XML tag".to_owned(),
                    ));
                };
                depth = next_depth;
            }
            Event::DocType(_) => {
                return Err(LokError::InvalidArgument(
                    "OOXML XML part contains forbidden XML DOCTYPE declaration".to_owned(),
                ));
            }
            Event::Decl(_) => {
                if depth != 0 || root_count != 0 {
                    return Err(LokError::InvalidArgument(
                        "OOXML XML part has misplaced XML declaration".to_owned(),
                    ));
                }
            }
            Event::Text(t) => {
                let raw_text: &str = t.as_ref();
                if depth == 0 && raw_text.bytes().any(|b| !b.is_ascii_whitespace()) {
                    return Err(LokError::InvalidArgument(
                        "OOXML XML part contains unexpected text outside root element".to_owned(),
                    ));
                }
                if raw_text.contains('<') {
                    return Err(LokError::InvalidArgument(
                        "OOXML XML part contains unclosed or malformed XML tag".to_owned(),
                    ));
                }
            }
            Event::CData(_) | Event::GeneralRef(_) => {
                if depth == 0 {
                    return Err(LokError::InvalidArgument(
                        "OOXML XML part contains XML content outside root element".to_owned(),
                    ));
                }
            }
            Event::Comment(_) | Event::PI(_) => {}
            Event::Eof => break,
        }
    }

    if depth != 0 || root_count != 1 {
        return Err(LokError::InvalidArgument(
            "OOXML XML part does not contain a single complete XML root element".to_owned(),
        ));
    }
    Ok(())
}

fn validate_xml_attributes(elem: &BytesStart<'_>) -> LokResult<()> {
    if elem.name().as_ref().is_empty() {
        return Err(LokError::InvalidArgument(
            "OOXML XML part contains empty XML tag name".to_owned(),
        ));
    }
    for attr in elem.attributes() {
        attr.map_err(|_| {
            LokError::InvalidArgument("OOXML XML part contains malformed XML attribute".to_owned())
        })?;
    }
    Ok(())
}

fn collect_xml_content_types(
    raw_bytes: &[u8],
    xml_parts: &mut HashSet<String>,
    xml_extensions: &mut HashSet<String>,
) -> LokResult<()> {
    let without_bom = raw_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(raw_bytes);
    let mut reader = Reader::from_reader(without_bom);
    loop {
        let event = reader.read_event().map_err(|_| {
            LokError::InvalidArgument("malformed [Content_Types].xml in OOXML archive".to_owned())
        })?;
        match event {
            Event::Start(e) | Event::Empty(e) => {
                let tag_name = e.name();
                let local = xml_local_name(tag_name.as_ref().as_bytes());
                if local.eq_ignore_ascii_case(b"Override") {
                    let part_name = xml_attr_string(&e, b"PartName")?;
                    let content_type = xml_attr_string(&e, b"ContentType")?;
                    if let (Some(part), Some(ct)) = (part_name, content_type)
                        && let Some(norm) = normalize_opc_part_path(&part)?
                        && is_xml_content_type(&ct)
                    {
                        xml_parts.insert(norm);
                    }
                } else if local.eq_ignore_ascii_case(b"Default") {
                    let extension = xml_attr_string(&e, b"Extension")?;
                    let content_type = xml_attr_string(&e, b"ContentType")?;
                    if let (Some(ext), Some(ct)) = (extension, content_type)
                        && is_xml_content_type(&ct)
                    {
                        let norm_ext = ext.trim().trim_start_matches('.').to_ascii_lowercase();
                        if !norm_ext.is_empty() {
                            xml_extensions.insert(norm_ext);
                        }
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(())
}

fn collect_rels_internal_targets(
    rels_part_name: &str,
    raw_bytes: &[u8],
    xml_targets: &mut HashSet<String>,
    all_internal_targets: &mut HashSet<String>,
) -> LokResult<()> {
    let without_bom = raw_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(raw_bytes);
    let base_dir = rels_source_directory(rels_part_name);
    let mut reader = Reader::from_reader(without_bom);
    loop {
        let event = reader.read_event().map_err(|_| {
            LokError::InvalidArgument("OOXML relationship part contains malformed XML".to_owned())
        })?;
        match event {
            Event::Start(e) | Event::Empty(e) => {
                let tag_name = e.name();
                let local = xml_local_name(tag_name.as_ref().as_bytes());
                if local.eq_ignore_ascii_case(b"Relationship") {
                    let target_mode = xml_attr_string(&e, b"TargetMode")?;
                    if target_mode
                        .as_deref()
                        .is_some_and(|m| m.trim().eq_ignore_ascii_case("External"))
                    {
                        continue;
                    }
                    let target = xml_attr_string(&e, b"Target")?;
                    let rel_type = xml_attr_string(&e, b"Type")?;
                    if let Some(target_raw) = target
                        && let Some(resolved) = resolve_opc_rel_target(&base_dir, &target_raw)?
                    {
                        if rel_type.as_deref().is_some_and(is_xml_relationship_type) {
                            xml_targets.insert(resolved.clone());
                        }
                        all_internal_targets.insert(resolved);
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(())
}

fn xml_local_name(raw_name: &[u8]) -> &[u8] {
    raw_name
        .iter()
        .rposition(|&b| b == b':')
        .map_or(raw_name, |idx| &raw_name[idx + 1..])
}

fn xml_attr_string(elem: &BytesStart<'_>, attr_name: &[u8]) -> LokResult<Option<String>> {
    for attr_res in elem.attributes() {
        let attr = attr_res.map_err(|_| {
            LokError::InvalidArgument("malformed XML attribute in OPC metadata".to_owned())
        })?;
        if xml_local_name(attr.key.as_ref().as_bytes()).eq_ignore_ascii_case(attr_name) {
            let val = attr
                .normalized_value(quick_xml::XmlVersion::Explicit1_0)
                .map_err(|_| {
                    LokError::InvalidArgument(
                        "invalid XML attribute value in OPC metadata".to_owned(),
                    )
                })?;
            return Ok(Some(val.into_owned()));
        }
    }
    Ok(None)
}

fn is_xml_content_type(content_type: &str) -> bool {
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media_type.ends_with("+xml")
        || media_type == "application/xml"
        || media_type == "text/xml"
        || media_type == "application/vnd.openxmlformats-officedocument.vmldrawing"
}

fn is_xml_relationship_type(rel_type: &str) -> bool {
    let suffix = rel_type
        .trim()
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        suffix.as_str(),
        "officedocument"
            | "styles"
            | "styleswitheffects"
            | "settings"
            | "websettings"
            | "fonttable"
            | "numbering"
            | "footnotes"
            | "endnotes"
            | "header"
            | "footer"
            | "comments"
            | "commentsextended"
            | "commentsids"
            | "people"
            | "theme"
            | "themeoverride"
            | "worksheet"
            | "chartsheet"
            | "dialogsheet"
            | "sharedstrings"
            | "calcchain"
            | "connections"
            | "externallink"
            | "pivottable"
            | "pivotcachedefinition"
            | "pivotcacherecords"
            | "querytable"
            | "table"
            | "slicer"
            | "slide"
            | "slidelayout"
            | "slidemaster"
            | "notesslide"
            | "notesmaster"
            | "handoutmaster"
            | "presprops"
            | "viewprops"
            | "tablestyles"
            | "drawing"
            | "vmldrawing"
            | "chart"
            | "chartex"
            | "diagramdata"
            | "diagramlayout"
            | "diagramquickstyle"
            | "diagramcolors"
            | "customxml"
            | "customxmlprops"
            | "core-properties"
            | "extended-properties"
            | "custom-properties"
            | "xml"
            | "relationships"
            | "glossarydocument"
            | "activexcontrol"
    )
}

fn rels_source_directory(rels_part_name: &str) -> String {
    let normalized = rels_part_name.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').collect();
    // Per ECMA-376 Part 2 §9.3, `<dir>/_rels/<part>.rels` owns targets relative to `<dir>`,
    // and `_rels/.rels` owns targets relative to package root `""`.
    if parts.len() >= 2 && parts[parts.len() - 2].eq_ignore_ascii_case("_rels") {
        parts[..parts.len() - 2].join("/")
    } else if parts.len() >= 2 {
        parts[..parts.len() - 1].join("/")
    } else {
        String::new()
    }
}

/// Leading bytes sniffed from `.rels`-referenced non-XML entries in Pass 2
/// before deciding whether to buffer and full-validate as XML.
const XML_SNIFF_PREFIX_BYTES: usize = 512;

fn resolve_opc_rel_target(base_dir: &str, raw_target: &str) -> LokResult<Option<String>> {
    let stripped = raw_target.trim().split(['#', '?']).next().unwrap_or("");
    if stripped.is_empty() {
        return Ok(None);
    }
    let decoded = percent_decode_opc_uri(stripped)?;
    let normalized_sep = decoded.replace('\\', "/");
    let combined = if let Some(abs) = normalized_sep.strip_prefix('/') {
        abs.to_owned()
    } else if base_dir.is_empty() {
        normalized_sep
    } else {
        format!("{base_dir}/{normalized_sep}")
    };
    Ok(normalize_opc_segments(&combined))
}

fn normalize_opc_part_path(raw: &str) -> LokResult<Option<String>> {
    let decoded = percent_decode_opc_uri(raw.trim())?;
    let normalized = decoded.replace('\\', "/");
    Ok(normalize_opc_segments(&normalized))
}

fn normalize_zip_entry_match_key(name: &str) -> Option<String> {
    normalize_opc_segments(name)
}

fn normalize_opc_segments(normalized: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    for seg in normalized.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        None
    } else {
        Some(stack.join("/").to_ascii_lowercase())
    }
}

fn percent_decode_opc_uri(raw: &str) -> LokResult<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(LokError::InvalidArgument(
                    "truncated percent-escape in OPC URI".to_owned(),
                ));
            }
            let Some(hi) = decode_ascii_hex_nibble(bytes[i + 1]) else {
                return Err(LokError::InvalidArgument(
                    "invalid hex digit in OPC URI percent-escape".to_owned(),
                ));
            };
            let Some(lo) = decode_ascii_hex_nibble(bytes[i + 2]) else {
                return Err(LokError::InvalidArgument(
                    "invalid hex digit in OPC URI percent-escape".to_owned(),
                ));
            };
            let decoded = (hi << 4) | lo;
            if decoded == 0 || decoded < 0x20 || decoded == 0x7F {
                return Err(LokError::InvalidArgument(
                    "forbidden NUL or control character in OPC URI percent-escape".to_owned(),
                ));
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        LokError::InvalidArgument("OPC URI percent-decoding produced invalid UTF-8".to_owned())
    })
}

const fn decode_ascii_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn sniff_entry_prefix(method: u16, compressed_slice: &[u8]) -> LokResult<Zeroizing<Vec<u8>>> {
    match method {
        ZIP_METHOD_STORED => {
            let len = compressed_slice.len().min(XML_SNIFF_PREFIX_BYTES);
            Ok(Zeroizing::new(compressed_slice[..len].to_vec()))
        }
        ZIP_METHOD_DEFLATE => {
            let mut decoder =
                DeflateDecoder::new(compressed_slice).take(XML_SNIFF_PREFIX_BYTES as u64);
            let mut prefix = Zeroizing::new(Vec::with_capacity(XML_SNIFF_PREFIX_BYTES));
            decoder.read_to_end(&mut prefix).map_err(|err| {
                LokError::InvalidArgument(format!("corrupt Deflate stream in ZIP entry: {err}"))
            })?;
            Ok(prefix)
        }
        other => Err(LokError::InvalidArgument(format!(
            "unsupported ZIP compression method {other}"
        ))),
    }
}

fn part_extension_lower(name: &str) -> Option<String> {
    let file_name = name.rsplit('/').next().unwrap_or(name);
    let (_, ext) = file_name.rsplit_once('.')?;
    if ext.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

fn looks_like_xml_or_dtd(raw_bytes: &[u8]) -> bool {
    let without_bom = raw_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(raw_bytes);
    let trimmed_start = without_bom
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |idx| &without_bom[idx..]);
    let starts_with_ci = |prefix: &[u8]| {
        trimmed_start
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    starts_with_ci(b"<?xml")
        || starts_with_ci(b"<!doctype")
        || starts_with_ci(b"<!entity")
        || contains_ascii_case_insensitive(without_bom, b"<!doctype")
        || contains_ascii_case_insensitive(without_bom, b"<!entity")
}

fn is_xml_or_rels_part(name: &str) -> bool {
    let bytes = name.as_bytes();
    ends_with_ascii_case_insensitive(bytes, b".xml")
        || ends_with_ascii_case_insensitive(bytes, b".rels")
}

fn ends_with_ascii_case_insensitive(haystack: &[u8], suffix_lower: &[u8]) -> bool {
    haystack
        .len()
        .checked_sub(suffix_lower.len())
        .and_then(|start| haystack.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix_lower))
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|window| window.eq_ignore_ascii_case(needle_lower))
}

fn read_u16_le(bytes: &[u8], offset: usize) -> LokResult<u16> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| LokError::InvalidArgument("ZIP u16 read offset overflow".to_owned()))?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| LokError::InvalidArgument("truncated ZIP archive".to_owned()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> LokResult<u32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| LokError::InvalidArgument("ZIP u32 read offset overflow".to_owned()))?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| LokError::InvalidArgument("truncated ZIP archive".to_owned()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::DeflateEncoder;

    use super::*;

    fn build_zip(
        entries: &[(&str, &[u8])],
        method: u16,
        use_data_descriptor: bool,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        build_zip_with_tail(entries, method, use_data_descriptor, &[], &[])
    }

    fn build_zip_with_tail(
        entries: &[(&str, &[u8])],
        method: u16,
        use_data_descriptor: bool,
        gap_before_eocd: &[u8],
        eocd_comment: &[u8],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut archive = Vec::new();
        let mut central_dir = Vec::new();

        for (name, data) in entries {
            let name_bytes = name.as_bytes();
            let crc = crc32fast::hash(data);
            let payload = if method == ZIP_METHOD_DEFLATE {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(data)?;
                enc.finish()?
            } else {
                (*data).to_vec()
            };

            let local_offset = u32::try_from(archive.len())?;
            let comp_len = u32::try_from(payload.len())?;
            let uncomp_len = u32::try_from(data.len())?;
            let name_len = u16::try_from(name_bytes.len())?;
            let flags: u16 = if use_data_descriptor {
                ZIP_FLAG_DATA_DESCRIPTOR
            } else {
                0
            };

            let (l_crc, l_comp, l_uncomp) = if use_data_descriptor {
                (0u32, 0u32, 0u32)
            } else {
                (crc, comp_len, uncomp_len)
            };

            archive.extend_from_slice(&ZIP_LOCAL_HEADER_SIG);
            archive.extend_from_slice(&20u16.to_le_bytes());
            archive.extend_from_slice(&flags.to_le_bytes());
            archive.extend_from_slice(&method.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&l_crc.to_le_bytes());
            archive.extend_from_slice(&l_comp.to_le_bytes());
            archive.extend_from_slice(&l_uncomp.to_le_bytes());
            archive.extend_from_slice(&name_len.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(name_bytes);
            archive.extend_from_slice(&payload);
            if use_data_descriptor {
                archive.extend_from_slice(&0x0807_4b50u32.to_le_bytes());
                archive.extend_from_slice(&crc.to_le_bytes());
                archive.extend_from_slice(&comp_len.to_le_bytes());
                archive.extend_from_slice(&uncomp_len.to_le_bytes());
            }

            central_dir.extend_from_slice(&ZIP_CENTRAL_DIR_SIG);
            central_dir.extend_from_slice(&20u16.to_le_bytes());
            central_dir.extend_from_slice(&20u16.to_le_bytes());
            central_dir.extend_from_slice(&flags.to_le_bytes());
            central_dir.extend_from_slice(&method.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&crc.to_le_bytes());
            central_dir.extend_from_slice(&comp_len.to_le_bytes());
            central_dir.extend_from_slice(&uncomp_len.to_le_bytes());
            central_dir.extend_from_slice(&name_len.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u32.to_le_bytes());
            central_dir.extend_from_slice(&local_offset.to_le_bytes());
            central_dir.extend_from_slice(name_bytes);
        }

        let cd_offset = u32::try_from(archive.len())?;
        let cd_size = u32::try_from(central_dir.len())?;
        let count = u16::try_from(entries.len())?;
        let comment_len = u16::try_from(eocd_comment.len())?;
        archive.extend_from_slice(&central_dir);
        archive.extend_from_slice(gap_before_eocd);

        archive.extend_from_slice(&ZIP_EOCD_SIG);
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&count.to_le_bytes());
        archive.extend_from_slice(&count.to_le_bytes());
        archive.extend_from_slice(&cd_size.to_le_bytes());
        archive.extend_from_slice(&cd_offset.to_le_bytes());
        archive.extend_from_slice(&comment_len.to_le_bytes());
        archive.extend_from_slice(eocd_comment);
        Ok(archive)
    }

    fn minimal_ooxml(
        format: LokDocumentFormat,
        method: u16,
        data_desc: bool,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#;
        let rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships/>"#;
        let root_xml = br#"<?xml version="1.0" encoding="UTF-8"?><root/>"#;
        build_zip(
            &[
                ("[Content_Types].xml", ct),
                ("_rels/.rels", rels),
                (expected_ooxml_root_part(format), root_xml),
            ],
            method,
            data_desc,
        )
    }

    #[test]
    fn accepts_valid_docx_xlsx_pptx_deflate_stored_and_data_descriptor()
    -> Result<(), Box<dyn std::error::Error>> {
        for fmt in [
            LokDocumentFormat::Docx,
            LokDocumentFormat::Xlsx,
            LokDocumentFormat::Pptx,
        ] {
            let deflated = minimal_ooxml(fmt, ZIP_METHOD_DEFLATE, false)?;
            validate_ooxml_archive(fmt, &deflated)?;

            let stored = minimal_ooxml(fmt, ZIP_METHOD_STORED, false)?;
            validate_ooxml_archive(fmt, &stored)?;

            let with_dd = minimal_ooxml(fmt, ZIP_METHOD_DEFLATE, true)?;
            validate_ooxml_archive(fmt, &with_dd)?;
        }
        Ok(())
    }

    #[test]
    fn accepts_bom_namespaces_comments_cdata_entities_and_benign_zip_comment()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut rich_doc = Vec::from([0xEFu8, 0xBB, 0xBF]);
        rich_doc.extend_from_slice(
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<!-- benign xml comment -->
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>A &amp; B &lt; C &#10;<![CDATA[literal <tag> text]]></w:t></w:r></w:p>
    <w:sectPr/>
  </w:body>
</w:document>"#,
        );
        let archive = build_zip_with_tail(
            &[
                (
                    "[Content_Types].xml",
                    br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#,
                ),
                (
                    "_rels/.rels",
                    br#"<?xml version="1.0" encoding="UTF-8"?><Relationships/>"#,
                ),
                ("word/document.xml", &rich_doc),
            ],
            ZIP_METHOD_DEFLATE,
            false,
            &[],
            b"benign archive comment without magic",
        )?;
        validate_ooxml_archive(LokDocumentFormat::Docx, &archive)?;
        Ok(())
    }

    #[test]
    fn rejects_non_zip_truncated_html_csv_and_wrong_format()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid_docx = minimal_ooxml(LokDocumentFormat::Docx, ZIP_METHOD_DEFLATE, false)?;

        // Truncated ZIPs (header-only, 64B, mid-archive)
        assert!(matches!(
            validate_ooxml_archive(LokDocumentFormat::Docx, b"PK\x03\x04truncated"),
            Err(LokError::InvalidArgument(_))
        ));
        assert!(matches!(
            validate_ooxml_archive(LokDocumentFormat::Docx, &valid_docx[..64]),
            Err(LokError::InvalidArgument(_))
        ));
        assert!(matches!(
            validate_ooxml_archive(
                LokDocumentFormat::Docx,
                &valid_docx[..valid_docx.len() - 10]
            ),
            Err(LokError::InvalidArgument(_))
        ));

        // Random bytes, plaintext, HTML, CSV
        let pseudo_random: Vec<u8> = (0..4096usize)
            .map(|i| u8::try_from((i.wrapping_mul(37).wrapping_add(11)) & 0xFF).unwrap_or(0))
            .collect();
        for payload in [
            pseudo_random.as_slice(),
            b"Just plain text pretending to be a docx document".as_slice(),
            b"<html><body><script>alert(1)</script></body></html>".as_slice(),
            b"col1,col2\n10,20\n".as_slice(),
        ] {
            for fmt in [
                LokDocumentFormat::Docx,
                LokDocumentFormat::Xlsx,
                LokDocumentFormat::Pptx,
            ] {
                assert!(
                    matches!(
                        validate_ooxml_archive(fmt, payload),
                        Err(LokError::InvalidArgument(_))
                    ),
                    "expected InvalidArgument for {fmt:?}"
                );
            }
        }

        // Wrong OOXML format (.docx passed as .xlsx and .pptx)
        assert!(matches!(
            validate_ooxml_archive(LokDocumentFormat::Xlsx, &valid_docx),
            Err(LokError::InvalidArgument(_))
        ));
        assert!(matches!(
            validate_ooxml_archive(LokDocumentFormat::Pptx, &valid_docx),
            Err(LokError::InvalidArgument(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_crc_mismatch_bad_method_non_xml_traversal_and_zip_bomb()
    -> Result<(), Box<dyn std::error::Error>> {
        // CRC mismatch on Stored entry
        let mut stored_docx = minimal_ooxml(LokDocumentFormat::Docx, ZIP_METHOD_STORED, false)?;
        let pos = stored_docx
            .windows(7)
            .position(|w| w == b"<root/>")
            .ok_or("missing <root/> in stored zip")?;
        stored_docx[pos + 1] = b'X';
        assert!(matches!(
            validate_ooxml_archive(LokDocumentFormat::Docx, &stored_docx),
            Err(LokError::InvalidArgument(_))
        ));

        // Unsupported compression method (9 = Deflate64)
        let bad_method = build_zip(
            &[
                ("[Content_Types].xml", b"<Types/>"),
                ("_rels/.rels", b"<Relationships/>"),
                ("word/document.xml", b"<w:document/>"),
            ],
            9,
            false,
        )?;
        assert!(matches!(
            validate_ooxml_archive(LokDocumentFormat::Docx, &bad_method),
            Err(LokError::InvalidArgument(_))
        ));

        // Non-XML content in root part
        let non_xml = build_zip(
            &[
                ("[Content_Types].xml", b"<Types/>"),
                ("_rels/.rels", b"<Relationships/>"),
                ("word/document.xml", b"NOT XML AT ALL"),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        assert!(matches!(
            validate_ooxml_archive(LokDocumentFormat::Docx, &non_xml),
            Err(LokError::InvalidArgument(_))
        ));

        // Path traversal entry name
        let traversal = build_zip(
            &[
                ("[Content_Types].xml", b"<Types/>"),
                ("_rels/.rels", b"<Relationships/>"),
                ("word/document.xml", b"<w:document/>"),
                ("../escape.xml", b"<x/>"),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        assert!(matches!(
            validate_ooxml_archive(LokDocumentFormat::Docx, &traversal),
            Err(LokError::InvalidArgument(_))
        ));

        // Declared zip bomb (> 128 MiB uncompressed size in Central Directory)
        let mut bomb = minimal_ooxml(LokDocumentFormat::Docx, ZIP_METHOD_DEFLATE, false)?;
        let cd_pos = bomb
            .windows(4)
            .position(|w| w == ZIP_CENTRAL_DIR_SIG)
            .ok_or("missing central directory")?;
        let huge_uncomp: u32 = 200 * 1024 * 1024;
        bomb[cd_pos + 24..cd_pos + 28].copy_from_slice(&huge_uncomp.to_le_bytes());
        assert!(matches!(
            validate_ooxml_archive(LokDocumentFormat::Docx, &bomb),
            Err(LokError::InvalidArgument(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_missing_rels_and_malformed_xml() -> Result<(), Box<dyn std::error::Error>> {
        let valid_ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#;
        let valid_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships/>"#;
        let valid_doc = br#"<?xml version="1.0" encoding="UTF-8"?><root/>"#;

        // 1. Missing `_rels/.rels` across all formats
        for fmt in [
            LokDocumentFormat::Docx,
            LokDocumentFormat::Xlsx,
            LokDocumentFormat::Pptx,
        ] {
            let no_rels = build_zip(
                &[
                    ("[Content_Types].xml", valid_ct),
                    (expected_ooxml_root_part(fmt), valid_doc),
                ],
                ZIP_METHOD_DEFLATE,
                false,
            )?;
            assert!(
                matches!(
                    validate_ooxml_archive(fmt, &no_rels),
                    Err(LokError::InvalidArgument(_))
                ),
                "expected missing _rels/.rels to fail for {fmt:?}"
            );
        }

        // 2. Truncated / malformed XML in `[Content_Types].xml`, `_rels/.rels`, and root part
        let malformed_xml_cases: &[&[u8]] = &[
            b"",
            b"   \n\t ",
            b"<x",
            b"<root><unclosed>",
            b"<root></other>",
            b"<root attr=\"unclosed/>",
            b"<a/><b/>",
            b"<root/>trailing_junk",
            b"<root><child",
        ];
        for bad_xml in malformed_xml_cases {
            for (label, entries) in [
                (
                    "[Content_Types].xml",
                    [
                        ("[Content_Types].xml", *bad_xml),
                        ("_rels/.rels", valid_rels),
                        ("word/document.xml", valid_doc),
                    ],
                ),
                (
                    "_rels/.rels",
                    [
                        ("[Content_Types].xml", valid_ct),
                        ("_rels/.rels", *bad_xml),
                        ("word/document.xml", valid_doc),
                    ],
                ),
                (
                    "word/document.xml",
                    [
                        ("[Content_Types].xml", valid_ct),
                        ("_rels/.rels", valid_rels),
                        ("word/document.xml", *bad_xml),
                    ],
                ),
            ] {
                let archive = build_zip(&entries, ZIP_METHOD_DEFLATE, false)?;
                assert!(
                    matches!(
                        validate_ooxml_archive(LokDocumentFormat::Docx, &archive),
                        Err(LokError::InvalidArgument(_))
                    ),
                    "expected malformed {label} to fail: {:?}",
                    String::from_utf8_lossy(bad_xml)
                );
            }
        }

        Ok(())
    }

    #[test]
    fn rejects_xxe_zip64_gap_and_eocd_comment_signature() -> Result<(), Box<dyn std::error::Error>>
    {
        let valid_ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#;
        let valid_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships/>"#;
        let valid_doc = br#"<?xml version="1.0" encoding="UTF-8"?><root/>"#;

        // 1. `<!DOCTYPE` / `<!ENTITY` XXE & billion-laughs payloads (case-insensitive)
        let xxe_cases: &[&[u8]] = &[
            br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>"#,
            br#"<?xml version="1.0"?><!doctype root SYSTEM "http://127.0.0.1/evil.dtd"><root/>"#,
            br#"<?xml version="1.0"?><!DocType root><root/>"#,
            br#"<?xml version="1.0"?><root><!ENTITY lol "lol"></root>"#,
        ];
        for xxe in xxe_cases {
            let xxe_zip = build_zip(
                &[
                    ("[Content_Types].xml", valid_ct),
                    ("_rels/.rels", valid_rels),
                    ("word/document.xml", *xxe),
                ],
                ZIP_METHOD_DEFLATE,
                false,
            )?;
            assert!(
                matches!(
                    validate_ooxml_archive(LokDocumentFormat::Docx, &xxe_zip),
                    Err(LokError::InvalidArgument(_))
                ),
                "expected DTD/XXE payload to fail: {:?}",
                String::from_utf8_lossy(xxe)
            );
        }

        // 2. Smuggled ZIP64 EOCD + Locator (`PK\x06\x06` + `PK\x06\x07`) between CD and non-sentinel EOCD
        let mut smuggled_zip64 = Vec::new();
        smuggled_zip64.extend_from_slice(&[0x50, 0x4b, 0x06, 0x06]); // ZIP64 EOCD sig
        smuggled_zip64.extend_from_slice(&[0u8; 52]);
        smuggled_zip64.extend_from_slice(&[0x50, 0x4b, 0x06, 0x07]); // ZIP64 Locator sig
        smuggled_zip64.extend_from_slice(&[0u8; 16]);
        let zip64_gap = build_zip_with_tail(
            &[
                ("[Content_Types].xml", valid_ct),
                ("_rels/.rels", valid_rels),
                ("word/document.xml", valid_doc),
            ],
            ZIP_METHOD_DEFLATE,
            false,
            &smuggled_zip64,
            &[],
        )?;
        assert!(matches!(
            validate_ooxml_archive(LokDocumentFormat::Docx, &zip64_gap),
            Err(LokError::InvalidArgument(_))
        ));

        // 3. EOCD comment containing `PK\x05\x06` differential signature
        let eocd_comment_smuggle = build_zip_with_tail(
            &[
                ("[Content_Types].xml", valid_ct),
                ("_rels/.rels", valid_rels),
                ("word/document.xml", valid_doc),
            ],
            ZIP_METHOD_DEFLATE,
            false,
            &[],
            b"noise PK\x05\x06 trailing",
        )?;
        assert!(matches!(
            validate_ooxml_archive(LokDocumentFormat::Docx, &eocd_comment_smuggle),
            Err(LokError::InvalidArgument(_))
        ));

        Ok(())
    }

    #[test]
    fn rejects_xxe_and_malformed_xml_in_secondary_xml_and_rels_parts()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid_ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#;
        let valid_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships/>"#;
        let valid_root = br#"<?xml version="1.0" encoding="UTF-8"?><root/>"#;
        let xxe_payload = br#"<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><r>&e;</r>"#;
        let malformed_payload = br#"<?xml version="1.0"?><r><unclosed>"#;

        // Secondary `.xml` and `.rels` parts across Docx, Xlsx, Pptx (including uppercase extensions).
        let secondary_cases: &[(LokDocumentFormat, &str)] = &[
            (LokDocumentFormat::Docx, "word/_rels/document.xml.rels"),
            (LokDocumentFormat::Docx, "word/styles.xml"),
            (LokDocumentFormat::Docx, "word/CUSTOM.XML"),
            (LokDocumentFormat::Docx, "word/_rels/EXTRA.RELS"),
            (LokDocumentFormat::Xlsx, "xl/worksheets/sheet1.xml"),
            (LokDocumentFormat::Xlsx, "xl/sharedStrings.xml"),
            (LokDocumentFormat::Xlsx, "xl/_rels/workbook.xml.rels"),
            (LokDocumentFormat::Pptx, "ppt/slides/slide1.xml"),
            (LokDocumentFormat::Pptx, "ppt/_rels/presentation.xml.rels"),
        ];

        for &(fmt, secondary_part) in secondary_cases {
            let root_part = expected_ooxml_root_part(fmt);
            for (kind, bad_bytes) in [
                ("xxe", xxe_payload.as_slice()),
                ("malformed", malformed_payload.as_slice()),
            ] {
                let archive = build_zip(
                    &[
                        ("[Content_Types].xml", valid_ct),
                        ("_rels/.rels", valid_rels),
                        (root_part, valid_root),
                        (secondary_part, bad_bytes),
                    ],
                    ZIP_METHOD_DEFLATE,
                    false,
                )?;
                assert!(
                    matches!(
                        validate_ooxml_archive(fmt, &archive),
                        Err(LokError::InvalidArgument(_))
                    ),
                    "expected {kind} payload in secondary part `{secondary_part}` ({fmt:?}) to fail"
                );
            }
        }

        // Valid secondary `.xml`/`.rels` parts alongside non-UTF-8 binary media parts pass cleanly.
        let valid_with_secondary_and_binary = build_zip(
            &[
                ("[Content_Types].xml", valid_ct),
                ("_rels/.rels", valid_rels),
                ("word/document.xml", valid_root),
                ("word/_rels/document.xml.rels", valid_rels),
                ("word/styles.xml", br#"<?xml version="1.0"?><styles/>"#),
                ("word/media/image1.png", b"\x89PNG\r\n\x1a\n\xff\x00\xfe"),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        validate_ooxml_archive(LokDocumentFormat::Docx, &valid_with_secondary_and_binary)?;

        Ok(())
    }

    #[test]
    fn validates_non_xml_extension_parts_referenced_by_content_types_or_rels()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid_rels = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;
        let valid_root = br#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>"#;
        let xxe_payload =
            br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>"#;

        // 1. Non-`.xml` part declared XML via `[Content_Types].xml` `<Override>` with XXE MUST fail.
        let ct_override = br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/comments.dat" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/></Types>"#;
        let archive_override = build_zip(
            &[
                ("[Content_Types].xml", ct_override),
                ("_rels/.rels", valid_rels),
                ("word/document.xml", valid_root),
                ("word/comments.dat", xxe_payload),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        assert!(
            matches!(
                validate_ooxml_archive(LokDocumentFormat::Docx, &archive_override),
                Err(LokError::InvalidArgument(_))
            ),
            "non-.xml part declared +xml in [Content_Types].xml Override with DOCTYPE must be rejected"
        );

        // 2. Non-`.xml` part declared XML via `[Content_Types].xml` `<Default>` with XXE MUST fail.
        let ct_default = br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="vml" ContentType="application/vnd.openxmlformats-officedocument.vmlDrawing"/></Types>"#;
        let archive_default = build_zip(
            &[
                ("[Content_Types].xml", ct_default),
                ("_rels/.rels", valid_rels),
                ("word/document.xml", valid_root),
                ("word/drawing1.vml", xxe_payload),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        assert!(
            matches!(
                validate_ooxml_archive(LokDocumentFormat::Docx, &archive_default),
                Err(LokError::InvalidArgument(_))
            ),
            "non-.xml part declared XML via [Content_Types].xml Default with DOCTYPE must be rejected"
        );

        // 3. Non-`.xml` part referenced via `.rels` (even with spoofed octet-stream ContentType) with XXE MUST fail.
        let ct_binary = br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="dat" ContentType="application/octet-stream"/><Default Extension="png" ContentType="image/png"/></Types>"#;
        let doc_rels_xxe = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="hidden_comments.dat"/></Relationships>"#;
        let archive_rels = build_zip(
            &[
                ("[Content_Types].xml", ct_binary),
                ("_rels/.rels", valid_rels),
                ("word/document.xml", valid_root),
                ("word/_rels/document.xml.rels", doc_rels_xxe),
                ("word/hidden_comments.dat", xxe_payload),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        assert!(
            matches!(
                validate_ooxml_archive(LokDocumentFormat::Docx, &archive_rels),
                Err(LokError::InvalidArgument(_))
            ),
            "non-.xml part referenced by .rels with DOCTYPE must be rejected"
        );

        // 4. Valid archive with a binary `.png` part referenced by `.rels` MUST pass cleanly.
        let doc_rels_png = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/logo.png"/></Relationships>"#;
        let archive_valid_png = build_zip(
            &[
                ("[Content_Types].xml", ct_binary),
                ("_rels/.rels", valid_rels),
                ("word/document.xml", valid_root),
                ("word/_rels/document.xml.rels", doc_rels_png),
                (
                    "word/media/logo.png",
                    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe",
                ),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        validate_ooxml_archive(LokDocumentFormat::Docx, &archive_valid_png)?;
        Ok(())
    }

    #[test]
    fn normalizes_percent_encoded_opc_targets_dot_slash_entries_and_sniffs_binary_prefix_only()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid_rels = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;
        let valid_root = br#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>"#;
        let xxe_payload =
            br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>"#;
        let ct_binary = br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="dat" ContentType="application/octet-stream"/><Default Extension="bin" ContentType="application/octet-stream"/></Types>"#;

        // 1. Percent-encoded `.rels` target (`sub%2Fhidden%2Edat`) targeting a `./`-prefixed
        //    ZIP entry (`./word/sub/hidden.dat`) with XXE MUST fail closed.
        let doc_rels_encoded = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://example.com/custom" Target="sub%2Fhidden%2Edat"/></Relationships>"#;
        let archive_encoded_rels = build_zip(
            &[
                ("[Content_Types].xml", ct_binary),
                ("_rels/.rels", valid_rels),
                ("word/document.xml", valid_root),
                ("word/_rels/document.xml.rels", doc_rels_encoded),
                ("./word/sub/hidden.dat", xxe_payload),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        assert!(
            matches!(
                validate_ooxml_archive(LokDocumentFormat::Docx, &archive_encoded_rels),
                Err(LokError::InvalidArgument(_))
            ),
            "percent-encoded .rels target matching ./ ZIP entry with XXE must be rejected"
        );

        // 2. Percent-encoded `[Content_Types].xml` Override PartName (`%2Fword%2Foverride%2Edat`)
        //    matching `./word/override.dat` with XXE MUST fail closed.
        let ct_encoded = br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="%2Fword%2Foverride%2Edat" ContentType="application/xml"/></Types>"#;
        let archive_encoded_ct = build_zip(
            &[
                ("[Content_Types].xml", ct_encoded),
                ("_rels/.rels", valid_rels),
                ("word/document.xml", valid_root),
                ("./word/override.dat", xxe_payload),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        assert!(
            matches!(
                validate_ooxml_archive(LokDocumentFormat::Docx, &archive_encoded_ct),
                Err(LokError::InvalidArgument(_))
            ),
            "percent-encoded [Content_Types].xml PartName with XXE must be rejected"
        );

        // 3. Invalid or NUL percent-escapes in `.rels` Target MUST fail closed.
        for bad_target in ["bad%00.dat", "bad%ZZ.dat", "truncated%2"] {
            let bad_rels = format!(
                r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="{bad_target}"/></Relationships>"#
            );
            let archive_bad = build_zip(
                &[
                    ("[Content_Types].xml", ct_binary),
                    ("_rels/.rels", valid_rels),
                    ("word/document.xml", valid_root),
                    ("word/_rels/document.xml.rels", bad_rels.as_bytes()),
                ],
                ZIP_METHOD_DEFLATE,
                false,
            )?;
            assert!(
                matches!(
                    validate_ooxml_archive(LokDocumentFormat::Docx, &archive_bad),
                    Err(LokError::InvalidArgument(_))
                ),
                "invalid OPC percent-escape `{bad_target}` must be rejected"
            );
        }

        // 4. Non-XML binary `.rels` target (with `./` entry) passes via prefix-only sniff,
        //    and `sniff_entry_prefix` caps output strictly to `XML_SNIFF_PREFIX_BYTES` (512).
        let doc_rels_bin = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media%2Fblob%2Ebin"/></Relationships>"#;
        let mut binary_blob = vec![0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        binary_blob.extend(std::iter::repeat_n(0xABu8, 8192));
        let archive_bin = build_zip(
            &[
                ("[Content_Types].xml", ct_binary),
                ("_rels/.rels", valid_rels),
                ("word/document.xml", valid_root),
                ("word/_rels/document.xml.rels", doc_rels_bin),
                ("./word/media/blob.bin", &binary_blob),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        validate_ooxml_archive(LokDocumentFormat::Docx, &archive_bin)?;

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&binary_blob)?;
        let deflated = encoder.finish()?;
        let sniffed = sniff_entry_prefix(ZIP_METHOD_DEFLATE, &deflated)?;
        assert_eq!(sniffed.len(), XML_SNIFF_PREFIX_BYTES);
        assert!(!looks_like_xml_or_dtd(sniffed.as_slice()));
        Ok(())
    }

    #[test]
    fn ooxml_validation_errors_redact_decrypted_part_names_and_xml_tags()
    -> Result<(), Box<dyn std::error::Error>> {
        let ct = br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#;
        let rels = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>"#;
        let doc = br#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>"#;

        // 1. Malformed XML part with sensitive part name + sensitive XML tag name.
        let malformed_xml = b"<?xml version=\"1.0\"?><SECRET_TAG_CANARY_9187><MISMATCH_TAG></SECRET_TAG_CANARY_9187>";
        let archive_bad_xml = build_zip(
            &[
                ("[Content_Types].xml", ct),
                ("_rels/.rels", rels),
                ("word/document.xml", doc),
                ("word/customXml/SECRET_MERGER_PART_9187.xml", malformed_xml),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        let err_xml = validate_ooxml_archive(LokDocumentFormat::Docx, &archive_bad_xml)
            .expect_err("malformed customXml part must fail");
        let msg_xml = err_xml.to_string();
        assert!(
            !msg_xml.contains("SECRET_MERGER_PART_9187"),
            "leaked part name: {msg_xml}"
        );
        assert!(
            !msg_xml.contains("SECRET_TAG_CANARY_9187"),
            "leaked XML tag: {msg_xml}"
        );
        assert!(
            !msg_xml.contains("MISMATCH_TAG"),
            "leaked mismatched tag: {msg_xml}"
        );

        // 2. Malformed `.rels` part with sensitive `.rels` filename.
        let archive_bad_rels = build_zip(
            &[
                ("[Content_Types].xml", ct),
                ("_rels/.rels", rels),
                ("word/document.xml", doc),
                (
                    "word/_rels/SECRET_RELS_9187.rels",
                    b"<Relationships><BROKEN",
                ),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        let err_rels = validate_ooxml_archive(LokDocumentFormat::Docx, &archive_bad_rels)
            .expect_err("malformed .rels part must fail");
        let msg_rels = err_rels.to_string();
        assert!(
            !msg_rels.contains("SECRET_RELS_9187"),
            "leaked rels name: {msg_rels}"
        );

        // 3. Duplicate ZIP entry with sensitive entry name.
        let archive_dup = build_zip(
            &[
                ("[Content_Types].xml", ct),
                ("_rels/.rels", rels),
                ("word/document.xml", doc),
                ("word/SECRET_DUP_9187.xml", doc),
                ("word/SECRET_DUP_9187.xml", doc),
            ],
            ZIP_METHOD_DEFLATE,
            false,
        )?;
        let err_dup = validate_ooxml_archive(LokDocumentFormat::Docx, &archive_dup)
            .expect_err("duplicate ZIP entry must fail");
        let msg_dup = err_dup.to_string();
        assert!(
            !msg_dup.contains("SECRET_DUP_9187"),
            "leaked duplicate entry name: {msg_dup}"
        );
        Ok(())
    }
}
