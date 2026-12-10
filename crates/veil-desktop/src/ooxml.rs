//! Pure-safe in-memory OOXML & ZIP (Store Method 0 + Deflate Method 8) engine for
//! `veil-desktop` (Story #91 AC2).
//!
//! # Security & Zero-Disk Invariants
//! - Operates strictly in memory (`&[u8]` / `Cursor` -> `Zeroizing<Vec<u8>>`), writing ZERO
//!   host temporary files.
//! - Enforces strict decompression-bomb bounds on every ZIP entry and across the entire
//!   archive: entry count cap (`MAX_ZIP_ENTRIES = 256`), per-entry inflated cap
//!   (`MAX_ZIP_ENTRY_UNCOMPRESSED_BYTES = 16 MiB` clamped to `max_total_bytes`), cumulative
//!   inflated cap (`max_total_bytes`, default 32 MiB), compression-ratio cap (`100:1` with
//!   a `64 KiB` small-entry floor to avoid false positives on tiny XML parts), and streaming
//!   bounded `Read::take(entry_hard_cap + 1)` decompression so lying ZIP headers cannot OOM.
//! - Rejects encrypted entries (general-purpose flags bits 0, 6, 13), ZIP64 sentinels,
//!   overlapping local entry ranges, path traversal (`..`, `.`, leading `/`, `\`, `:`,
//!   control chars), case-insensitive duplicate entry names, non-empty directory entries,
//!   and IEEE 802.3 CRC-32 mismatches.
//! - Preserves untouched archive parts (`styles.xml`, `theme1.xml`, `numbering.xml`,
//!   `sharedStrings.xml`, `slideMasters/*`, `slideLayouts/*`, `media/*`, `_rels/*`, etc.),
//!   original compression methods, and XML formatting (`<w:pPr>`, `<w:rPr>`, `<w:sectPr>`,
//!   `<cols>`, `<sheetViews>`, cell `s="..."` styles, `<a:pPr>`, `<a:rPr>`, namespaces)
//!   across round-trip edits.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{Cursor, Read as _, Write as _};
use std::ops::ControlFlow;

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use zeroize::{Zeroize, Zeroizing};

use crate::editor_runtime::{
    DocxDocument, EditableDocumentContent, EditableDocumentFormat, PptxDocument, PptxSlide,
    XlsxDocument, XlsxSheet,
};
use crate::error::DesktopError;

/// Secret-free structural hint for index-preserving OOXML round-trip patching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OoxmlPatchHint {
    DeleteDocxParagraph(usize),
    DeletePptxSlide(usize),
}

/// ZIP local file header signature (`PK\x03\x04`).
pub(crate) const ZIP_LOCAL_FILE_HEADER_SIG: u32 = 0x0403_4B50;
/// Optional ZIP data descriptor signature (`PK\x07\x08`).
pub(crate) const ZIP_DATA_DESCRIPTOR_SIG: u32 = 0x0807_4B50;
/// ZIP central directory file header signature (`PK\x01\x02`).
pub(crate) const ZIP_CENTRAL_DIR_HEADER_SIG: u32 = 0x0201_4B50;
/// ZIP end of central directory signature (`PK\x05\x06`).
pub(crate) const ZIP_EOCD_SIG: u32 = 0x0605_4B50;

/// ZIP Stored (uncompressed) compression method (0).
pub(crate) const ZIP_METHOD_STORE: u16 = 0;
/// ZIP Deflate compression method (8).
pub(crate) const ZIP_METHOD_DEFLATE: u16 = 8;

/// General-purpose bit 0: traditional PKWARE encryption.
const ZIP_FLAG_ENCRYPTED: u16 = 0x0001;
/// General-purpose bit 3: sizes and CRC follow payload in a Data Descriptor.
const ZIP_FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
/// General-purpose bit 5: compressed patched data (unsupported).
const ZIP_FLAG_PATCHED_DATA: u16 = 0x0020;
/// General-purpose bit 6: strong encryption.
const ZIP_FLAG_STRONG_ENCRYPTION: u16 = 0x0040;
/// General-purpose bit 11: UTF-8 encoded filename and comment.
const ZIP_FLAG_UTF8: u16 = 0x0800;
/// General-purpose bit 13: encrypted central directory.
const ZIP_FLAG_CENTRAL_DIR_ENCRYPTED: u16 = 0x2000;
/// Security-relevant flags that must agree between central directory and local header.
const ZIP_FLAG_SECURITY_MASK: u16 = ZIP_FLAG_ENCRYPTED
    | ZIP_FLAG_DATA_DESCRIPTOR
    | ZIP_FLAG_STRONG_ENCRYPTION
    | ZIP_FLAG_CENTRAL_DIR_ENCRYPTED;

/// Maximum number of ZIP entries permitted in a single OOXML archive.
pub(crate) const MAX_ZIP_ENTRIES: usize = 256;
/// Maximum uncompressed byte size permitted for any single OOXML archive entry (16 MiB).
pub(crate) const MAX_ZIP_ENTRY_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
/// Maximum allowed decompression expansion ratio (100:1) above [`MIN_UNCOMPRESSED_BYTES_FOR_RATIO_CHECK`].
pub(crate) const MAX_ZIP_COMPRESSION_RATIO: usize = 100;
/// Minimum uncompressed entry size (64 KiB) before enforcing [`MAX_ZIP_COMPRESSION_RATIO`]
/// so valid small XML parts (e.g., 8 KiB `styles.xml`) never false-positive.
pub(crate) const MIN_UNCOMPRESSED_BYTES_FOR_RATIO_CHECK: usize = 64 * 1024;

/// Maximum rows parsed from any single `.xlsx` worksheet.
pub(crate) const MAX_XLSX_ROWS: usize = 10_000;
/// Maximum columns parsed from any single `.xlsx` worksheet row.
pub(crate) const MAX_XLSX_COLS: usize = 256;
/// Maximum total cells parsed across all worksheets in a single `.xlsx` workbook.
pub(crate) const MAX_XLSX_TOTAL_CELLS: usize = 200_000;
/// Maximum worksheets parsed in a single `.xlsx` workbook.
pub(crate) const MAX_XLSX_SHEETS: usize = 128;
/// Maximum cumulative structural rows parsed across all worksheets in a single `.xlsx` workbook.
pub(crate) const MAX_XLSX_TOTAL_ROWS: usize = 50_000;
/// Maximum shared string table entries (`<si>`) parsed from `xl/sharedStrings.xml`.
pub(crate) const MAX_XLSX_SHARED_STRINGS: usize = 100_000;
/// Maximum `<t>` text run elements permitted inside a single `.xlsx` `inlineStr` cell.
pub(crate) const MAX_XLSX_CELL_TEXT_ELEMENTS: usize = 4_096;

/// Maximum paragraphs parsed from a single `.docx` document.
pub(crate) const MAX_DOCX_PARAGRAPHS: usize = 20_000;
/// Maximum text runs (`<w:t>`) parsed across a single `.docx` document.
pub(crate) const MAX_DOCX_TOTAL_RUNS: usize = 100_000;

/// Maximum slides parsed from a single `.pptx` presentation.
pub(crate) const MAX_PPTX_SLIDES: usize = 256;
/// Maximum `DrawingML` paragraphs (`<a:p>`) parsed across an entire `.pptx` presentation.
pub(crate) const MAX_PPTX_TOTAL_PARAGRAPHS: usize = 20_000;

/// Maximum package metadata elements scanned when updating OPC manifests
/// (`workbook.xml`, `presentation.xml`, `.rels`, `[Content_Types].xml`).
const MAX_OPC_METADATA_ELEMENTS: usize = 4_096;

/// Single extracted ZIP entry held strictly in zeroizing memory.
#[derive(Debug)]
pub(crate) struct ZipEntryRecord {
    pub(crate) name: String,
    pub(crate) method: u16,
    pub(crate) data: Zeroizing<Vec<u8>>,
}

/// Ordered in-memory representation of a validated OOXML ZIP archive.
///
/// `index` is keyed strictly by ASCII-lowercased entry name (`name.to_ascii_lowercase()`)
/// so lookups, in-place updates, and removals uphold the exact same case-insensitive
/// uniqueness invariant enforced by [`parse_zip_archive`].
#[derive(Debug)]
pub(crate) struct ParsedZipArchive {
    pub(crate) entries: Vec<ZipEntryRecord>,
    index: BTreeMap<String, usize>,
}

impl ParsedZipArchive {
    pub(crate) fn get(&self, name: &str) -> Option<&[u8]> {
        let key = name.to_ascii_lowercase();
        self.index
            .get(&key)
            .and_then(|&idx| self.entries.get(idx))
            .map(|entry| entry.data.as_slice())
    }

    pub(crate) fn contains_key(&self, name: &str) -> bool {
        self.index.contains_key(&name.to_ascii_lowercase())
    }

    fn set_or_insert(&mut self, name: String, method: u16, data: Zeroizing<Vec<u8>>) {
        let key = name.to_ascii_lowercase();
        if let Some(&idx) = self.index.get(&key)
            && let Some(slot) = self.entries.get_mut(idx)
        {
            slot.data = data;
            return;
        }
        let idx = self.entries.len();
        self.index.insert(key, idx);
        self.entries.push(ZipEntryRecord { name, method, data });
    }

    fn remove(&mut self, name: &str) {
        let key = name.to_ascii_lowercase();
        if let Some(&pos) = self.index.get(&key)
            && pos < self.entries.len()
        {
            self.entries.remove(pos);
            self.rebuild_index();
        }
    }

    fn rebuild_index(&mut self) {
        self.index.clear();
        for (idx, entry) in self.entries.iter().enumerate() {
            self.index.insert(entry.name.to_ascii_lowercase(), idx);
        }
    }

    fn preferred_method(&self) -> u16 {
        if self
            .entries
            .iter()
            .any(|entry| entry.method == ZIP_METHOD_DEFLATE)
        {
            ZIP_METHOD_DEFLATE
        } else {
            ZIP_METHOD_STORE
        }
    }

    fn serialize(&self) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
        if self.entries.len() > MAX_ZIP_ENTRIES {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "OOXML archive entry count ({}) exceeds safety limit ({MAX_ZIP_ENTRIES})",
                self.entries.len()
            )));
        }
        let refs: Vec<(&str, u16, &[u8])> = self
            .entries
            .iter()
            .map(|e| (e.name.as_str(), e.method, e.data.as_slice()))
            .collect();
        build_zip_archive_with_methods(&refs)
    }
}

struct ZeroizingStringVec(Vec<String>);

impl Drop for ZeroizingStringVec {
    fn drop(&mut self) {
        for s in &mut self.0 {
            s.zeroize();
        }
        self.0.clear();
    }
}

struct ZeroizingXlsxRows(Vec<Vec<String>>);

impl Drop for ZeroizingXlsxRows {
    fn drop(&mut self) {
        for row in &mut self.0 {
            for cell in row.iter_mut() {
                cell.zeroize();
            }
            row.clear();
        }
        self.0.clear();
    }
}

// ---------------------------------------------------------------------------
// Top-Level OOXML Parse / Serialize / Formatting-Preserving Repack API
// ---------------------------------------------------------------------------

/// Parses raw plaintext bytes into an [`EditableDocumentContent`] enforcing `max_total_bytes`
/// for cumulative uncompressed OOXML extraction.
#[allow(clippy::too_many_lines)]
pub(crate) fn parse_document_bytes_with_limit(
    format: EditableDocumentFormat,
    bytes: &[u8],
    max_total_bytes: usize,
) -> Result<EditableDocumentContent, DesktopError> {
    match format {
        EditableDocumentFormat::Txt => {
            if bytes.len() > max_total_bytes {
                return Err(DesktopError::InvalidInput(format!(
                    "plain-text document exceeds maximum editable size of {max_total_bytes} bytes"
                )));
            }
            let text = std::str::from_utf8(bytes)
                .map_err(|_| {
                    DesktopError::InvalidInput("plain-text document is not valid UTF-8".to_owned())
                })?
                .to_owned();
            Ok(EditableDocumentContent::Txt { text })
        }
        EditableDocumentFormat::Markdown => {
            if bytes.len() > max_total_bytes {
                return Err(DesktopError::InvalidInput(format!(
                    "markdown document exceeds maximum editable size of {max_total_bytes} bytes"
                )));
            }
            if bytes.contains(&0) {
                return Err(DesktopError::InvalidInput(
                    "markdown document cannot contain NUL bytes".to_owned(),
                ));
            }
            let text = std::str::from_utf8(bytes)
                .map_err(|_| {
                    DesktopError::InvalidInput("markdown document is not valid UTF-8".to_owned())
                })?
                .to_owned();
            if crate::viewer::detect_magic_format(bytes).is_ok() {
                return Err(DesktopError::InvalidInput(
                    "markdown document cannot start with a binary document magic header".to_owned(),
                ));
            }
            Ok(EditableDocumentContent::Markdown { text })
        }
        EditableDocumentFormat::Docx => {
            if bytes.is_empty() {
                return Ok(EditableDocumentContent::Docx(DocxDocument {
                    paragraphs: vec![String::new()],
                }));
            }
            let archive = parse_zip_archive(bytes, max_total_bytes)?;
            let doc_xml = archive.get("word/document.xml").ok_or_else(|| {
                DesktopError::InvalidInput(
                    "`.docx` archive missing required `word/document.xml` entry".to_owned(),
                )
            })?;
            let xml_str = std::str::from_utf8(doc_xml).map_err(|_| {
                DesktopError::InvalidInput("`word/document.xml` is not valid UTF-8".to_owned())
            })?;
            Ok(EditableDocumentContent::Docx(parse_docx_xml_bounded(
                xml_str,
                max_total_bytes,
            )?))
        }
        EditableDocumentFormat::Xlsx => {
            if bytes.is_empty() {
                return Ok(EditableDocumentContent::Xlsx(XlsxDocument {
                    sheets: vec![XlsxSheet {
                        name: "Sheet1".to_owned(),
                        rows: vec![vec![String::new()]],
                    }],
                }));
            }
            let archive = parse_zip_archive(bytes, max_total_bytes)?;
            let wb_xml = archive.get("xl/workbook.xml").ok_or_else(|| {
                DesktopError::InvalidInput(
                    "`.xlsx` archive missing required `xl/workbook.xml` entry".to_owned(),
                )
            })?;
            let wb_str = std::str::from_utf8(wb_xml).map_err(|_| {
                DesktopError::InvalidInput("`xl/workbook.xml` is not valid UTF-8".to_owned())
            })?;
            let shared_strings =
                ZeroizingStringVec(if let Some(raw_ss) = archive.get("xl/sharedStrings.xml") {
                    if let Ok(ss_str) = std::str::from_utf8(raw_ss) {
                        parse_xlsx_shared_strings_bounded(ss_str, max_total_bytes)?
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                });
            Ok(EditableDocumentContent::Xlsx(parse_xlsx_entries(
                wb_str,
                &archive,
                &shared_strings.0,
                max_total_bytes,
            )?))
        }
        EditableDocumentFormat::Pptx => {
            if bytes.is_empty() {
                return Ok(EditableDocumentContent::Pptx(PptxDocument {
                    slides: vec![PptxSlide {
                        title: String::new(),
                        body: String::new(),
                    }],
                }));
            }
            let archive = parse_zip_archive(bytes, max_total_bytes)?;
            if !archive.contains_key("ppt/presentation.xml") {
                return Err(DesktopError::InvalidInput(
                    "`.pptx` archive missing required `ppt/presentation.xml` entry".to_owned(),
                ));
            }
            Ok(EditableDocumentContent::Pptx(parse_pptx_entries(
                &archive,
                max_total_bytes,
            )?))
        }
    }
}

/// Parses and returns canonical in-memory archive bytes (preserving original bytes when
/// non-empty so subsequent edits retain untouched parts and formatting).
pub(crate) fn parse_and_canonicalize_with_limit(
    format: EditableDocumentFormat,
    bytes: &[u8],
    max_total_bytes: usize,
) -> Result<(EditableDocumentContent, Zeroizing<Vec<u8>>), DesktopError> {
    let content = parse_document_bytes_with_limit(format, bytes, max_total_bytes)?;
    let canonical = if bytes.is_empty() {
        serialize_document_content(&content)?
    } else {
        Zeroizing::new(bytes.to_vec())
    };
    Ok((content, canonical))
}

/// Serializes structured [`EditableDocumentContent`] into fresh canonical `.txt` / OOXML bytes.
pub(crate) fn serialize_document_content(
    content: &EditableDocumentContent,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    match content {
        EditableDocumentContent::Txt { text } | EditableDocumentContent::Markdown { text } => {
            Ok(Zeroizing::new(text.as_bytes().to_vec()))
        }
        EditableDocumentContent::Docx(doc) => serialize_docx(doc, ZIP_METHOD_STORE),
        EditableDocumentContent::Xlsx(wb) => serialize_xlsx(wb, ZIP_METHOD_STORE),
        EditableDocumentContent::Pptx(deck) => serialize_pptx(deck, ZIP_METHOD_STORE),
    }
}

/// Re-serializes edited [`EditableDocumentContent`] while preserving all untouched entries,
/// original compression methods (Deflate or Store), styles, themes, relationships, media,
/// and XML formatting from `original_bytes`.
pub(crate) fn reserialize_document_content_preserving_package(
    original_bytes: &[u8],
    content: &EditableDocumentContent,
    patch_hint: Option<OoxmlPatchHint>,
    max_total_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    if original_bytes.is_empty()
        || matches!(
            content,
            EditableDocumentContent::Txt { .. } | EditableDocumentContent::Markdown { .. }
        )
    {
        return serialize_document_content(content);
    }

    let mut archive = parse_zip_archive(original_bytes, max_total_bytes)?;
    match content {
        EditableDocumentContent::Txt { .. } | EditableDocumentContent::Markdown { .. } => {
            serialize_document_content(content)
        }
        EditableDocumentContent::Docx(doc) => {
            patch_docx_package(&mut archive, doc, patch_hint)?;
            archive.serialize()
        }
        EditableDocumentContent::Xlsx(wb) => {
            patch_xlsx_package(&mut archive, wb, max_total_bytes)?;
            archive.serialize()
        }
        EditableDocumentContent::Pptx(deck) => {
            patch_pptx_package(&mut archive, deck, patch_hint)?;
            archive.serialize()
        }
    }
}

// ---------------------------------------------------------------------------
// Fresh OOXML Serializers (Store or Deflate)
// ---------------------------------------------------------------------------

pub(crate) fn serialize_docx(
    doc: &DocxDocument,
    method: u16,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let mut body = Zeroizing::new(String::new());
    for para in &doc.paragraphs {
        body.push_str("<w:p><w:r><w:t xml:space=\"preserve\">");
        push_xml_escaped(&mut body, para);
        body.push_str("</w:t></w:r></w:p>");
    }
    let document_xml = Zeroizing::new(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">\
         <w:body>{}</w:body></w:document>",
        body.as_str()
    ));
    let content_types = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
        <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
        <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
        <Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
        </Types>";
    let rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>\
        </Relationships>";

    build_zip_archive_with_methods(&[
        ("[Content_Types].xml", method, content_types.as_bytes()),
        ("_rels/.rels", method, rels.as_bytes()),
        ("word/document.xml", method, document_xml.as_bytes()),
    ])
}

pub(crate) fn serialize_xlsx(
    wb: &XlsxDocument,
    method: u16,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let fallback_sheet;
    let sheets: &[XlsxSheet] = if wb.sheets.is_empty() {
        fallback_sheet = [XlsxSheet {
            name: "Sheet1".to_owned(),
            rows: Vec::new(),
        }];
        &fallback_sheet
    } else {
        &wb.sheets
    };

    let mut content_overrides = String::new();
    let mut wb_sheets_xml = Zeroizing::new(String::new());
    let mut wb_rels_xml = String::new();
    let mut owned_entries: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::with_capacity(sheets.len());

    for (idx, sheet) in sheets.iter().enumerate() {
        let sheet_num = idx + 1;
        let part_path = format!("xl/worksheets/sheet{sheet_num}.xml");
        let _ = write!(
            content_overrides,
            "<Override PartName=\"/{part_path}\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
        );
        let mut escaped_name = Zeroizing::new(String::new());
        push_xml_escaped(&mut escaped_name, &sheet.name);
        let _ = write!(
            &mut *wb_sheets_xml,
            "<sheet name=\"{}\" sheetId=\"{sheet_num}\" r:id=\"rId{sheet_num}\"/>",
            escaped_name.as_str()
        );
        let _ = write!(
            wb_rels_xml,
            "<Relationship Id=\"rId{sheet_num}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{sheet_num}.xml\"/>"
        );

        let sheet_xml = build_fresh_worksheet_xml(&sheet.rows);
        owned_entries.push((part_path, Zeroizing::new(sheet_xml.as_bytes().to_vec())));
    }

    let content_types = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
         <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
         {content_overrides}</Types>"
    );
    let root_rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>\
        </Relationships>";
    let workbook_xml = Zeroizing::new(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" \
         xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
         <sheets>{}</sheets></workbook>",
        wb_sheets_xml.as_str()
    ));
    let workbook_rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         {wb_rels_xml}</Relationships>"
    );

    let mut entries: Vec<(&str, u16, &[u8])> = vec![
        ("[Content_Types].xml", method, content_types.as_bytes()),
        ("_rels/.rels", method, root_rels.as_bytes()),
        ("xl/workbook.xml", method, workbook_xml.as_bytes()),
        (
            "xl/_rels/workbook.xml.rels",
            method,
            workbook_rels.as_bytes(),
        ),
    ];
    for (path, data) in &owned_entries {
        entries.push((path.as_str(), method, data.as_slice()));
    }
    build_zip_archive_with_methods(&entries)
}

pub(crate) fn serialize_pptx(
    deck: &PptxDocument,
    method: u16,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let mut content_overrides = String::new();
    let mut sld_id_list = String::new();
    let mut pres_rels = String::new();
    let mut owned_slides: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::with_capacity(deck.slides.len());

    for (idx, slide) in deck.slides.iter().enumerate() {
        let slide_num = idx + 1;
        let slide_id = 256 + idx;
        let part_path = format!("ppt/slides/slide{slide_num}.xml");
        let _ = write!(
            content_overrides,
            "<Override PartName=\"/{part_path}\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/>"
        );
        let _ = write!(
            sld_id_list,
            "<p:sldId id=\"{slide_id}\" r:id=\"rId{slide_num}\"/>"
        );
        let _ = write!(
            pres_rels,
            "<Relationship Id=\"rId{slide_num}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide{slide_num}.xml\"/>"
        );

        let slide_xml = build_fresh_slide_xml(slide);
        owned_slides.push((part_path, Zeroizing::new(slide_xml.as_bytes().to_vec())));
    }

    let content_types = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
         <Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>\
         {content_overrides}</Types>"
    );
    let root_rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"ppt/presentation.xml\"/>\
        </Relationships>";
    let presentation_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <p:presentation xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\" \
         xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
         <p:sldIdLst>{sld_id_list}</p:sldIdLst></p:presentation>"
    );
    let presentation_rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         {pres_rels}</Relationships>"
    );

    let mut entries: Vec<(&str, u16, &[u8])> = vec![
        ("[Content_Types].xml", method, content_types.as_bytes()),
        ("_rels/.rels", method, root_rels.as_bytes()),
        ("ppt/presentation.xml", method, presentation_xml.as_bytes()),
        (
            "ppt/_rels/presentation.xml.rels",
            method,
            presentation_rels.as_bytes(),
        ),
    ];
    for (path, data) in &owned_slides {
        entries.push((path.as_str(), method, data.as_slice()));
    }
    build_zip_archive_with_methods(&entries)
}

fn build_fresh_worksheet_xml(rows: &[Vec<String>]) -> Zeroizing<String> {
    let mut rows_xml = Zeroizing::new(String::new());
    for (row_idx, row) in rows.iter().enumerate() {
        let row_num = row_idx + 1;
        let _ = write!(&mut *rows_xml, "<row r=\"{row_num}\">");
        for (col_idx, cell) in row.iter().enumerate() {
            let col_ref = format!("{}{row_num}", column_index_to_letters(col_idx));
            let _ = write!(
                &mut *rows_xml,
                "<c r=\"{col_ref}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">"
            );
            push_xml_escaped(&mut rows_xml, cell);
            rows_xml.push_str("</t></is></c>");
        }
        rows_xml.push_str("</row>");
    }
    Zeroizing::new(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
         <sheetData>{}</sheetData></worksheet>",
        rows_xml.as_str()
    ))
}

fn build_fresh_slide_xml(slide: &PptxSlide) -> Zeroizing<String> {
    let mut title_escaped = Zeroizing::new(String::new());
    push_xml_escaped(&mut title_escaped, &slide.title);
    let mut body_paragraphs = Zeroizing::new(String::new());
    for line in slide.body.split('\n') {
        body_paragraphs.push_str("<a:p><a:r><a:t>");
        push_xml_escaped(&mut body_paragraphs, line);
        body_paragraphs.push_str("</a:t></a:r></a:p>");
    }
    Zeroizing::new(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <p:sld xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" \
         xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\">\
         <p:cSld><p:spTree>\
         <p:sp><p:txBody><a:p><a:r><a:t>{}</a:t></a:r></a:p></p:txBody></p:sp>\
         <p:sp><p:txBody>{}</p:txBody></p:sp>\
         </p:spTree></p:cSld></p:sld>",
        title_escaped.as_str(),
        body_paragraphs.as_str()
    ))
}

// ---------------------------------------------------------------------------
// Formatting-Preserving Surgical OOXML Patchers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct ElementSpan {
    /// Start byte offset of `<tag` in source XML.
    start: usize,
    /// End byte offset immediately after `</tag>` or `/>` in source XML.
    end: usize,
    /// Byte offset immediately after the opening `>` (equal to `end` if self-closing).
    body_start: usize,
    /// Byte offset of `</tag>` (equal to `end` if self-closing).
    body_end: usize,
    /// Whether this span is a self-closing empty element (`<tag .../>`).
    is_self_closing: bool,
}

#[derive(Debug, Clone, Copy)]
struct QualifiedElementSpan<'a> {
    span: ElementSpan,
    /// Full qualified tag name matched in the source XML (e.g., `"x:sheets"` or `"sheets"`).
    qualified_name: &'a str,
    /// Namespace prefix including the trailing colon if present (e.g., `"x:"` or `""`).
    prefix_with_colon: &'a str,
}

/// Splits an XML tag name into `(prefix_with_colon, local_name)`.
/// Returns `None` for empty names, declarations (`!`/`?`), or malformed colons.
fn split_qualified_xml_name(qname: &str) -> Option<(&str, &str)> {
    if qname.is_empty() || qname.starts_with('!') || qname.starts_with('?') {
        return None;
    }
    if let Some(colon_idx) = qname.find(':') {
        if colon_idx == 0 || colon_idx + 1 >= qname.len() || qname[colon_idx + 1..].contains(':') {
            return None;
        }
        let prefix = &qname[..colon_idx];
        if prefix.bytes().any(|b| {
            matches!(
                b,
                b'"' | b'\'' | b'<' | b'>' | b'=' | b'&' | b'/' | b' ' | b'\t' | b'\r' | b'\n'
            )
        }) {
            return None;
        }
        Some((&qname[..=colon_idx], &qname[colon_idx + 1..]))
    } else {
        Some(("", qname))
    }
}

/// Finds the byte offset of the closing `>` of an XML tag starting at `from`, skipping
/// quoted attribute values (`"..."` and `'...'`) so `>` inside attributes never truncates a tag.
fn find_tag_close_angle(bytes: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_xml_tag_boundary(byte: Option<u8>) -> bool {
    matches!(byte, Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'))
}

fn is_xml_close_tag_boundary(byte: Option<u8>) -> bool {
    matches!(byte, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n'))
}

/// If `xml[i..]` starts with an XML comment (`<!--`), CDATA (`<![CDATA[`), or processing
/// instruction (`<?`), returns `Some(next_index)` advancing past it (or `Some(xml.len())` if
/// unterminated). Returns `None` for normal elements.
fn skip_xml_non_element_construct(xml: &str, i: usize) -> Option<usize> {
    let bytes = &xml.as_bytes()[i..];
    for (prefix, terminator) in [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")] {
        if bytes.starts_with(prefix.as_bytes()) {
            let body_start = i + prefix.len();
            return Some(
                xml[body_start..]
                    .find(terminator)
                    .map_or(xml.len(), |rel| body_start + rel + terminator.len()),
            );
        }
    }
    None
}

fn visit_non_overlapping_element_spans<F>(
    xml: &str,
    tag: &str,
    mut on_span: F,
) -> Result<(), DesktopError>
where
    F: FnMut(ElementSpan) -> Result<ControlFlow<()>, DesktopError>,
{
    if tag.is_empty() {
        return Ok(());
    }
    let bytes = xml.as_bytes();
    let tag_bytes = tag.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut outer_start = 0usize;
    let mut outer_body_start = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if let Some(next_i) = skip_xml_non_element_construct(xml, i) {
            i = next_i;
            continue;
        }
        // Handle closing tags `</...>`.
        if bytes.get(i + 1) == Some(&b'/') {
            let name_start = i + 2;
            let after_name = name_start + tag_bytes.len();
            if bytes.get(name_start..after_name) == Some(tag_bytes)
                && is_xml_close_tag_boundary(bytes.get(after_name).copied())
            {
                let Some(close_angle) = find_tag_close_angle(bytes, after_name) else {
                    break;
                };
                if depth > 0 {
                    depth -= 1;
                    if depth == 0 {
                        let span = ElementSpan {
                            start: outer_start,
                            end: close_angle + 1,
                            body_start: outer_body_start,
                            body_end: i,
                            is_self_closing: false,
                        };
                        if on_span(span)?.is_break() {
                            return Ok(());
                        }
                    }
                }
                i = close_angle + 1;
                continue;
            }
            let Some(close_angle) = find_tag_close_angle(bytes, i + 2) else {
                break;
            };
            i = close_angle + 1;
            continue;
        }
        // Handle opening or self-closing tags `<tag ...>` / `<tag .../>`.
        let name_start = i + 1;
        let after_name = name_start + tag_bytes.len();
        if bytes.get(name_start..after_name) == Some(tag_bytes)
            && is_xml_tag_boundary(bytes.get(after_name).copied())
        {
            let Some(open_end) = find_tag_close_angle(bytes, after_name) else {
                break;
            };
            let is_self_closing = open_end > i + 1 && bytes[open_end - 1] == b'/';
            if is_self_closing {
                if depth == 0 {
                    let end = open_end + 1;
                    let span = ElementSpan {
                        start: i,
                        end,
                        body_start: end,
                        body_end: end,
                        is_self_closing: true,
                    };
                    if on_span(span)?.is_break() {
                        return Ok(());
                    }
                }
            } else {
                if depth == 0 {
                    outer_start = i;
                    outer_body_start = open_end + 1;
                }
                depth += 1;
            }
            i = open_end + 1;
            continue;
        }
        // Skip unrelated tags respecting quoted attributes so `<tag` inside another tag's
        // attribute value is never misread as an element boundary.
        let Some(tag_end) = find_tag_close_angle(bytes, i + 1) else {
            break;
        };
        i = tag_end + 1;
    }

    Ok(())
}

/// Finds the first non-overlapping element span matching `tag`, stopping immediately on the
/// first match without allocating a `Vec`.
fn find_first_element_span(xml: &str, tag: &str) -> Option<ElementSpan> {
    let mut first = None;
    let _ = visit_non_overlapping_element_spans(xml, tag, |span| {
        first = Some(span);
        Ok(ControlFlow::Break(()))
    });
    first
}

fn find_non_overlapping_element_spans_bounded(
    xml: &str,
    tag: &str,
    max_elements: usize,
    limit_label: &str,
) -> Result<Vec<ElementSpan>, DesktopError> {
    let mut spans = Vec::new();
    visit_non_overlapping_element_spans(xml, tag, |span| {
        if spans.len() >= max_elements {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "{limit_label} exceeds safety limit ({max_elements})"
            )));
        }
        spans.push(span);
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(spans)
}

/// Streams non-overlapping element spans matching `local_name` regardless of namespace prefix
/// (`<local>` or `<prefix:local>`), skipping XML comments, CDATA, processing instructions,
/// and quoted `>` inside attribute values, stopping immediately when `on_span` returns
/// `ControlFlow::Break` or an error.
#[allow(clippy::too_many_lines)]
fn visit_non_overlapping_element_spans_by_local_name<'a, F>(
    xml: &'a str,
    local_name: &str,
    mut on_span: F,
) -> Result<(), DesktopError>
where
    F: FnMut(QualifiedElementSpan<'a>) -> Result<ControlFlow<()>, DesktopError>,
{
    if local_name.is_empty() {
        return Ok(());
    }
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut outer_start = 0usize;
    let mut outer_body_start = 0usize;
    let mut active_qname: Option<(&'a str, &'a str)> = None;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if let Some(next_i) = skip_xml_non_element_construct(xml, i) {
            i = next_i;
            continue;
        }
        // Handle closing tags `</...>`.
        if bytes.get(i + 1) == Some(&b'/') {
            let name_start = i + 2;
            let mut name_end = name_start;
            while name_end < bytes.len() && !is_xml_close_tag_boundary(Some(bytes[name_end])) {
                name_end += 1;
            }
            let Some(close_angle) = find_tag_close_angle(bytes, name_end) else {
                break;
            };
            if depth > 0
                && is_xml_close_tag_boundary(bytes.get(name_end).copied())
                && let Some((aq, ap)) = active_qname
                && &xml[name_start..name_end] == aq
            {
                depth -= 1;
                if depth == 0 {
                    let qspan = QualifiedElementSpan {
                        span: ElementSpan {
                            start: outer_start,
                            end: close_angle + 1,
                            body_start: outer_body_start,
                            body_end: i,
                            is_self_closing: false,
                        },
                        qualified_name: aq,
                        prefix_with_colon: ap,
                    };
                    active_qname = None;
                    if on_span(qspan)?.is_break() {
                        return Ok(());
                    }
                }
            }
            i = close_angle + 1;
            continue;
        }
        // Handle opening or self-closing tags `<qname ...>` / `<qname .../>`.
        let name_start = i + 1;
        let mut name_end = name_start;
        while name_end < bytes.len() && !is_xml_tag_boundary(Some(bytes[name_end])) {
            name_end += 1;
        }
        let qname = &xml[name_start..name_end];
        let at_boundary = is_xml_tag_boundary(bytes.get(name_end).copied());
        if depth == 0 {
            if at_boundary
                && let Some((prefix_with_colon, local)) = split_qualified_xml_name(qname)
                && local == local_name
            {
                let Some(open_end) = find_tag_close_angle(bytes, name_end) else {
                    break;
                };
                let is_self_closing = open_end > i + 1 && bytes[open_end - 1] == b'/';
                if is_self_closing {
                    let end = open_end + 1;
                    let qspan = QualifiedElementSpan {
                        span: ElementSpan {
                            start: i,
                            end,
                            body_start: end,
                            body_end: end,
                            is_self_closing: true,
                        },
                        qualified_name: qname,
                        prefix_with_colon,
                    };
                    if on_span(qspan)?.is_break() {
                        return Ok(());
                    }
                } else {
                    outer_start = i;
                    outer_body_start = open_end + 1;
                    active_qname = Some((qname, prefix_with_colon));
                    depth = 1;
                }
                i = open_end + 1;
                continue;
            }
        } else if at_boundary && active_qname.is_some_and(|(aq, _)| aq == qname) {
            let Some(open_end) = find_tag_close_angle(bytes, name_end) else {
                break;
            };
            let is_self_closing = open_end > i + 1 && bytes[open_end - 1] == b'/';
            if !is_self_closing {
                depth += 1;
            }
            i = open_end + 1;
            continue;
        }

        let Some(tag_end) = find_tag_close_angle(bytes, i + 1) else {
            break;
        };
        i = tag_end + 1;
    }

    Ok(())
}

/// Finds the first non-overlapping element span matching `local_name` regardless of namespace
/// prefix, stopping immediately on the first match without allocating a `Vec`.
fn find_first_element_span_by_local_name<'a>(
    xml: &'a str,
    local_name: &str,
) -> Option<QualifiedElementSpan<'a>> {
    let mut first = None;
    let _ = visit_non_overlapping_element_spans_by_local_name(xml, local_name, |qspan| {
        first = Some(qspan);
        Ok(ControlFlow::Break(()))
    });
    first
}

/// Finds non-overlapping element spans matching `local_name` regardless of namespace prefix
/// (`<local>` or `<prefix:local>`), failing closed immediately once `max_elements` would be
/// exceeded without scanning or allocating unbounded spans.
fn find_non_overlapping_element_spans_by_local_name_bounded<'a>(
    xml: &'a str,
    local_name: &str,
    max_elements: usize,
    limit_label: &str,
) -> Result<Vec<QualifiedElementSpan<'a>>, DesktopError> {
    let mut spans = Vec::new();
    visit_non_overlapping_element_spans_by_local_name(xml, local_name, |qspan| {
        if spans.len() >= max_elements {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "{limit_label} exceeds safety limit ({max_elements})"
            )));
        }
        spans.push(qspan);
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(spans)
}

fn extract_first_subelement_raw<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    find_first_element_span(xml, tag).map(|span| &xml[span.start..span.end])
}

fn docx_wordml_prefix(xml: &str) -> &str {
    find_first_element_span_by_local_name(xml, "body")
        .or_else(|| find_first_element_span_by_local_name(xml, "document"))
        .map_or("w:", |qspan| qspan.prefix_with_colon)
}

fn extract_docx_paragraph_text(
    para_inner: &str,
    prefix: &str,
    total_runs: &mut usize,
) -> Result<String, DesktopError> {
    let t_tag = format!("{prefix}t");
    let remaining_runs = MAX_DOCX_TOTAL_RUNS.saturating_sub(*total_runs);
    let spans = find_non_overlapping_element_spans_bounded(
        para_inner,
        &t_tag,
        remaining_runs,
        "`.docx` text run count",
    )?;
    *total_runs = total_runs.saturating_add(spans.len());
    let mut combined = String::new();
    for span in spans {
        if span.is_self_closing {
            continue;
        }
        let decoded = Zeroizing::new(unescape_xml(&para_inner[span.body_start..span.body_end]));
        combined.push_str(&decoded);
    }
    Ok(combined)
}

fn extract_drawingml_paragraph_text(
    para_inner: &str,
    total_runs: &mut usize,
) -> Result<String, DesktopError> {
    let remaining_runs = MAX_DOCX_TOTAL_RUNS.saturating_sub(*total_runs);
    let spans = find_non_overlapping_element_spans_bounded(
        para_inner,
        "a:t",
        remaining_runs,
        "`.pptx` text run count",
    )?;
    *total_runs = total_runs.saturating_add(spans.len());
    let mut combined = String::new();
    for span in spans {
        if span.is_self_closing {
            continue;
        }
        let decoded = Zeroizing::new(unescape_xml(&para_inner[span.body_start..span.body_end]));
        combined.push_str(&decoded);
    }
    Ok(combined)
}

fn rebuild_docx_paragraph_preserving_style(
    original_para: &str,
    orig_inner: &str,
    new_text: &str,
    prefix: &str,
) -> String {
    let p_tag = format!("{prefix}p");
    let r_tag = format!("{prefix}r");
    let t_tag = format!("{prefix}t");
    let ppr_tag = format!("{prefix}pPr");
    let rpr_tag = format!("{prefix}rPr");
    let p_open_prefix = format!("<{p_tag}");

    let open_end = find_tag_close_angle(original_para.as_bytes(), 0).unwrap_or(0);
    let open_tag = if original_para.starts_with(&p_open_prefix) && open_end > 0 {
        let raw = &original_para[..=open_end];
        if let Some(stripped) = raw.strip_suffix("/>") {
            format!("{stripped}>")
        } else {
            raw.to_owned()
        }
    } else {
        format!("<{p_tag}>")
    };

    let ppr = extract_first_subelement_raw(orig_inner, &ppr_tag).unwrap_or("");
    // Extract `<w:rPr>` strictly from the first `<w:r>` run element, NOT from inside
    // `<w:pPr>` (where Word stores paragraph-mark `<w:rPr>` formatting).
    let rpr = find_first_element_span(orig_inner, &r_tag)
        .and_then(|run_span| {
            extract_first_subelement_raw(
                &orig_inner[run_span.body_start..run_span.body_end],
                &rpr_tag,
            )
        })
        .unwrap_or("");

    let mut out =
        String::with_capacity(open_tag.len() + ppr.len() + rpr.len() + new_text.len() + 48);
    out.push_str(&open_tag);
    out.push_str(ppr);
    let _ = write!(out, "<{r_tag}>");
    out.push_str(rpr);
    let _ = write!(out, "<{t_tag} xml:space=\"preserve\">");
    push_xml_escaped(&mut out, new_text);
    let _ = write!(out, "</{t_tag}></{r_tag}></{p_tag}>");
    out
}

fn splice_appended_docx_paragraphs(
    orig_xml: &str,
    cursor: usize,
    appended: &str,
    patched: &mut String,
) -> Result<(), DesktopError> {
    let tail = &orig_xml[cursor..];
    let body_match = find_first_element_span_by_local_name(orig_xml, "body");
    if let Some(body_match) = body_match {
        let span = body_match.span;
        let sect_tag = format!("{}sectPr", body_match.prefix_with_colon);
        if span.is_self_closing && span.start >= cursor {
            let rel_start = span.start - cursor;
            let rel_end = span.end - cursor;
            let raw_body_tag = &tail[rel_start..rel_end];
            let open_prefix = raw_body_tag.strip_suffix("/>").map(str::trim_end).ok_or_else(
                || {
                    DesktopError::InvalidInput(
                        "`.docx` `word/document.xml` contains malformed self-closing `<body>` element"
                            .to_owned(),
                    )
                },
            )?;
            patched.push_str(&tail[..rel_start]);
            patched.push_str(open_prefix);
            patched.push('>');
            patched.push_str(appended);
            patched.push_str("</");
            patched.push_str(body_match.qualified_name);
            patched.push('>');
            patched.push_str(&tail[rel_end..]);
            return Ok(());
        } else if !span.is_self_closing && span.body_end >= cursor {
            let body_close_rel = span.body_end - cursor;
            let insert_pos = find_first_element_span(&tail[..body_close_rel], &sect_tag)
                .map_or(body_close_rel, |s| s.start);
            patched.push_str(&tail[..insert_pos]);
            patched.push_str(appended);
            patched.push_str(&tail[insert_pos..]);
            return Ok(());
        }
    }
    Err(DesktopError::InvalidInput(
        "`.docx` `word/document.xml` missing required `<body>` container element".to_owned(),
    ))
}

fn patch_docx_package(
    archive: &mut ParsedZipArchive,
    doc: &DocxDocument,
    patch_hint: Option<OoxmlPatchHint>,
) -> Result<(), DesktopError> {
    let orig_xml = archive
        .get("word/document.xml")
        .ok_or_else(|| {
            DesktopError::InvalidInput(
                "`.docx` archive missing required `word/document.xml` entry".to_owned(),
            )
        })
        .and_then(|raw| {
            std::str::from_utf8(raw).map(str::to_owned).map_err(|_| {
                DesktopError::InvalidInput("`word/document.xml` is not valid UTF-8".to_owned())
            })
        })?;
    let orig_xml = Zeroizing::new(orig_xml);
    let prefix = docx_wordml_prefix(&orig_xml).to_owned();
    let p_tag = format!("{prefix}p");
    let r_tag = format!("{prefix}r");
    let t_tag = format!("{prefix}t");
    let spans = find_non_overlapping_element_spans_bounded(
        &orig_xml,
        &p_tag,
        MAX_DOCX_PARAGRAPHS,
        "`.docx` paragraph count",
    )?;

    let deleted_index = match patch_hint {
        Some(OoxmlPatchHint::DeleteDocxParagraph(index))
            if index < spans.len() && doc.paragraphs.len() + 1 == spans.len() =>
        {
            Some(index)
        }
        _ => None,
    };

    let mut patched = Zeroizing::new(String::with_capacity(orig_xml.len() + 128));
    let mut cursor = 0usize;
    let mut new_idx = 0usize;
    let mut total_runs = 0usize;

    for (orig_idx, span) in spans.iter().enumerate() {
        patched.push_str(&orig_xml[cursor..span.start]);
        if deleted_index == Some(orig_idx) {
            cursor = span.end;
            continue;
        }
        if let Some(target_text) = doc.paragraphs.get(new_idx) {
            let orig_full = &orig_xml[span.start..span.end];
            let orig_inner = &orig_xml[span.body_start..span.body_end];
            let orig_text = Zeroizing::new(extract_docx_paragraph_text(
                orig_inner,
                &prefix,
                &mut total_runs,
            )?);
            if orig_text.as_str() == target_text.as_str() {
                patched.push_str(orig_full);
            } else {
                let rebuilt = Zeroizing::new(rebuild_docx_paragraph_preserving_style(
                    orig_full,
                    orig_inner,
                    target_text,
                    &prefix,
                ));
                patched.push_str(&rebuilt);
            }
            new_idx += 1;
        }
        cursor = span.end;
    }

    if new_idx < doc.paragraphs.len() {
        let mut appended = Zeroizing::new(String::new());
        for para in &doc.paragraphs[new_idx..] {
            let _ = write!(
                &mut *appended,
                "<{p_tag}><{r_tag}><{t_tag} xml:space=\"preserve\">"
            );
            push_xml_escaped(&mut appended, para);
            let _ = write!(&mut *appended, "</{t_tag}></{r_tag}></{p_tag}>");
        }
        splice_appended_docx_paragraphs(&orig_xml, cursor, &appended, &mut patched)?;
    } else {
        patched.push_str(&orig_xml[cursor..]);
    }

    let method = archive.preferred_method();
    archive.set_or_insert(
        "word/document.xml".to_owned(),
        method,
        Zeroizing::new(patched.as_bytes().to_vec()),
    );
    Ok(())
}

#[derive(Debug, Clone)]
struct ResolvedXlsxSheetPart {
    name: String,
    part_path: String,
    r_id: Option<String>,
}

fn parse_opc_relationships(xml: &str) -> HashMap<String, String> {
    let mut rels = HashMap::new();
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e) | Event::Empty(e))
                if local_xml_name(e.name().as_ref().as_bytes()) == b"Relationship" =>
            {
                let id = read_quick_xml_attr(&e, b"Id");
                let target = read_quick_xml_attr(&e, b"Target");
                if let (Some(id), Some(target)) = (id, target) {
                    rels.insert(id, target);
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    rels
}

fn resolve_opc_target(base_dir: &str, target: &str) -> Option<String> {
    let raw = if let Some(abs) = target.strip_prefix('/') {
        abs.to_owned()
    } else if base_dir.is_empty() {
        target.to_owned()
    } else {
        format!("{base_dir}/{target}")
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop()?;
        } else {
            stack.push(seg);
        }
    }
    if stack.is_empty() {
        None
    } else {
        Some(stack.join("/"))
    }
}

fn resolve_xlsx_sheet_parts(
    workbook_xml: &str,
    archive: &ParsedZipArchive,
) -> Result<Vec<ResolvedXlsxSheetPart>, DesktopError> {
    let rels = archive
        .get("xl/_rels/workbook.xml.rels")
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(parse_opc_relationships)
        .unwrap_or_default();

    let mut declared_sheets: Vec<(String, Option<String>)> = Vec::new();
    let mut reader = Reader::from_str(workbook_xml);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e) | Event::Empty(e))
                if local_xml_name(e.name().as_ref().as_bytes()) == b"sheet" =>
            {
                if declared_sheets.len() >= MAX_XLSX_SHEETS {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "`.xlsx` workbook sheet count exceeds safety limit ({MAX_XLSX_SHEETS})"
                    )));
                }
                let name = read_quick_xml_attr(&e, b"name")
                    .unwrap_or_else(|| format!("Sheet{}", declared_sheets.len() + 1));
                let r_id = read_quick_xml_rel_id(&e, &rels);
                declared_sheets.push((name, r_id));
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }

    let mut resolved = Vec::new();
    let mut seen_part_paths: HashSet<String> = HashSet::new();
    for (name, r_id) in &declared_sheets {
        if let Some(id) = r_id
            && let Some(target) = rels.get(id)
            && let Some(part_path) = resolve_opc_target("xl", target)
            && archive.contains_key(&part_path)
        {
            if !seen_part_paths.insert(part_path.to_ascii_lowercase()) {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "`.xlsx` workbook declares duplicate worksheet part reference `{part_path}`"
                )));
            }
            resolved.push(ResolvedXlsxSheetPart {
                name: name.clone(),
                part_path,
                r_id: Some(id.clone()),
            });
        }
    }

    if !resolved.is_empty() {
        if resolved.len() > MAX_XLSX_SHEETS {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "`.xlsx` workbook sheet count ({}) exceeds safety limit ({MAX_XLSX_SHEETS})",
                resolved.len()
            )));
        }
        return Ok(resolved);
    }

    let mut numbered: Vec<(usize, String)> = archive
        .entries
        .iter()
        .filter_map(|entry| {
            let lower = entry.name.to_ascii_lowercase();
            let suffix = lower.strip_prefix("xl/worksheets/sheet")?;
            let num_str = suffix.strip_suffix(".xml")?;
            let num = num_str.parse::<usize>().ok()?;
            Some((num, entry.name.clone()))
        })
        .collect();
    if numbered.len() > MAX_XLSX_SHEETS {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "`.xlsx` workbook sheet count ({}) exceeds safety limit ({MAX_XLSX_SHEETS})",
            numbered.len()
        )));
    }
    numbered.sort_by_key(|(num, _)| *num);

    let mut fallback_resolved = Vec::with_capacity(numbered.len());
    for (idx, (_, part_path)) in numbered.into_iter().enumerate() {
        if !seen_part_paths.insert(part_path.to_ascii_lowercase()) {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "`.xlsx` workbook declares duplicate worksheet part reference `{part_path}`"
            )));
        }
        fallback_resolved.push(ResolvedXlsxSheetPart {
            name: declared_sheets
                .get(idx)
                .map_or_else(|| format!("Sheet{}", idx + 1), |(n, _)| n.clone()),
            part_path,
            r_id: None,
        });
    }
    Ok(fallback_resolved)
}

struct OrigXlsxCell {
    raw_xml: Zeroizing<String>,
    parsed_val: Zeroizing<String>,
    style_idx: Option<u32>,
}

struct OrigXlsxRow {
    row_num: usize,
    open_tag: Zeroizing<String>,
    qualified_name: String,
    cells: BTreeMap<usize, OrigXlsxCell>,
}

#[allow(clippy::too_many_lines)]
fn patch_xlsx_worksheet_xml(
    orig_xml: &str,
    new_rows: &[Vec<String>],
    shared_strings: &[String],
    total_expanded_bytes: &mut usize,
    max_document_bytes: usize,
) -> Result<Zeroizing<String>, DesktopError> {
    // Detect worksheet namespace prefix (`""` or `"x:"`) from `<sheetData>` or `<worksheet>`.
    let sd_qspan = find_first_element_span_by_local_name(orig_xml, "sheetData");
    let ws_prefix = sd_qspan
        .or_else(|| find_first_element_span_by_local_name(orig_xml, "worksheet"))
        .map_or("", |qspan| qspan.prefix_with_colon);

    // Map original `<row>` / `<x:row>` spans sequentially (1-to-1 with
    // `parse_xlsx_worksheet_rows`) while preserving each row's actual `r="N"` number, row
    // attributes, untouched cells, and validated numeric cell `s="idx"` style indices — even
    // on sparse sheets (`r="1"`, `r="5"`).
    let mut orig_rows: Vec<OrigXlsxRow> = Vec::new();
    let mut max_seen_row_num = 0usize;

    let row_qspans = find_non_overlapping_element_spans_by_local_name_bounded(
        orig_xml,
        "row",
        MAX_XLSX_ROWS,
        "`.xlsx` worksheet row count",
    )?;
    for (seq_idx, row_qspan) in row_qspans.into_iter().enumerate() {
        let row_span = row_qspan.span;
        let row_full = &orig_xml[row_span.start..row_span.end];
        let open_end = find_tag_close_angle(row_full.as_bytes(), 0).unwrap_or(0);
        let row_open_tag = Zeroizing::new(if open_end > 0 {
            let raw = &row_full[..=open_end];
            if let Some(stripped) = raw.strip_suffix("/>") {
                format!("{stripped}>")
            } else {
                raw.to_owned()
            }
        } else {
            format!(
                "<{ws_prefix}row r=\"{}\">",
                max_seen_row_num.max(seq_idx).saturating_add(1)
            )
        });
        let row_num = extract_xml_attr(&row_open_tag, "r")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| max_seen_row_num.max(seq_idx).saturating_add(1));
        max_seen_row_num = max_seen_row_num.max(row_num);

        let mut cell_map: BTreeMap<usize, OrigXlsxCell> = BTreeMap::new();
        let row_body = &orig_xml[row_span.body_start..row_span.body_end];
        let mut next_auto_col = 0usize;
        let c_qspans = find_non_overlapping_element_spans_by_local_name_bounded(
            row_body,
            "c",
            MAX_XLSX_COLS,
            "`.xlsx` row column count",
        )?;
        for c_qspan in c_qspans {
            let c_span = c_qspan.span;
            let cell_full = &row_body[c_span.start..c_span.end];
            let c_open_end = find_tag_close_angle(cell_full.as_bytes(), 0).unwrap_or(0);
            let c_open_tag = &cell_full[..=c_open_end];
            let c_body = &row_body[c_span.body_start..c_span.body_end];

            let col_idx = extract_xml_attr(c_open_tag, "r")
                .and_then(parse_cell_ref_col)
                .unwrap_or(next_auto_col);
            next_auto_col = col_idx.saturating_add(1);

            let cell_type = extract_xml_attr(c_open_tag, "t").unwrap_or("");
            let parsed_val = Zeroizing::new(extract_xlsx_cell_value_bounded(
                cell_type,
                c_body,
                shared_strings,
                total_expanded_bytes,
                max_document_bytes,
            )?);
            // ECMA-376 ST_UnsignedInt: strictly parse `s` as `u32` so untrusted single-quoted
            // or malformed `s` attributes can never inject arbitrary XML attributes.
            let style_idx =
                extract_xml_attr(c_open_tag, "s").and_then(|raw| raw.trim().parse::<u32>().ok());
            cell_map.insert(
                col_idx,
                OrigXlsxCell {
                    raw_xml: Zeroizing::new(cell_full.to_owned()),
                    parsed_val,
                    style_idx,
                },
            );
        }

        orig_rows.push(OrigXlsxRow {
            row_num,
            open_tag: row_open_tag,
            qualified_name: row_qspan.qualified_name.to_owned(),
            cells: cell_map,
        });
    }

    let sd_open_tag = if let Some(sd) = sd_qspan {
        let sd_full = &orig_xml[sd.span.start..sd.span.end];
        let open_end = find_tag_close_angle(sd_full.as_bytes(), 0).unwrap_or(0);
        if open_end > 0 {
            let raw = &sd_full[..=open_end];
            if let Some(stripped) = raw.strip_suffix("/>") {
                format!("{}>", stripped.trim_end())
            } else {
                raw.to_owned()
            }
        } else {
            format!("<{ws_prefix}sheetData>")
        }
    } else {
        format!("<{ws_prefix}sheetData>")
    };
    let mut rebuilt_sheet_data = Zeroizing::new(sd_open_tag);
    let mut last_emitted_row_num = 0usize;
    for (seq_idx, row) in new_rows.iter().enumerate() {
        let orig_row = orig_rows.get(seq_idx);
        let row_num = if let Some(orig) = orig_row {
            last_emitted_row_num = last_emitted_row_num.max(orig.row_num);
            orig.row_num
        } else {
            last_emitted_row_num = last_emitted_row_num
                .saturating_add(1)
                .max(seq_idx.saturating_add(1));
            last_emitted_row_num
        };

        if let Some(orig) = orig_row {
            rebuilt_sheet_data.push_str(&orig.open_tag);
        } else {
            let _ = write!(&mut *rebuilt_sheet_data, "<{ws_prefix}row r=\"{row_num}\">");
        }

        for (col_idx, new_val) in row.iter().enumerate() {
            if let Some(orig) = orig_row
                && let Some(orig_cell) = orig.cells.get(&col_idx)
            {
                if orig_cell.parsed_val.as_str() == new_val.as_str() {
                    rebuilt_sheet_data.push_str(&orig_cell.raw_xml);
                    continue;
                }
                let col_ref = format!("{}{row_num}", column_index_to_letters(col_idx));
                if let Some(style_idx) = orig_cell.style_idx {
                    let _ = write!(
                        &mut *rebuilt_sheet_data,
                        "<{ws_prefix}c r=\"{col_ref}\" s=\"{style_idx}\" t=\"inlineStr\"><{ws_prefix}is><{ws_prefix}t xml:space=\"preserve\">"
                    );
                } else {
                    let _ = write!(
                        &mut *rebuilt_sheet_data,
                        "<{ws_prefix}c r=\"{col_ref}\" t=\"inlineStr\"><{ws_prefix}is><{ws_prefix}t xml:space=\"preserve\">"
                    );
                }
                push_xml_escaped(&mut rebuilt_sheet_data, new_val);
                let _ = write!(
                    &mut *rebuilt_sheet_data,
                    "</{ws_prefix}t></{ws_prefix}is></{ws_prefix}c>"
                );
                continue;
            }

            let col_ref = format!("{}{row_num}", column_index_to_letters(col_idx));
            let _ = write!(
                &mut *rebuilt_sheet_data,
                "<{ws_prefix}c r=\"{col_ref}\" t=\"inlineStr\"><{ws_prefix}is><{ws_prefix}t xml:space=\"preserve\">"
            );
            push_xml_escaped(&mut rebuilt_sheet_data, new_val);
            let _ = write!(
                &mut *rebuilt_sheet_data,
                "</{ws_prefix}t></{ws_prefix}is></{ws_prefix}c>"
            );
        }

        if let Some(orig) = orig_row {
            let _ = write!(&mut *rebuilt_sheet_data, "</{}>", orig.qualified_name);
        } else {
            let _ = write!(&mut *rebuilt_sheet_data, "</{ws_prefix}row>");
        }
    }
    if let Some(sd) = sd_qspan {
        let _ = write!(&mut *rebuilt_sheet_data, "</{}>", sd.qualified_name);
    } else {
        let _ = write!(&mut *rebuilt_sheet_data, "</{ws_prefix}sheetData>");
    }

    let patched = if let Some(sd) = sd_qspan {
        let mut out = Zeroizing::new(String::with_capacity(
            orig_xml.len() + rebuilt_sheet_data.len(),
        ));
        out.push_str(&orig_xml[..sd.span.start]);
        out.push_str(&rebuilt_sheet_data);
        out.push_str(&orig_xml[sd.span.end..]);
        out
    } else if let Some(updated) =
        insert_into_element_or_expand_self_closing(orig_xml, "worksheet", |_| {
            rebuilt_sheet_data.as_str().to_owned()
        })
    {
        Zeroizing::new(updated)
    } else {
        build_fresh_worksheet_xml(new_rows)
    };
    Ok(patched)
}

const OPC_RELATIONSHIPS_XMLNS: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

fn collect_rid_num(id: &str, used: &mut HashSet<usize>, max_id: &mut usize) {
    if let Some(num) = id
        .strip_prefix("rId")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
    {
        used.insert(num);
        *max_id = (*max_id).max(num);
    }
}

fn next_unused_rid(
    rels_xml: &str,
    container_xml: &str,
    elem_local_name: &str,
) -> Result<usize, DesktopError> {
    let mut used = HashSet::new();
    let mut max_id = 0usize;
    for id in parse_opc_relationships(rels_xml).keys() {
        collect_rid_num(id, &mut used, &mut max_id);
    }
    let qspans = find_non_overlapping_element_spans_by_local_name_bounded(
        container_xml,
        elem_local_name,
        MAX_OPC_METADATA_ELEMENTS,
        "OOXML package relationship element count",
    )?;
    for qspan in qspans {
        let span = qspan.span;
        let open_end = find_tag_close_angle(container_xml.as_bytes(), span.start)
            .map_or(span.end, |pos| pos + 1);
        let open_tag = &container_xml[span.start..open_end];
        for_each_xml_attr(open_tag, |name, val| {
            if local_xml_name(name.as_bytes()) == b"id" {
                let decoded = unescape_xml(val);
                collect_rid_num(decoded.trim(), &mut used, &mut max_id);
            }
        });
    }
    Ok(max_id
        .checked_add(1)
        .filter(|n| !used.contains(n))
        .unwrap_or_else(|| {
            (1usize..=usize::MAX)
                .find(|n| !used.contains(n))
                .unwrap_or(1)
        }))
}

fn next_unused_numeric_part_multi(archive: &ParsedZipArchive, patterns: &[(&str, &str)]) -> usize {
    let patterns_lower: Vec<(String, String)> = patterns
        .iter()
        .map(|(p, s)| (p.to_ascii_lowercase(), s.to_ascii_lowercase()))
        .collect();
    let mut used = HashSet::new();
    let mut max_num = 0usize;
    for entry in &archive.entries {
        let lower = entry.name.to_ascii_lowercase();
        for (prefix_lower, suffix_lower) in &patterns_lower {
            if let Some(rest) = lower.strip_prefix(prefix_lower)
                && let Some(num_str) = rest.strip_suffix(suffix_lower)
                && let Ok(num) = num_str.parse::<usize>()
                && num > 0
            {
                used.insert(num);
                max_num = max_num.max(num);
            }
        }
    }
    max_num
        .checked_add(1)
        .filter(|n| !used.contains(n))
        .unwrap_or_else(|| {
            (1usize..=usize::MAX)
                .find(|n| !used.contains(n))
                .unwrap_or(1)
        })
}

fn next_unused_attr_u32(
    xml: &str,
    local_tag: &str,
    attr: &str,
    min_start: u32,
) -> Result<u32, DesktopError> {
    let min_start = min_start.max(1);
    let mut used = HashSet::new();
    let mut max_val = min_start.saturating_sub(1);
    let qspans = find_non_overlapping_element_spans_by_local_name_bounded(
        xml,
        local_tag,
        MAX_OPC_METADATA_ELEMENTS,
        "OOXML package metadata element count",
    )?;
    for qspan in qspans {
        let span = qspan.span;
        let open_end =
            find_tag_close_angle(xml.as_bytes(), span.start).map_or(span.end, |pos| pos + 1);
        if let Some(raw) = extract_xml_attr(&xml[span.start..open_end], attr)
            && let Ok(v) = unescape_xml(raw).trim().parse::<u32>()
            && v >= min_start
        {
            used.insert(v);
            max_val = max_val.max(v);
        }
    }
    Ok(max_val
        .checked_add(1)
        .filter(|&n| n >= min_start && !used.contains(&n))
        .unwrap_or_else(|| {
            (min_start..=u32::MAX)
                .find(|n| !used.contains(n))
                .unwrap_or(min_start)
        }))
}

fn ensure_relationships_namespace(xml: &str, root_local_name: &str) -> String {
    let Some(qspan) = find_first_element_span_by_local_name(xml, root_local_name) else {
        return xml.to_owned();
    };
    let span = qspan.span;
    let Some(open_end) = find_tag_close_angle(xml.as_bytes(), span.start) else {
        return xml.to_owned();
    };
    let open_tag = &xml[span.start..=open_end];
    if extract_xml_attr(open_tag, "xmlns:r").is_some() {
        return xml.to_owned();
    }
    let insert_pos = if span.is_self_closing {
        let mut pos = open_end.saturating_sub(1);
        while pos > span.start && matches!(xml.as_bytes()[pos - 1], b' ' | b'\t' | b'\r' | b'\n') {
            pos -= 1;
        }
        pos
    } else {
        open_end
    };
    let mut out = String::with_capacity(xml.len() + OPC_RELATIONSHIPS_XMLNS.len() + 16);
    out.push_str(&xml[..insert_pos]);
    out.push_str(" xmlns:r=\"");
    out.push_str(OPC_RELATIONSHIPS_XMLNS);
    out.push('"');
    out.push_str(&xml[insert_pos..]);
    out
}

fn opc_relative_target(base_dir: &str, part_path: &str) -> String {
    let prefix = format!("{base_dir}/");
    if let Some(head) = part_path.get(..prefix.len())
        && head.eq_ignore_ascii_case(&prefix)
    {
        part_path[prefix.len()..].to_owned()
    } else {
        format!("/{part_path}")
    }
}

fn content_types_has_override(ct_xml: &str, part_name: &str) -> bool {
    let mut reader = Reader::from_str(ct_xml);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e) | Event::Empty(e))
                if local_xml_name(e.name().as_ref().as_bytes()) == b"Override" =>
            {
                if let Some(existing) = read_quick_xml_attr(&e, b"PartName")
                    && existing.eq_ignore_ascii_case(part_name)
                {
                    return true;
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    false
}

fn register_xlsx_sheet_in_package_xml(
    wb_xml: &mut Zeroizing<String>,
    rels_xml: &mut Zeroizing<String>,
    content_types: &mut Option<Zeroizing<String>>,
    sheet_name: &str,
    part_path: &str,
) -> Result<(), DesktopError> {
    let sheet_id = next_unused_attr_u32(wb_xml, "sheet", "sheetId", 1)?;
    let rid_num = next_unused_rid(rels_xml, wb_xml, "sheet")?;
    let target = opc_relative_target("xl", part_path);

    let mut escaped_name = Zeroizing::new(String::new());
    push_xml_escaped(&mut escaped_name, sheet_name);
    if let Some(updated) = insert_into_element_or_expand_self_closing(wb_xml, "sheets", |prefix| {
        format!(
            "<{prefix}sheet name=\"{}\" sheetId=\"{sheet_id}\" r:id=\"rId{rid_num}\"/>",
            escaped_name.as_str()
        )
    }) {
        *wb_xml = Zeroizing::new(updated);
    } else if let Some(updated) = insert_into_element_or_expand_self_closing(
        wb_xml,
        "workbook",
        |prefix| {
            format!(
                "<{prefix}sheets><{prefix}sheet name=\"{}\" sheetId=\"{sheet_id}\" r:id=\"rId{rid_num}\"/></{prefix}sheets>",
                escaped_name.as_str()
            )
        },
    ) {
        *wb_xml = Zeroizing::new(updated);
    } else {
        return Err(DesktopError::InvalidInput(
            "`.xlsx` `xl/workbook.xml` missing required `<sheets>` / `<workbook>` container element"
                .to_owned(),
        ));
    }

    let mut escaped_target = String::new();
    push_xml_escaped(&mut escaped_target, &target);
    if let Some(updated) = insert_into_element_or_expand_self_closing(
        rels_xml,
        "Relationships",
        |prefix| {
            format!(
                "<{prefix}Relationship Id=\"rId{rid_num}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"{escaped_target}\"/>"
            )
        },
    ) {
        *rels_xml = Zeroizing::new(updated);
    } else {
        return Err(DesktopError::InvalidInput(
            "`.xlsx` `xl/_rels/workbook.xml.rels` missing required `<Relationships>` container element"
                .to_owned(),
        ));
    }

    if let Some(ct) = content_types.as_mut() {
        let part_name = format!("/{part_path}");
        if !content_types_has_override(ct, &part_name) {
            let mut escaped_part = String::new();
            push_xml_escaped(&mut escaped_part, &part_name);
            if let Some(updated) = insert_into_element_or_expand_self_closing(
                ct,
                "Types",
                |prefix| {
                    format!(
                        "<{prefix}Override PartName=\"{escaped_part}\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>"
                    )
                },
            ) {
                *ct = Zeroizing::new(updated);
            } else {
                return Err(DesktopError::InvalidInput(
                    "`.xlsx` `[Content_Types].xml` missing required `<Types>` container element"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn read_optional_utf8_archive_entry(
    archive: &ParsedZipArchive,
    path: &str,
) -> Result<Option<Zeroizing<String>>, DesktopError> {
    match archive.get(path) {
        Some(raw) => std::str::from_utf8(raw)
            .map(|s| Some(Zeroizing::new(s.to_owned())))
            .map_err(|_| DesktopError::InvalidInput(format!("`{path}` is not valid UTF-8"))),
        None => Ok(None),
    }
}

#[allow(clippy::too_many_lines)]
fn patch_xlsx_package(
    archive: &mut ParsedZipArchive,
    wb: &XlsxDocument,
    max_document_bytes: usize,
) -> Result<(), DesktopError> {
    let wb_xml_orig = Zeroizing::new(
        archive
            .get("xl/workbook.xml")
            .ok_or_else(|| {
                DesktopError::InvalidInput(
                    "`.xlsx` archive missing required `xl/workbook.xml` entry".to_owned(),
                )
            })
            .and_then(|raw| {
                std::str::from_utf8(raw).map(str::to_owned).map_err(|_| {
                    DesktopError::InvalidInput("`xl/workbook.xml` is not valid UTF-8".to_owned())
                })
            })?,
    );
    let shared_strings = ZeroizingStringVec(
        match read_optional_utf8_archive_entry(archive, "xl/sharedStrings.xml")? {
            Some(raw) => parse_xlsx_shared_strings_bounded(&raw, max_document_bytes)?,
            None => Vec::new(),
        },
    );

    let orig_sheets = resolve_xlsx_sheet_parts(&wb_xml_orig, archive)?;
    let preferred_method = archive.preferred_method();
    let mut total_expanded_bytes = 0usize;

    for (idx, orig_part) in orig_sheets.iter().enumerate() {
        if let Some(sheet) = wb.sheets.get(idx) {
            let orig_ws_xml = Zeroizing::new(
                archive
                    .get(&orig_part.part_path)
                    .and_then(|raw| std::str::from_utf8(raw).ok())
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        DesktopError::InvalidInput(format!(
                            "`.xlsx` worksheet `{}` is missing or not valid UTF-8",
                            orig_part.part_path
                        ))
                    })?,
            );
            let patched_ws = patch_xlsx_worksheet_xml(
                &orig_ws_xml,
                &sheet.rows,
                &shared_strings.0,
                &mut total_expanded_bytes,
                max_document_bytes,
            )?;
            archive.set_or_insert(
                orig_part.part_path.clone(),
                preferred_method,
                Zeroizing::new(patched_ws.as_bytes().to_vec()),
            );
        }
    }

    if wb.sheets.len() > orig_sheets.len() {
        let mut wb_xml = Zeroizing::new(ensure_relationships_namespace(&wb_xml_orig, "workbook"));
        let mut rels_xml = read_optional_utf8_archive_entry(archive, "xl/_rels/workbook.xml.rels")?
            .unwrap_or_else(|| {
                Zeroizing::new(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
                     <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
                     </Relationships>"
                        .to_owned(),
                )
            });
        let mut content_types = read_optional_utf8_archive_entry(archive, "[Content_Types].xml")?;

        // Register any pre-existing fallback sheets (`r_id: None`) in order before
        // appending newly added sheets so re-opening via `workbook.xml` +
        // `workbook.xml.rels` preserves every existing sheet.
        for (idx, orig_part) in orig_sheets.iter().enumerate() {
            if orig_part.r_id.is_some() {
                continue;
            }
            let sheet_name = wb
                .sheets
                .get(idx)
                .map_or(orig_part.name.as_str(), |s| s.name.as_str());
            register_xlsx_sheet_in_package_xml(
                &mut wb_xml,
                &mut rels_xml,
                &mut content_types,
                sheet_name,
                &orig_part.part_path,
            )?;
        }

        for new_sheet in &wb.sheets[orig_sheets.len()..] {
            let sheet_num = next_unused_numeric_part_multi(
                archive,
                &[
                    ("xl/worksheets/sheet", ".xml"),
                    ("xl/worksheets/_rels/sheet", ".xml.rels"),
                ],
            );
            let part_path = format!("xl/worksheets/sheet{sheet_num}.xml");

            let new_sheet_xml = build_fresh_worksheet_xml(&new_sheet.rows);
            archive.set_or_insert(
                part_path.clone(),
                preferred_method,
                Zeroizing::new(new_sheet_xml.as_bytes().to_vec()),
            );

            register_xlsx_sheet_in_package_xml(
                &mut wb_xml,
                &mut rels_xml,
                &mut content_types,
                &new_sheet.name,
                &part_path,
            )?;
        }

        archive.set_or_insert(
            "xl/workbook.xml".to_owned(),
            preferred_method,
            Zeroizing::new(wb_xml.as_bytes().to_vec()),
        );
        archive.set_or_insert(
            "xl/_rels/workbook.xml.rels".to_owned(),
            preferred_method,
            Zeroizing::new(rels_xml.as_bytes().to_vec()),
        );
        if let Some(ct) = content_types {
            archive.set_or_insert(
                "[Content_Types].xml".to_owned(),
                preferred_method,
                Zeroizing::new(ct.as_bytes().to_vec()),
            );
        }
    }

    Ok(())
}

#[derive(Debug, Clone)]
struct ResolvedPptxSlidePart {
    part_path: String,
    r_id: Option<String>,
}

fn resolve_pptx_slide_parts(
    archive: &ParsedZipArchive,
) -> Result<Vec<ResolvedPptxSlidePart>, DesktopError> {
    let rels = archive
        .get("ppt/_rels/presentation.xml.rels")
        .and_then(|b| std::str::from_utf8(b).ok())
        .map(parse_opc_relationships)
        .unwrap_or_default();

    let mut resolved = Vec::new();
    let mut seen_part_paths: HashSet<String> = HashSet::new();
    if let Some(pres_xml) = archive
        .get("ppt/presentation.xml")
        .and_then(|b| std::str::from_utf8(b).ok())
    {
        let mut reader = Reader::from_str(pres_xml);
        let mut buf = Vec::new();
        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(e) | Event::Empty(e))
                    if local_xml_name(e.name().as_ref().as_bytes()) == b"sldId" =>
                {
                    if let Some(r_id) = read_quick_xml_rel_id(&e, &rels)
                        && let Some(target) = rels.get(&r_id)
                        && let Some(part_path) = resolve_opc_target("ppt", target)
                        && archive.contains_key(&part_path)
                    {
                        if resolved.len() >= MAX_PPTX_SLIDES {
                            return Err(DesktopError::SecurityPolicyViolation(format!(
                                "`.pptx` presentation slide count exceeds safety limit ({MAX_PPTX_SLIDES})"
                            )));
                        }
                        if !seen_part_paths.insert(part_path.to_ascii_lowercase()) {
                            return Err(DesktopError::SecurityPolicyViolation(format!(
                                "`.pptx` presentation declares duplicate slide part reference `{part_path}`"
                            )));
                        }
                        resolved.push(ResolvedPptxSlidePart {
                            part_path,
                            r_id: Some(r_id),
                        });
                    }
                }
                Ok(Event::Eof) | Err(_) => break,
                _ => {}
            }
            buf.clear();
        }
    }

    if !resolved.is_empty() {
        return Ok(resolved);
    }

    let mut numbered: Vec<(usize, String)> = archive
        .entries
        .iter()
        .filter_map(|entry| {
            let lower = entry.name.to_ascii_lowercase();
            let suffix = lower.strip_prefix("ppt/slides/slide")?;
            let num_str = suffix.strip_suffix(".xml")?;
            let num = num_str.parse::<usize>().ok()?;
            Some((num, entry.name.clone()))
        })
        .collect();
    if numbered.len() > MAX_PPTX_SLIDES {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "`.pptx` presentation slide count ({}) exceeds safety limit ({MAX_PPTX_SLIDES})",
            numbered.len()
        )));
    }
    numbered.sort_by_key(|(num, _)| *num);

    let mut fallback_resolved = Vec::with_capacity(numbered.len());
    for (_, part_path) in numbered {
        if !seen_part_paths.insert(part_path.to_ascii_lowercase()) {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "`.pptx` presentation declares duplicate slide part reference `{part_path}`"
            )));
        }
        fallback_resolved.push(ResolvedPptxSlidePart {
            part_path,
            r_id: None,
        });
    }
    Ok(fallback_resolved)
}

fn parse_single_pptx_slide_xml_bounded(
    xml_str: &str,
    total_paragraphs: &mut usize,
    total_text_bytes: &mut usize,
    max_total_bytes: usize,
) -> Result<PptxSlide, DesktopError> {
    let remaining_paragraphs = MAX_PPTX_TOTAL_PARAGRAPHS.saturating_sub(*total_paragraphs);
    let spans = find_non_overlapping_element_spans_bounded(
        xml_str,
        "a:p",
        remaining_paragraphs,
        "`.pptx` presentation paragraph count",
    )?;
    let mut paragraphs = ZeroizingStringVec(Vec::with_capacity(spans.len()));
    for span in spans {
        *total_paragraphs = total_paragraphs.saturating_add(1);
        let p_block = &xml_str[span.body_start..span.body_end];
        let mut combined = Zeroizing::new(String::new());
        let runs = extract_element_blocks_bounded(
            p_block,
            "a:t",
            MAX_DOCX_TOTAL_RUNS,
            "`.pptx` text run count",
        )?;
        for t in runs {
            let decoded = Zeroizing::new(unescape_xml(t));
            let next_bytes = total_text_bytes.checked_add(decoded.len()).ok_or_else(|| {
                DesktopError::SecurityPolicyViolation(
                    "`.pptx` presentation decoded text byte count overflow".to_owned(),
                )
            })?;
            if next_bytes > max_total_bytes {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "`.pptx` presentation decoded text ({next_bytes} bytes) exceeds safety limit ({max_total_bytes} bytes)"
                )));
            }
            *total_text_bytes = next_bytes;
            combined.push_str(&decoded);
        }
        paragraphs.0.push(std::mem::take(&mut *combined));
    }
    let mut iter = std::mem::take(&mut paragraphs.0).into_iter();
    let title = iter.next().unwrap_or_default();
    let body_parts = ZeroizingStringVec(iter.collect());
    let body = body_parts.0.join("\n");
    Ok(PptxSlide { title, body })
}

fn rebuild_drawingml_paragraph_preserving_style(
    original_p: &str,
    orig_inner: &str,
    new_text: &str,
) -> String {
    let open_end = find_tag_close_angle(original_p.as_bytes(), 0).unwrap_or(0);
    let open_tag = if original_p.starts_with("<a:p") && open_end > 0 {
        let raw = &original_p[..=open_end];
        if let Some(stripped) = raw.strip_suffix("/>") {
            format!("{stripped}>")
        } else {
            raw.to_owned()
        }
    } else {
        "<a:p>".to_owned()
    };
    let ppr = extract_first_subelement_raw(orig_inner, "a:pPr").unwrap_or("");
    let rpr = find_first_element_span(orig_inner, "a:r")
        .and_then(|run_span| {
            extract_first_subelement_raw(
                &orig_inner[run_span.body_start..run_span.body_end],
                "a:rPr",
            )
        })
        .unwrap_or("");

    let mut out =
        String::with_capacity(open_tag.len() + ppr.len() + rpr.len() + new_text.len() + 36);
    out.push_str(&open_tag);
    out.push_str(ppr);
    out.push_str("<a:r>");
    out.push_str(rpr);
    out.push_str("<a:t>");
    push_xml_escaped(&mut out, new_text);
    out.push_str("</a:t></a:r></a:p>");
    out
}

fn patch_pptx_slide_xml(
    orig_xml: &str,
    slide: &PptxSlide,
    total_paragraphs: &mut usize,
) -> Result<Zeroizing<String>, DesktopError> {
    let mut tmp_bytes = 0usize;
    let orig_parsed = parse_single_pptx_slide_xml_bounded(
        orig_xml,
        total_paragraphs,
        &mut tmp_bytes,
        MAX_ZIP_ENTRY_UNCOMPRESSED_BYTES,
    )?;
    if orig_parsed.title == slide.title && orig_parsed.body == slide.body {
        return Ok(Zeroizing::new(orig_xml.to_owned()));
    }

    let spans = find_non_overlapping_element_spans_bounded(
        orig_xml,
        "a:p",
        MAX_PPTX_TOTAL_PARAGRAPHS,
        "`.pptx` presentation paragraph count",
    )?;
    if spans.is_empty() {
        return Ok(build_fresh_slide_xml(slide));
    }

    let mut desired_lines: Vec<&str> = Vec::new();
    desired_lines.push(slide.title.as_str());
    if !slide.body.is_empty() || spans.len() > 1 {
        desired_lines.extend(slide.body.split('\n'));
    }

    let (body_template_full, body_template_inner) = spans.get(1).or_else(|| spans.first()).map_or(
        (
            "<a:p><a:r><a:t></a:t></a:r></a:p>",
            "<a:r><a:t></a:t></a:r>",
        ),
        |s| {
            (
                &orig_xml[s.start..s.end],
                &orig_xml[s.body_start..s.body_end],
            )
        },
    );

    let mut patched = Zeroizing::new(String::with_capacity(orig_xml.len() + 128));
    let mut cursor = 0usize;
    let mut total_runs = 0usize;
    let last_span_idx = spans.len() - 1;

    for (idx, span) in spans.iter().enumerate() {
        patched.push_str(&orig_xml[cursor..span.start]);
        if let Some(&target_line) = desired_lines.get(idx) {
            let orig_p = &orig_xml[span.start..span.end];
            let orig_inner = &orig_xml[span.body_start..span.body_end];
            let orig_line = Zeroizing::new(extract_drawingml_paragraph_text(
                orig_inner,
                &mut total_runs,
            )?);
            if orig_line.as_str() == target_line {
                patched.push_str(orig_p);
            } else {
                let rebuilt = Zeroizing::new(rebuild_drawingml_paragraph_preserving_style(
                    orig_p,
                    orig_inner,
                    target_line,
                ));
                patched.push_str(&rebuilt);
            }
        }
        // If there are more desired body lines than existing `<a:p>` slots, insert them
        // immediately after the last existing `<a:p>` inside the same `<p:txBody>`.
        if idx == last_span_idx && desired_lines.len() > spans.len() {
            for &extra_line in &desired_lines[spans.len()..] {
                let rebuilt = Zeroizing::new(rebuild_drawingml_paragraph_preserving_style(
                    body_template_full,
                    body_template_inner,
                    extra_line,
                ));
                patched.push_str(&rebuilt);
            }
        }
        cursor = span.end;
    }

    patched.push_str(&orig_xml[cursor..]);
    Ok(patched)
}

fn remove_xml_element_matching_attr(
    xml: &mut String,
    local_tag: &str,
    attr: &str,
    expected: &str,
    case_insensitive: bool,
) -> Result<(), DesktopError> {
    let spans: Vec<ElementSpan> = find_non_overlapping_element_spans_by_local_name_bounded(
        xml,
        local_tag,
        MAX_OPC_METADATA_ELEMENTS,
        "OOXML package metadata element count",
    )?
    .into_iter()
    .map(|qspan| qspan.span)
    .collect();
    for span in spans.into_iter().rev() {
        let open_end =
            find_tag_close_angle(xml.as_bytes(), span.start).map_or(span.end, |pos| pos + 1);
        let open_tag = &xml[span.start..open_end];
        let matches_value = |raw: &str| {
            let decoded = unescape_xml(raw);
            if case_insensitive {
                decoded.eq_ignore_ascii_case(expected)
            } else {
                decoded == expected
            }
        };
        let matched = if attr == "r:id" {
            let mut has_prefixed_id = false;
            let mut prefixed_matched = false;
            let mut unprefixed_matched = false;
            for_each_xml_attr(open_tag, |name, val| {
                if local_xml_name(name.as_bytes()) != b"id" {
                    return;
                }
                if name.contains(':') {
                    has_prefixed_id = true;
                    if !prefixed_matched && matches_value(val) {
                        prefixed_matched = true;
                    }
                } else if !unprefixed_matched && matches_value(val) {
                    unprefixed_matched = true;
                }
            });
            if has_prefixed_id {
                prefixed_matched
            } else {
                unprefixed_matched
            }
        } else if let Some(val) = extract_xml_attr(open_tag, attr) {
            matches_value(val)
        } else {
            false
        };
        if matched {
            xml.replace_range(span.start..span.end, "");
        }
    }
    Ok(())
}

fn slide_rels_path_for(part_path: &str) -> Option<String> {
    let prefix = "ppt/slides/";
    let head = part_path.get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    let filename = &part_path[prefix.len()..];
    if filename.is_empty() || filename.contains('/') {
        return None;
    }
    Some(format!("ppt/slides/_rels/{filename}.rels"))
}

fn register_pptx_slide_in_package_xml(
    pres_xml: &mut String,
    pres_rels: &mut String,
    content_types: &mut Option<String>,
    part_path: &str,
) -> Result<(), DesktopError> {
    let slide_id = next_unused_attr_u32(pres_xml, "sldId", "id", 256)?;
    let rid_num = next_unused_rid(pres_rels, pres_xml, "sldId")?;
    let target = opc_relative_target("ppt", part_path);

    if let Some(updated) =
        insert_into_element_or_expand_self_closing(pres_xml, "sldIdLst", |prefix| {
            format!("<{prefix}sldId id=\"{slide_id}\" r:id=\"rId{rid_num}\"/>")
        })
    {
        *pres_xml = updated;
    } else if let Some(updated) = insert_into_element_or_expand_self_closing(
        pres_xml,
        "presentation",
        |prefix| {
            format!(
                "<{prefix}sldIdLst><{prefix}sldId id=\"{slide_id}\" r:id=\"rId{rid_num}\"/></{prefix}sldIdLst>"
            )
        },
    ) {
        *pres_xml = updated;
    } else {
        return Err(DesktopError::InvalidInput(
            "`.pptx` `ppt/presentation.xml` missing required `<sldIdLst>` / `<presentation>` container element"
                .to_owned(),
        ));
    }

    let mut escaped_target = String::new();
    push_xml_escaped(&mut escaped_target, &target);
    if let Some(updated) = insert_into_element_or_expand_self_closing(
        pres_rels,
        "Relationships",
        |prefix| {
            format!(
                "<{prefix}Relationship Id=\"rId{rid_num}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"{escaped_target}\"/>"
            )
        },
    ) {
        *pres_rels = updated;
    } else {
        return Err(DesktopError::InvalidInput(
            "`.pptx` `ppt/_rels/presentation.xml.rels` missing required `<Relationships>` container element"
                .to_owned(),
        ));
    }

    if let Some(ct) = content_types.as_mut() {
        let part_name = format!("/{part_path}");
        if !content_types_has_override(ct, &part_name) {
            let mut escaped_part = String::new();
            push_xml_escaped(&mut escaped_part, &part_name);
            if let Some(updated) = insert_into_element_or_expand_self_closing(
                ct,
                "Types",
                |prefix| {
                    format!(
                        "<{prefix}Override PartName=\"{escaped_part}\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/>"
                    )
                },
            ) {
                *ct = updated;
            } else {
                return Err(DesktopError::InvalidInput(
                    "`.pptx` `[Content_Types].xml` missing required `<Types>` container element"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn remove_pptx_slide_from_archive(
    archive: &mut ParsedZipArchive,
    removed: &ResolvedPptxSlidePart,
    preferred_method: u16,
) -> Result<(), DesktopError> {
    let mut pres_xml = read_optional_utf8_archive_entry(archive, "ppt/presentation.xml")?;
    let mut pres_rels =
        read_optional_utf8_archive_entry(archive, "ppt/_rels/presentation.xml.rels")?;
    let mut ct_xml = read_optional_utf8_archive_entry(archive, "[Content_Types].xml")?;

    archive.remove(&removed.part_path);
    if let Some(rels_path) = slide_rels_path_for(&removed.part_path) {
        archive.remove(&rels_path);
    }
    if let Some(r_id) = removed.r_id.as_deref() {
        if let Some(ref mut pres) = pres_xml {
            remove_xml_element_matching_attr(pres, "sldId", "r:id", r_id, false)?;
            archive.set_or_insert(
                "ppt/presentation.xml".to_owned(),
                preferred_method,
                Zeroizing::new(pres.as_bytes().to_vec()),
            );
        }
        if let Some(ref mut rels) = pres_rels {
            remove_xml_element_matching_attr(rels, "Relationship", "Id", r_id, false)?;
            archive.set_or_insert(
                "ppt/_rels/presentation.xml.rels".to_owned(),
                preferred_method,
                Zeroizing::new(rels.as_bytes().to_vec()),
            );
        }
    }
    if let Some(ref mut ct) = ct_xml {
        let part_name = format!("/{}", removed.part_path);
        remove_xml_element_matching_attr(ct, "Override", "PartName", &part_name, true)?;
        archive.set_or_insert(
            "[Content_Types].xml".to_owned(),
            preferred_method,
            Zeroizing::new(ct.as_bytes().to_vec()),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn patch_pptx_package(
    archive: &mut ParsedZipArchive,
    deck: &PptxDocument,
    patch_hint: Option<OoxmlPatchHint>,
) -> Result<(), DesktopError> {
    let orig_slides = resolve_pptx_slide_parts(archive)?;
    let preferred_method = archive.preferred_method();

    if let Some(OoxmlPatchHint::DeletePptxSlide(slide_index)) = patch_hint
        && slide_index < orig_slides.len()
        && deck.slides.len() + 1 == orig_slides.len()
    {
        remove_pptx_slide_from_archive(archive, &orig_slides[slide_index], preferred_method)?;
        return Ok(());
    }

    // Update existing slides in place.
    let mut total_paragraphs = 0usize;
    for (orig_part, slide) in orig_slides.iter().zip(deck.slides.iter()) {
        let orig_slide_xml = Zeroizing::new(
            archive
                .get(&orig_part.part_path)
                .and_then(|raw| std::str::from_utf8(raw).ok())
                .map(str::to_owned)
                .ok_or_else(|| {
                    DesktopError::InvalidInput(format!(
                        "`.pptx` slide `{}` is missing or not valid UTF-8",
                        orig_part.part_path
                    ))
                })?,
        );
        let patched = patch_pptx_slide_xml(&orig_slide_xml, slide, &mut total_paragraphs)?;
        if patched.as_str() != orig_slide_xml.as_str() {
            archive.set_or_insert(
                orig_part.part_path.clone(),
                preferred_method,
                Zeroizing::new(patched.as_bytes().to_vec()),
            );
        }
    }

    // Remove trailing slides if caller shrunk deck without explicit DeletePptxSlide hint.
    if deck.slides.len() < orig_slides.len() {
        for removed in &orig_slides[deck.slides.len()..] {
            remove_pptx_slide_from_archive(archive, removed, preferred_method)?;
        }
    }

    // Append new slides while inheriting existing slide layout `.rels` if available.
    if deck.slides.len() > orig_slides.len() {
        let template_slide_rels: Option<Zeroizing<Vec<u8>>> = orig_slides
            .first()
            .and_then(|s| slide_rels_path_for(&s.part_path))
            .and_then(|path| archive.get(&path))
            .map(|b| Zeroizing::new(b.to_vec()));

        let mut pres_xml = read_optional_utf8_archive_entry(archive, "ppt/presentation.xml")?
            .map(|s| ensure_relationships_namespace(&s, "presentation"))
            .ok_or_else(|| {
                DesktopError::InvalidInput(
                    "`.pptx` archive missing valid `ppt/presentation.xml`".to_owned(),
                )
            })?;
        let mut pres_rels =
            read_optional_utf8_archive_entry(archive, "ppt/_rels/presentation.xml.rels")?
                .map_or_else(
                    || {
                        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
                         <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
                         </Relationships>"
                            .to_owned()
                    },
                    |z| z.as_str().to_owned(),
                );
        let mut content_types = read_optional_utf8_archive_entry(archive, "[Content_Types].xml")?
            .map(|z| z.as_str().to_owned());

        // Register any pre-existing fallback slides (`r_id: None`) in order before
        // appending newly added slides so re-opening via `presentation.xml` +
        // `presentation.xml.rels` preserves every existing slide.
        for orig_part in &orig_slides {
            if orig_part.r_id.is_some() {
                continue;
            }
            register_pptx_slide_in_package_xml(
                &mut pres_xml,
                &mut pres_rels,
                &mut content_types,
                &orig_part.part_path,
            )?;
        }

        for new_slide in &deck.slides[orig_slides.len()..] {
            let slide_num = next_unused_numeric_part_multi(
                archive,
                &[
                    ("ppt/slides/slide", ".xml"),
                    ("ppt/slides/_rels/slide", ".xml.rels"),
                ],
            );
            let part_path = format!("ppt/slides/slide{slide_num}.xml");

            let slide_xml = build_fresh_slide_xml(new_slide);
            archive.set_or_insert(
                part_path.clone(),
                preferred_method,
                Zeroizing::new(slide_xml.as_bytes().to_vec()),
            );
            if let (Some(rels_bytes), Some(new_rels_path)) =
                (&template_slide_rels, slide_rels_path_for(&part_path))
            {
                archive.set_or_insert(
                    new_rels_path,
                    preferred_method,
                    Zeroizing::new(rels_bytes.as_slice().to_vec()),
                );
            }

            register_pptx_slide_in_package_xml(
                &mut pres_xml,
                &mut pres_rels,
                &mut content_types,
                &part_path,
            )?;
        }

        archive.set_or_insert(
            "ppt/presentation.xml".to_owned(),
            preferred_method,
            Zeroizing::new(pres_xml.into_bytes()),
        );
        archive.set_or_insert(
            "ppt/_rels/presentation.xml.rels".to_owned(),
            preferred_method,
            Zeroizing::new(pres_rels.into_bytes()),
        );
        if let Some(ct) = content_types {
            archive.set_or_insert(
                "[Content_Types].xml".to_owned(),
                preferred_method,
                Zeroizing::new(ct.into_bytes()),
            );
        }
    }

    Ok(())
}

/// Inserts the fragment built by `build_fragment(prefix_with_colon)` immediately before the
/// closing tag of the first real `<local_tag_name>` or `<prefix:local_tag_name>` element
/// (ignoring XML comments, CDATA, processing instructions, and quoted attributes, and
/// tolerating closing-tag whitespace like `</tag >`), or expands a self-closing element
/// while preserving its exact qualified tag name and attributes.
///
/// Returns `None` if no matching element exists in `xml`.
fn insert_into_element_or_expand_self_closing<F>(
    xml: &str,
    local_tag_name: &str,
    build_fragment: F,
) -> Option<String>
where
    F: FnOnce(&str) -> String,
{
    let qspan = find_first_element_span_by_local_name(xml, local_tag_name)?;
    let span = qspan.span;
    let fragment = Zeroizing::new(build_fragment(qspan.prefix_with_colon));
    let mut out =
        String::with_capacity(xml.len() + fragment.len() + qspan.qualified_name.len() + 4);
    if span.is_self_closing {
        let raw_tag = &xml[span.start..span.end];
        let open_prefix = raw_tag.strip_suffix("/>")?.trim_end();
        out.push_str(&xml[..span.start]);
        out.push_str(open_prefix);
        out.push('>');
        out.push_str(&fragment);
        out.push_str("</");
        out.push_str(qspan.qualified_name);
        out.push('>');
        out.push_str(&xml[span.end..]);
    } else {
        out.push_str(&xml[..span.body_end]);
        out.push_str(&fragment);
        out.push_str(&xml[span.body_end..]);
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// OOXML Content Parsers (DOCX / XLSX / PPTX)
// ---------------------------------------------------------------------------

fn parse_docx_xml_bounded(xml: &str, max_total_bytes: usize) -> Result<DocxDocument, DesktopError> {
    let prefix = docx_wordml_prefix(xml);
    let p_tag = format!("{prefix}p");
    let t_tag = format!("{prefix}t");
    let spans = find_non_overlapping_element_spans_bounded(
        xml,
        &p_tag,
        MAX_DOCX_PARAGRAPHS,
        "`.docx` paragraph count",
    )?;
    let mut paragraphs = ZeroizingStringVec(Vec::with_capacity(spans.len()));
    let mut total_runs = 0_usize;
    let mut total_text_bytes = 0_usize;

    for span in spans {
        let para_block = &xml[span.body_start..span.body_end];
        let mut combined = Zeroizing::new(String::new());
        let remaining_runs = MAX_DOCX_TOTAL_RUNS.saturating_sub(total_runs);
        let run_spans = find_non_overlapping_element_spans_bounded(
            para_block,
            &t_tag,
            remaining_runs,
            "`.docx` text run count",
        )?;
        total_runs = total_runs.saturating_add(run_spans.len());
        for run_span in run_spans {
            if run_span.is_self_closing {
                continue;
            }
            let run_text = &para_block[run_span.body_start..run_span.body_end];
            let decoded = Zeroizing::new(unescape_xml(run_text));
            let next_bytes = total_text_bytes.checked_add(decoded.len()).ok_or_else(|| {
                DesktopError::SecurityPolicyViolation(
                    "`.docx` decoded text byte count overflow".to_owned(),
                )
            })?;
            if next_bytes > max_total_bytes {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "`.docx` decoded text ({next_bytes} bytes) exceeds safety limit ({max_total_bytes} bytes)"
                )));
            }
            total_text_bytes = next_bytes;
            combined.push_str(&decoded);
        }
        paragraphs.0.push(std::mem::take(&mut *combined));
    }

    Ok(DocxDocument {
        paragraphs: std::mem::take(&mut paragraphs.0),
    })
}

fn parse_xlsx_shared_strings_bounded(
    xml: &str,
    max_total_bytes: usize,
) -> Result<Vec<String>, DesktopError> {
    let si_spans = find_non_overlapping_element_spans_by_local_name_bounded(
        xml,
        "si",
        MAX_XLSX_SHARED_STRINGS,
        "`.xlsx` sharedStrings table",
    )?;
    let mut strings = ZeroizingStringVec(Vec::with_capacity(si_spans.len()));
    let mut total_bytes = 0_usize;
    for qspan in si_spans {
        let si = &xml[qspan.span.body_start..qspan.span.body_end];
        let mut combined = Zeroizing::new(String::new());
        let t_blocks = extract_element_blocks_by_local_name_bounded(
            si,
            "t",
            MAX_XLSX_SHARED_STRINGS,
            "`.xlsx` sharedStrings text run count",
        )?;
        for t in t_blocks {
            let decoded = Zeroizing::new(unescape_xml(t));
            let next_bytes = total_bytes.checked_add(decoded.len()).ok_or_else(|| {
                DesktopError::SecurityPolicyViolation(
                    "`.xlsx` sharedStrings decoded byte count overflow".to_owned(),
                )
            })?;
            if next_bytes > max_total_bytes {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "`.xlsx` sharedStrings decoded text ({next_bytes} bytes) exceeds safety limit ({max_total_bytes} bytes)"
                )));
            }
            total_bytes = next_bytes;
            combined.push_str(&decoded);
        }
        strings.0.push(std::mem::take(&mut *combined));
    }
    Ok(std::mem::take(&mut strings.0))
}

fn parse_xlsx_entries(
    workbook_xml: &str,
    archive: &ParsedZipArchive,
    shared_strings: &[String],
    max_document_bytes: usize,
) -> Result<XlsxDocument, DesktopError> {
    let resolved_parts = resolve_xlsx_sheet_parts(workbook_xml, archive)?;
    if resolved_parts.is_empty() {
        return Err(DesktopError::InvalidInput(
            "`.xlsx` archive contains no worksheet XML entries under `xl/worksheets/`".to_owned(),
        ));
    }

    let mut total_rows: usize = 0;
    let mut total_cells: usize = 0;
    let mut total_expanded_bytes: usize = 0;
    let mut sheets = Vec::with_capacity(resolved_parts.len());
    for part in resolved_parts {
        let raw_xml = archive.get(&part.part_path).ok_or_else(|| {
            DesktopError::InvalidInput(format!(
                "`.xlsx` worksheet entry `{}` missing from archive",
                part.part_path
            ))
        })?;
        let xml_str = std::str::from_utf8(raw_xml).map_err(|_| {
            DesktopError::InvalidInput("`.xlsx` worksheet XML is not valid UTF-8".to_owned())
        })?;
        let rows = parse_xlsx_worksheet_rows(
            xml_str,
            shared_strings,
            &mut total_rows,
            &mut total_cells,
            &mut total_expanded_bytes,
            max_document_bytes,
        )?;
        sheets.push(XlsxSheet {
            name: part.name,
            rows,
        });
    }

    Ok(XlsxDocument { sheets })
}

fn account_xlsx_expanded_bytes(
    total_expanded_bytes: &mut usize,
    added_bytes: usize,
    max_document_bytes: usize,
) -> Result<(), DesktopError> {
    let next = total_expanded_bytes
        .checked_add(added_bytes)
        .ok_or_else(|| {
            DesktopError::SecurityPolicyViolation(
                "`.xlsx` workbook expanded cell text byte count overflow".to_owned(),
            )
        })?;
    if next > max_document_bytes {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "`.xlsx` workbook expanded cell text ({next} bytes) exceeds safety limit ({max_document_bytes} bytes)"
        )));
    }
    *total_expanded_bytes = next;
    Ok(())
}

fn extract_xlsx_cell_value_bounded(
    cell_type: &str,
    cell_body: &str,
    shared_strings: &[String],
    total_expanded_bytes: &mut usize,
    max_document_bytes: usize,
) -> Result<String, DesktopError> {
    if cell_type == "inlineStr" {
        let mut text = Zeroizing::new(String::new());
        let t_blocks = extract_element_blocks_by_local_name_bounded(
            cell_body,
            "t",
            MAX_XLSX_CELL_TEXT_ELEMENTS,
            "`.xlsx` inlineStr text run count",
        )?;
        for t in t_blocks {
            let decoded = Zeroizing::new(unescape_xml(t));
            account_xlsx_expanded_bytes(total_expanded_bytes, decoded.len(), max_document_bytes)?;
            text.push_str(&decoded);
        }
        Ok(std::mem::take(&mut *text))
    } else if cell_type == "s" {
        let Some(shared) = find_first_element_span_by_local_name(cell_body, "v")
            .filter(|qspan| !qspan.span.is_self_closing)
            .map(|qspan| &cell_body[qspan.span.body_start..qspan.span.body_end])
            .and_then(|v| v.trim().parse::<usize>().ok())
            .and_then(|idx| shared_strings.get(idx))
        else {
            return Ok(String::new());
        };
        // Check byte budget BEFORE cloning the shared string so a single large shared string
        // referenced many times fails closed immediately without OOM amplification.
        account_xlsx_expanded_bytes(total_expanded_bytes, shared.len(), max_document_bytes)?;
        Ok(shared.clone())
    } else {
        let mut value = Zeroizing::new(
            find_first_element_span_by_local_name(cell_body, "v")
                .filter(|qspan| !qspan.span.is_self_closing)
                .map(|qspan| unescape_xml(&cell_body[qspan.span.body_start..qspan.span.body_end]))
                .unwrap_or_default(),
        );
        account_xlsx_expanded_bytes(total_expanded_bytes, value.len(), max_document_bytes)?;
        Ok(std::mem::take(&mut *value))
    }
}

#[allow(clippy::too_many_lines)]
fn parse_xlsx_worksheet_rows(
    xml: &str,
    shared_strings: &[String],
    total_rows: &mut usize,
    total_cells: &mut usize,
    total_expanded_bytes: &mut usize,
    max_document_bytes: usize,
) -> Result<Vec<Vec<String>>, DesktopError> {
    let remaining_total_rows = MAX_XLSX_TOTAL_ROWS.saturating_sub(*total_rows);
    let (row_cap, row_limit_label) = if remaining_total_rows < MAX_XLSX_ROWS {
        (
            remaining_total_rows,
            "`.xlsx` workbook cumulative row count",
        )
    } else {
        (MAX_XLSX_ROWS, "`.xlsx` worksheet row count")
    };
    let row_qspans = find_non_overlapping_element_spans_by_local_name_bounded(
        xml,
        "row",
        row_cap,
        row_limit_label,
    )?;
    let mut rows = ZeroizingXlsxRows(Vec::with_capacity(row_qspans.len()));
    for row_qspan in row_qspans {
        let row_span = row_qspan.span;
        *total_rows = total_rows.saturating_add(1);
        let mut current_row = ZeroizingStringVec(Vec::new());
        let row_body = &xml[row_span.body_start..row_span.body_end];
        let c_qspans = find_non_overlapping_element_spans_by_local_name_bounded(
            row_body,
            "c",
            MAX_XLSX_COLS,
            "`.xlsx` row column count",
        )?;
        for c_qspan in c_qspans {
            let c_span = c_qspan.span;
            let cell_full = &row_body[c_span.start..c_span.end];
            let open_end = find_tag_close_angle(cell_full.as_bytes(), 0).unwrap_or(0);
            let open_tag = &cell_full[..=open_end];
            let cell_body = &row_body[c_span.body_start..c_span.body_end];

            let cell_type = extract_xml_attr(open_tag, "t").unwrap_or("");
            let mut value = Zeroizing::new(extract_xlsx_cell_value_bounded(
                cell_type,
                cell_body,
                shared_strings,
                total_expanded_bytes,
                max_document_bytes,
            )?);

            if let Some(cell_ref) = extract_xml_attr(open_tag, "r") {
                let Some(col_idx) = parse_cell_ref_col(cell_ref) else {
                    return Err(DesktopError::InvalidInput(format!(
                        "invalid `.xlsx` cell reference `{cell_ref}`"
                    )));
                };
                if col_idx >= MAX_XLSX_COLS {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "`.xlsx` column index {col_idx} exceeds safety limit ({MAX_XLSX_COLS})"
                    )));
                }
                let added = (col_idx + 1).saturating_sub(current_row.0.len());
                *total_cells = total_cells.checked_add(added).ok_or_else(|| {
                    DesktopError::SecurityPolicyViolation(
                        "`.xlsx` workbook total cell count overflow".to_owned(),
                    )
                })?;
                if *total_cells > MAX_XLSX_TOTAL_CELLS {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "`.xlsx` workbook cumulative cell count exceeds safety limit ({MAX_XLSX_TOTAL_CELLS})"
                    )));
                }
                if current_row.0.len() <= col_idx {
                    current_row.0.resize_with(col_idx + 1, String::new);
                }
                current_row.0[col_idx] = std::mem::take(&mut *value);
            } else {
                if current_row.0.len() >= MAX_XLSX_COLS {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "`.xlsx` row column count exceeds safety limit ({MAX_XLSX_COLS})"
                    )));
                }
                *total_cells = total_cells.checked_add(1).ok_or_else(|| {
                    DesktopError::SecurityPolicyViolation(
                        "`.xlsx` workbook total cell count overflow".to_owned(),
                    )
                })?;
                if *total_cells > MAX_XLSX_TOTAL_CELLS {
                    return Err(DesktopError::SecurityPolicyViolation(format!(
                        "`.xlsx` workbook cumulative cell count exceeds safety limit ({MAX_XLSX_TOTAL_CELLS})"
                    )));
                }
                current_row.0.push(std::mem::take(&mut *value));
            }
        }
        rows.0.push(std::mem::take(&mut current_row.0));
    }
    Ok(std::mem::take(&mut rows.0))
}

fn parse_pptx_entries(
    archive: &ParsedZipArchive,
    max_total_bytes: usize,
) -> Result<PptxDocument, DesktopError> {
    let resolved_parts = resolve_pptx_slide_parts(archive)?;

    let mut total_paragraphs = 0_usize;
    let mut total_text_bytes = 0_usize;
    let mut slides = Vec::with_capacity(resolved_parts.len());
    for part in resolved_parts {
        let raw_xml = archive.get(&part.part_path).ok_or_else(|| {
            DesktopError::InvalidInput(format!(
                "`.pptx` slide `{}` missing from archive",
                part.part_path
            ))
        })?;
        let xml_str = std::str::from_utf8(raw_xml).map_err(|_| {
            DesktopError::InvalidInput("`.pptx` slide XML is not valid UTF-8".to_owned())
        })?;
        slides.push(parse_single_pptx_slide_xml_bounded(
            xml_str,
            &mut total_paragraphs,
            &mut total_text_bytes,
            max_total_bytes,
        )?);
    }
    Ok(PptxDocument { slides })
}

// ---------------------------------------------------------------------------
// XML Helpers (`quick-xml` + Escaping)
// ---------------------------------------------------------------------------

fn local_xml_name(full: &[u8]) -> &[u8] {
    full.rsplit(|&b| b == b':').next().unwrap_or(full)
}

fn decode_quick_xml_attr_value(attr: &quick_xml::events::attributes::Attribute<'_>) -> String {
    if let Ok(decoded) = attr.normalized_value(quick_xml::XmlVersion::Explicit1_0) {
        return decoded.into_owned();
    }
    unescape_xml(&attr.value)
}

fn read_quick_xml_attr(event: &BytesStart<'_>, target: &[u8]) -> Option<String> {
    for attr in event.attributes().flatten() {
        let key = attr.key.as_ref().as_bytes();
        if key == target || local_xml_name(key) == target {
            return Some(decode_quick_xml_attr_value(&attr));
        }
    }
    None
}

/// Reads an OPC relationship ID attribute (`r:id`, any other prefixed `*:id` such as `rel:id`
/// or `ns1:id`, and only falling back to unprefixed `id` when no prefixed `*:id` exists) so
/// numeric unprefixed `id="256"` on `<p:sldId>` never shadows a prefixed relationship ID.
fn read_quick_xml_rel_id(event: &BytesStart<'_>, rels: &HashMap<String, String>) -> Option<String> {
    let mut exact_r_id: Option<String> = None;
    let mut prefixed_in_rels: Option<String> = None;
    let mut first_prefixed: Option<String> = None;
    let mut unprefixed: Option<String> = None;

    for attr in event.attributes().flatten() {
        let key = attr.key.as_ref().as_bytes();
        if local_xml_name(key) != b"id" {
            continue;
        }
        let val = decode_quick_xml_attr_value(&attr);
        if key == b"r:id" {
            if rels.contains_key(&val) {
                return Some(val);
            }
            if exact_r_id.is_none() {
                exact_r_id = Some(val);
            }
        } else if key.contains(&b':') {
            if prefixed_in_rels.is_none() && rels.contains_key(&val) {
                prefixed_in_rels = Some(val.clone());
            }
            if first_prefixed.is_none() {
                first_prefixed = Some(val);
            }
        } else if unprefixed.is_none() {
            unprefixed = Some(val);
        }
    }

    prefixed_in_rels
        .or(exact_r_id)
        .or(first_prefixed)
        .or(unprefixed)
}

fn column_index_to_letters(mut index: usize) -> String {
    let mut chars = Vec::new();
    loop {
        let rem = u8::try_from(index % 26).unwrap_or(0);
        chars.push((b'A' + rem) as char);
        if index < 26 {
            break;
        }
        index = (index / 26) - 1;
    }
    chars.reverse();
    chars.into_iter().collect()
}

fn parse_cell_ref_col(cell_ref: &str) -> Option<usize> {
    let letters: String = cell_ref
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .collect();
    if letters.is_empty() {
        return None;
    }
    let mut acc: usize = 0;
    for ch in letters.bytes() {
        let upper = ch.to_ascii_uppercase();
        if !upper.is_ascii_uppercase() {
            return None;
        }
        let val = usize::from(upper - b'A') + 1;
        acc = acc.checked_mul(26)?.checked_add(val)?;
    }
    acc.checked_sub(1)
}

fn extract_element_blocks_bounded<'a>(
    xml: &'a str,
    tag: &str,
    max_elements: usize,
    limit_label: &str,
) -> Result<Vec<&'a str>, DesktopError> {
    Ok(
        find_non_overlapping_element_spans_bounded(xml, tag, max_elements, limit_label)?
            .into_iter()
            .filter(|span| !span.is_self_closing)
            .map(|span| &xml[span.body_start..span.body_end])
            .collect(),
    )
}

fn extract_element_blocks_by_local_name_bounded<'a>(
    xml: &'a str,
    local_name: &str,
    max_elements: usize,
    limit_label: &str,
) -> Result<Vec<&'a str>, DesktopError> {
    Ok(find_non_overlapping_element_spans_by_local_name_bounded(
        xml,
        local_name,
        max_elements,
        limit_label,
    )?
    .into_iter()
    .filter(|qspan| !qspan.span.is_self_closing)
    .map(|qspan| &xml[qspan.span.body_start..qspan.span.body_end])
    .collect())
}

/// Visits every `(name, raw_value)` attribute pair inside an XML open tag (`<elem ...>`),
/// requiring ASCII XML whitespace before each attribute name and supporting both
/// double-quoted (`attr="..."`) and single-quoted (`attr='...'`) values.
fn for_each_xml_attr<'a, F>(tag: &'a str, mut visit: F)
where
    F: FnMut(&'a str, &'a str),
{
    let bytes = tag.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= bytes.len() || matches!(bytes[i], b'>' | b'/') {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b'=' | b'>' | b'/')
        {
            i += 1;
        }
        let name = &tag[name_start..i];
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        let Some(&quote) = bytes.get(i) else {
            break;
        };
        if !matches!(quote, b'"' | b'\'') {
            continue;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = &tag[val_start..i];
        i += 1;
        visit(name, val);
    }
}

/// Extracts an exact XML attribute value from an open tag (`<elem ...>`),
/// requiring ASCII XML whitespace before every attribute name and supporting
/// both double-quoted (`attr="..."`) and single-quoted (`attr='...'`) values.
pub(crate) fn extract_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    if attr.is_empty() {
        return None;
    }
    let mut found = None;
    for_each_xml_attr(tag, |name, val| {
        if found.is_none() && name == attr {
            found = Some(val);
        }
    });
    found
}

const fn is_valid_xml_1_0_char(ch: char) -> bool {
    matches!(
        ch,
        '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}'
    )
}

fn push_xml_escaped(out: &mut String, raw: &str) {
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other if is_valid_xml_1_0_char(other) => out.push(other),
            _ => {}
        }
    }
}

fn decode_xml_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let codepoint = if let Some(hex) = entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
            {
                if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                u32::from_str_radix(hex, 16).ok()?
            } else {
                let dec = entity.strip_prefix('#')?;
                if dec.is_empty() || !dec.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                dec.parse::<u32>().ok()?
            };
            char::from_u32(codepoint).filter(|&ch| is_valid_xml_1_0_char(ch))
        }
    }
}

pub(crate) fn unescape_xml(raw: &str) -> String {
    // Bounded single-pass lookahead: every valid XML 1.0 predefined or numeric character
    // reference (`&amp;`, `&#1114111;`, `&#x10FFFF;`) has <= 16 bytes between `&` and `;`.
    const MAX_XML_ENTITY_LEN: usize = 16;

    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0_usize;
    let mut plain_start = 0_usize;

    while i < bytes.len() {
        if bytes[i] != b'&' {
            i += 1;
            continue;
        }
        let body_start = i + 1;
        let scan_limit = bytes.len().min(body_start + MAX_XML_ENTITY_LEN);
        let mut semi_pos = None;
        let mut j = body_start;
        while j < scan_limit {
            let b = bytes[j];
            if b == b';' {
                semi_pos = Some(j);
                break;
            }
            if b == b'&' || !(b.is_ascii_alphanumeric() || b == b'#') {
                break;
            }
            j += 1;
        }
        if let Some(semi) = semi_pos
            && let Some(decoded) = decode_xml_entity(&raw[body_start..semi])
        {
            out.push_str(&raw[plain_start..i]);
            out.push(decoded);
            i = semi + 1;
            plain_start = i;
            continue;
        }
        i += 1;
    }
    out.push_str(&raw[plain_start..]);
    out
}

// ---------------------------------------------------------------------------
// Pure-Safe ZIP Reader & Writer (STORE Method 0 + DEFLATE Method 8 + CRC-32)
// ---------------------------------------------------------------------------

pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// Builds an in-memory Stored (Method 0) ZIP archive from `(name, raw_bytes)` pairs.
#[cfg(test)]
pub(crate) fn build_zip_archive(
    entries: &[(&str, &[u8])],
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let stored: Vec<(&str, u16, &[u8])> = entries
        .iter()
        .map(|&(name, data)| (name, ZIP_METHOD_STORE, data))
        .collect();
    build_zip_archive_with_methods(&stored)
}

/// Builds an in-memory Deflate (Method 8) ZIP archive from `(name, raw_bytes)` pairs.
#[cfg(test)]
pub(crate) fn build_deflate_zip_archive(
    entries: &[(&str, &[u8])],
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let deflated: Vec<(&str, u16, &[u8])> = entries
        .iter()
        .map(|&(name, data)| (name, ZIP_METHOD_DEFLATE, data))
        .collect();
    build_zip_archive_with_methods(&deflated)
}

/// Builds an in-memory ZIP archive honoring each entry's specified compression method
/// (`ZIP_METHOD_STORE` = 0 or `ZIP_METHOD_DEFLATE` = 8).
pub(crate) fn build_zip_archive_with_methods(
    entries: &[(&str, u16, &[u8])],
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let mut out = Zeroizing::new(Vec::new());
    let mut central_dir = Zeroizing::new(Vec::new());
    let entry_count = u16::try_from(entries.len()).map_err(|_| {
        DesktopError::InvalidInput("OOXML archive contains too many entries".to_owned())
    })?;

    for &(name, method, data) in entries {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
            DesktopError::InvalidInput("OOXML entry name exceeds ZIP limit".to_owned())
        })?;
        let uncomp_len = u32::try_from(data.len()).map_err(|_| {
            DesktopError::InvalidInput("OOXML entry payload exceeds ZIP32 limit".to_owned())
        })?;
        let local_offset = u32::try_from(out.len()).map_err(|_| {
            DesktopError::InvalidInput("OOXML archive exceeds ZIP32 size limit".to_owned())
        })?;
        let crc = crc32_ieee(data);
        let flags: u16 = if name.is_ascii() { 0 } else { ZIP_FLAG_UTF8 };

        let compressed_buf: Option<Zeroizing<Vec<u8>>> = match method {
            ZIP_METHOD_STORE => None,
            ZIP_METHOD_DEFLATE => {
                let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
                encoder.write_all(data).map_err(|err| {
                    DesktopError::Serialization(format!("failed to deflate OOXML entry: {err}"))
                })?;
                let finished = encoder.finish().map_err(|err| {
                    DesktopError::Serialization(format!(
                        "failed to finalize deflated OOXML entry: {err}"
                    ))
                })?;
                Some(Zeroizing::new(finished))
            }
            other => {
                return Err(DesktopError::InvalidInput(format!(
                    "unsupported ZIP output compression method `{other}`"
                )));
            }
        };

        let payload_bytes: &[u8] = compressed_buf.as_deref().map_or(data, Vec::as_slice);
        let comp_len = u32::try_from(payload_bytes.len()).map_err(|_| {
            DesktopError::InvalidInput("OOXML compressed entry exceeds ZIP32 limit".to_owned())
        })?;

        // Local File Header (30 bytes + name + payload)
        out.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed (2.0 supports Deflate)
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(payload_bytes);

        // Central Directory File Header (46 bytes + name)
        central_dir.extend_from_slice(&ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&flags.to_le_bytes());
        central_dir.extend_from_slice(&method.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&comp_len.to_le_bytes());
        central_dir.extend_from_slice(&uncomp_len.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len()).map_err(|_| {
        DesktopError::InvalidInput("OOXML archive exceeds ZIP32 offset limit".to_owned())
    })?;
    let cd_size = u32::try_from(central_dir.len()).map_err(|_| {
        DesktopError::InvalidInput("OOXML central directory exceeds ZIP32 limit".to_owned())
    })?;
    out.extend_from_slice(&central_dir);

    // End of Central Directory Record (22 bytes)
    out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // start disk
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}

struct ParsedZipEntryRaw<'a> {
    name: String,
    method: u16,
    compressed_data: &'a [u8],
    expected_crc: u32,
    declared_comp_size: usize,
    declared_uncomp_size: usize,
    local_range: (usize, usize),
    next_cursor: usize,
}

fn validate_zip_entry_name(name: &str) -> Result<(), DesktopError> {
    if name.is_empty()
        || name.starts_with('/')
        || name.contains('\\')
        || name.contains(':')
        || name.contains('\0')
        || name.contains("//")
        || name.chars().any(char::is_control)
    {
        return Err(DesktopError::SecurityPolicyViolation(
            "OOXML archive contains unsafe path traversal or malformed entry name".to_owned(),
        ));
    }

    let trimmed = name.strip_suffix('/').unwrap_or(name);
    if trimmed.is_empty() {
        return Err(DesktopError::SecurityPolicyViolation(
            "OOXML archive contains empty or root-only entry name".to_owned(),
        ));
    }
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(DesktopError::SecurityPolicyViolation(
                "OOXML archive contains unsafe path traversal segment".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Parses and validates an in-memory ZIP archive supporting Store (Method 0) and Deflate
/// (Method 8) with strict decompression-bomb bounds and ZIP Data Descriptor support.
#[allow(clippy::too_many_lines)]
pub(crate) fn parse_zip_archive(
    bytes: &[u8],
    max_total_bytes: usize,
) -> Result<ParsedZipArchive, DesktopError> {
    let (entry_count, cd_offset, cd_end) = locate_zip_central_directory(bytes)?;
    let per_entry_cap = MAX_ZIP_ENTRY_UNCOMPRESSED_BYTES.min(max_total_bytes);

    let mut entries: Vec<ZipEntryRecord> = Vec::with_capacity(entry_count);
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    let mut occupied_ranges: Vec<(usize, usize)> = Vec::with_capacity(entry_count);
    let mut total_compressed_bytes: usize = 0;
    let mut total_inflated_bytes: usize = 0;
    let mut cursor = cd_offset;

    for _ in 0..entry_count {
        let parsed = parse_single_zip_entry(bytes, cursor, cd_offset, cd_end)?;
        let lower_name = parsed.name.to_ascii_lowercase();
        if index.contains_key(&lower_name) {
            return Err(DesktopError::SecurityPolicyViolation(format!(
                "OOXML archive contains duplicate ZIP entry `{}`",
                parsed.name
            )));
        }

        let (range_start, range_end) = parsed.local_range;
        if occupied_ranges
            .iter()
            .any(|&(prev_start, prev_end)| range_start < prev_end && prev_start < range_end)
        {
            return Err(DesktopError::SecurityPolicyViolation(
                "OOXML archive contains overlapping ZIP local entry ranges".to_owned(),
            ));
        }

        total_compressed_bytes = total_compressed_bytes
            .checked_add(parsed.declared_comp_size)
            .ok_or_else(|| {
                DesktopError::SecurityPolicyViolation(
                    "OOXML archive cumulative compressed size overflow".to_owned(),
                )
            })?;
        if total_compressed_bytes > bytes.len() {
            return Err(DesktopError::SecurityPolicyViolation(
                "OOXML archive cumulative compressed payload exceeds archive length".to_owned(),
            ));
        }

        if parsed.name.ends_with('/') {
            if parsed.declared_comp_size != 0 || parsed.declared_uncomp_size != 0 {
                return Err(DesktopError::SecurityPolicyViolation(
                    "OOXML directory entry must not contain payload bytes".to_owned(),
                ));
            }
            occupied_ranges.push((range_start, range_end));
            let pos = entries.len();
            index.insert(lower_name, pos);
            entries.push(ZipEntryRecord {
                name: parsed.name,
                method: parsed.method,
                data: Zeroizing::new(Vec::new()),
            });
            cursor = parsed.next_cursor;
            continue;
        }

        let remaining_total = max_total_bytes.saturating_sub(total_inflated_bytes);
        let inflated = extract_and_verify_entry_payload(&parsed, per_entry_cap, remaining_total)?;

        total_inflated_bytes = total_inflated_bytes
            .checked_add(inflated.len())
            .ok_or_else(|| {
                DesktopError::SecurityPolicyViolation(
                    "OOXML archive cumulative extracted size overflow".to_owned(),
                )
            })?;
        if total_inflated_bytes > max_total_bytes {
            return Err(DesktopError::SecurityPolicyViolation(
                "OOXML archive cumulative extracted size exceeds safety limit".to_owned(),
            ));
        }
        if total_inflated_bytes >= MIN_UNCOMPRESSED_BYTES_FOR_RATIO_CHECK
            && total_inflated_bytes > bytes.len().saturating_mul(MAX_ZIP_COMPRESSION_RATIO)
        {
            return Err(DesktopError::SecurityPolicyViolation(
                "OOXML archive aggregate decompression ratio exceeds safety limit".to_owned(),
            ));
        }

        occupied_ranges.push((range_start, range_end));
        let pos = entries.len();
        index.insert(lower_name, pos);
        entries.push(ZipEntryRecord {
            name: parsed.name,
            method: parsed.method,
            data: inflated,
        });
        cursor = parsed.next_cursor;
    }

    Ok(ParsedZipArchive { entries, index })
}

fn extract_and_verify_entry_payload(
    parsed: &ParsedZipEntryRaw<'_>,
    per_entry_cap: usize,
    remaining_total: usize,
) -> Result<Zeroizing<Vec<u8>>, DesktopError> {
    let entry_budget = per_entry_cap.min(remaining_total);

    if parsed.declared_uncomp_size > per_entry_cap {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "OOXML entry `{}` uncompressed size {} exceeds per-entry safety limit ({per_entry_cap})",
            parsed.name, parsed.declared_uncomp_size
        )));
    }
    if parsed.declared_uncomp_size > remaining_total {
        return Err(DesktopError::SecurityPolicyViolation(
            "OOXML archive cumulative extracted size exceeds safety limit".to_owned(),
        ));
    }

    let inflated = match parsed.method {
        ZIP_METHOD_STORE => {
            if parsed.declared_comp_size != parsed.declared_uncomp_size {
                return Err(DesktopError::InvalidInput(
                    "STORED OOXML ZIP entry has mismatched compressed/uncompressed lengths"
                        .to_owned(),
                ));
            }
            Zeroizing::new(parsed.compressed_data.to_vec())
        }
        ZIP_METHOD_DEFLATE => {
            if parsed.declared_comp_size == 0 && parsed.declared_uncomp_size > 0 {
                return Err(DesktopError::SecurityPolicyViolation(
                    "OOXML deflated entry declares non-zero output for empty compressed stream"
                        .to_owned(),
                ));
            }
            if parsed.declared_uncomp_size >= MIN_UNCOMPRESSED_BYTES_FOR_RATIO_CHECK
                && parsed.declared_uncomp_size
                    > parsed
                        .declared_comp_size
                        .saturating_mul(MAX_ZIP_COMPRESSION_RATIO)
            {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "OOXML entry `{}` compression ratio exceeds safety limit ({MAX_ZIP_COMPRESSION_RATIO}:1)",
                    parsed.name
                )));
            }

            let ratio_cap = if parsed.declared_comp_size > 0 {
                parsed
                    .declared_comp_size
                    .saturating_mul(MAX_ZIP_COMPRESSION_RATIO)
                    .max(MIN_UNCOMPRESSED_BYTES_FOR_RATIO_CHECK)
            } else {
                0
            };
            let entry_hard_cap = entry_budget.min(ratio_cap);
            // Bound initial Vec allocation strictly so forged headers cannot trigger OOM.
            let initial_cap = parsed
                .declared_uncomp_size
                .min(entry_hard_cap)
                .min(64 * 1024);
            let mut out = Zeroizing::new(Vec::with_capacity(initial_cap));
            let take_limit = u64::try_from(entry_hard_cap)
                .unwrap_or(u64::MAX - 1)
                .saturating_add(1);
            let mut decoder = DeflateDecoder::new(Cursor::new(parsed.compressed_data));
            let mut bounded = decoder.by_ref().take(take_limit);
            bounded.read_to_end(&mut out).map_err(|err| {
                DesktopError::InvalidInput(format!(
                    "failed to inflate OOXML entry `{}`: {err}",
                    parsed.name
                ))
            })?;

            if out.len() > entry_hard_cap {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "OOXML entry `{}` exceeded decompression-bomb safety bound",
                    parsed.name
                )));
            }
            if out.len() != parsed.declared_uncomp_size {
                return Err(DesktopError::SecurityPolicyViolation(format!(
                    "OOXML deflated entry `{}` actual size {} does not match ZIP header ({})",
                    parsed.name,
                    out.len(),
                    parsed.declared_uncomp_size
                )));
            }
            out
        }
        other => {
            return Err(DesktopError::InvalidInput(format!(
                "unsupported ZIP compression method `{other}` in OOXML archive"
            )));
        }
    };

    if crc32_ieee(&inflated) != parsed.expected_crc {
        return Err(DesktopError::InvalidInput(format!(
            "OOXML entry `{}` failed CRC-32 integrity check",
            parsed.name
        )));
    }
    Ok(inflated)
}

fn locate_zip_central_directory(bytes: &[u8]) -> Result<(usize, usize, usize), DesktopError> {
    if bytes.len() < 22 || read_u32_le(bytes, 0)? != ZIP_LOCAL_FILE_HEADER_SIG {
        return Err(DesktopError::InvalidInput(
            "OOXML payload does not start with a valid ZIP local file header (`PK\\x03\\x04`)"
                .to_owned(),
        ));
    }

    let search_floor = bytes.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    for pos in (search_floor..=bytes.len() - 22).rev() {
        if read_u32_le(bytes, pos)? == ZIP_EOCD_SIG {
            let comment_len = usize::from(read_u16_le(bytes, pos + 20)?);
            if pos.checked_add(22).and_then(|v| v.checked_add(comment_len)) == Some(bytes.len()) {
                eocd_pos = Some(pos);
                break;
            }
        }
    }
    let eocd_offset = eocd_pos.ok_or_else(|| {
        DesktopError::InvalidInput("OOXML archive missing ZIP End of Central Directory".to_owned())
    })?;

    let disk_num = read_u16_le(bytes, eocd_offset + 4)?;
    let cd_start_disk = read_u16_le(bytes, eocd_offset + 6)?;
    let disk_entries = read_u16_le(bytes, eocd_offset + 8)?;
    let total_entries = read_u16_le(bytes, eocd_offset + 10)?;
    if disk_num == u16::MAX
        || cd_start_disk == u16::MAX
        || disk_entries == u16::MAX
        || total_entries == u16::MAX
    {
        return Err(DesktopError::InvalidInput(
            "ZIP64 OOXML archives are not supported".to_owned(),
        ));
    }
    if disk_num != 0 || cd_start_disk != 0 || disk_entries != total_entries {
        return Err(DesktopError::InvalidInput(
            "multi-disk OOXML ZIP archives are not supported".to_owned(),
        ));
    }

    let entry_count = usize::from(total_entries);
    if entry_count > MAX_ZIP_ENTRIES {
        return Err(DesktopError::SecurityPolicyViolation(format!(
            "OOXML archive entry count {entry_count} exceeds safety limit ({MAX_ZIP_ENTRIES})"
        )));
    }
    let raw_cd_size = read_u32_le(bytes, eocd_offset + 12)?;
    let raw_cd_offset = read_u32_le(bytes, eocd_offset + 16)?;
    if raw_cd_size == u32::MAX || raw_cd_offset == u32::MAX {
        return Err(DesktopError::InvalidInput(
            "ZIP64 central directory sentinels are not supported".to_owned(),
        ));
    }
    let cd_size = usize::try_from(raw_cd_size).map_err(|_| {
        DesktopError::InvalidInput("OOXML central directory size overflow".to_owned())
    })?;
    let cd_offset = usize::try_from(raw_cd_offset).map_err(|_| {
        DesktopError::InvalidInput("OOXML central directory offset overflow".to_owned())
    })?;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd_offset)
        .ok_or_else(|| {
            DesktopError::InvalidInput("OOXML central directory bounds invalid".to_owned())
        })?;
    Ok((entry_count, cd_offset, cd_end))
}

fn parse_single_zip_entry(
    bytes: &[u8],
    cursor: usize,
    cd_offset: usize,
    cd_end: usize,
) -> Result<ParsedZipEntryRaw<'_>, DesktopError> {
    if cursor.checked_add(46).is_none_or(|end| end > cd_end) {
        return Err(DesktopError::InvalidInput(
            "truncated OOXML central directory header".to_owned(),
        ));
    }
    if read_u32_le(bytes, cursor)? != ZIP_CENTRAL_DIR_HEADER_SIG {
        return Err(DesktopError::InvalidInput(
            "invalid OOXML central directory header signature".to_owned(),
        ));
    }
    let cd_flags = read_u16_le(bytes, cursor + 8)?;
    let method = read_u16_le(bytes, cursor + 10)?;
    let expected_crc = read_u32_le(bytes, cursor + 16)?;
    let raw_comp_size = read_u32_le(bytes, cursor + 20)?;
    let raw_uncomp_size = read_u32_le(bytes, cursor + 24)?;
    let name_len = usize::from(read_u16_le(bytes, cursor + 28)?);
    let extra_len = usize::from(read_u16_le(bytes, cursor + 30)?);
    let comment_len = usize::from(read_u16_le(bytes, cursor + 32)?);
    let raw_local_offset = read_u32_le(bytes, cursor + 42)?;

    if raw_comp_size == u32::MAX || raw_uncomp_size == u32::MAX || raw_local_offset == u32::MAX {
        return Err(DesktopError::InvalidInput(
            "ZIP64 OOXML entries are not supported".to_owned(),
        ));
    }

    if (cd_flags
        & (ZIP_FLAG_ENCRYPTED | ZIP_FLAG_STRONG_ENCRYPTION | ZIP_FLAG_CENTRAL_DIR_ENCRYPTED))
        != 0
    {
        return Err(DesktopError::SecurityPolicyViolation(
            "encrypted ZIP entries are not permitted inside OOXML archives".to_owned(),
        ));
    }
    if (cd_flags & ZIP_FLAG_PATCHED_DATA) != 0 {
        return Err(DesktopError::InvalidInput(
            "patched ZIP entries are not supported in OOXML archives".to_owned(),
        ));
    }

    let comp_size = usize::try_from(raw_comp_size)
        .map_err(|_| DesktopError::InvalidInput("ZIP compressed size overflow".to_owned()))?;
    let uncomp_size = usize::try_from(raw_uncomp_size)
        .map_err(|_| DesktopError::InvalidInput("ZIP uncompressed size overflow".to_owned()))?;
    let local_offset = usize::try_from(raw_local_offset)
        .map_err(|_| DesktopError::InvalidInput("ZIP local header offset overflow".to_owned()))?;

    let name_start = cursor + 46;
    let name_end = name_start
        .checked_add(name_len)
        .filter(|&end| end <= cd_end)
        .ok_or_else(|| DesktopError::InvalidInput("truncated OOXML entry filename".to_owned()))?;
    let name = std::str::from_utf8(&bytes[name_start..name_end])
        .map_err(|_| DesktopError::InvalidInput("OOXML entry name is not UTF-8".to_owned()))?;

    validate_zip_entry_name(name)?;

    if method != ZIP_METHOD_STORE && method != ZIP_METHOD_DEFLATE {
        return Err(DesktopError::InvalidInput(format!(
            "unsupported ZIP compression method `{method}` in in-memory OOXML parser (only STORE method 0 and DEFLATE method 8 are supported)"
        )));
    }
    if method == ZIP_METHOD_STORE && comp_size != uncomp_size {
        return Err(DesktopError::InvalidInput(
            "STORED OOXML ZIP entry has mismatched compressed/uncompressed lengths".to_owned(),
        ));
    }

    let (compressed_data, data_end) = extract_local_entry_slice(
        bytes,
        local_offset,
        cd_offset,
        name,
        cd_flags,
        method,
        expected_crc,
        comp_size,
        uncomp_size,
    )?;

    let next_cursor = name_end
        .checked_add(extra_len)
        .and_then(|v| v.checked_add(comment_len))
        .filter(|&end| end <= cd_end)
        .ok_or_else(|| {
            DesktopError::InvalidInput(
                "OOXML central directory entry extra/comment exceeds central directory bounds"
                    .to_owned(),
            )
        })?;
    Ok(ParsedZipEntryRaw {
        name: name.to_owned(),
        method,
        compressed_data,
        expected_crc,
        declared_comp_size: comp_size,
        declared_uncomp_size: uncomp_size,
        local_range: (local_offset, data_end),
        next_cursor,
    })
}

#[allow(clippy::too_many_arguments)]
fn extract_local_entry_slice<'a>(
    bytes: &'a [u8],
    local_offset: usize,
    cd_offset: usize,
    expected_name: &str,
    expected_cd_flags: u16,
    expected_method: u16,
    expected_crc: u32,
    expected_comp_size: usize,
    expected_uncomp_size: usize,
) -> Result<(&'a [u8], usize), DesktopError> {
    if local_offset
        .checked_add(30)
        .is_none_or(|end| end > cd_offset)
    {
        return Err(DesktopError::InvalidInput(
            "OOXML local file header offset out of bounds".to_owned(),
        ));
    }
    if read_u32_le(bytes, local_offset)? != ZIP_LOCAL_FILE_HEADER_SIG {
        return Err(DesktopError::InvalidInput(
            "invalid OOXML local file header signature".to_owned(),
        ));
    }
    let local_flags = read_u16_le(bytes, local_offset + 6)?;
    let local_method = read_u16_le(bytes, local_offset + 8)?;
    let local_crc = read_u32_le(bytes, local_offset + 14)?;
    let raw_local_comp = read_u32_le(bytes, local_offset + 18)?;
    let raw_local_uncomp = read_u32_le(bytes, local_offset + 22)?;
    if raw_local_comp == u32::MAX || raw_local_uncomp == u32::MAX {
        return Err(DesktopError::InvalidInput(
            "ZIP64 local file header sentinels are not supported".to_owned(),
        ));
    }
    let local_comp_size = usize::try_from(raw_local_comp)
        .map_err(|_| DesktopError::InvalidInput("ZIP local compressed size overflow".to_owned()))?;
    let local_uncomp_size = usize::try_from(raw_local_uncomp).map_err(|_| {
        DesktopError::InvalidInput("ZIP local uncompressed size overflow".to_owned())
    })?;

    if (local_flags & ZIP_FLAG_SECURITY_MASK) != (expected_cd_flags & ZIP_FLAG_SECURITY_MASK)
        || local_method != expected_method
    {
        return Err(DesktopError::SecurityPolicyViolation(
            "OOXML local file header flags or method do not match central directory".to_owned(),
        ));
    }

    let has_data_descriptor = (expected_cd_flags & ZIP_FLAG_DATA_DESCRIPTOR) != 0;
    if has_data_descriptor {
        // Streaming writers set local crc/comp/uncomp to 0 and emit real values in the
        // Data Descriptor and Central Directory; non-zero local values must still match CD.
        let crc_ok = local_crc == 0 || local_crc == expected_crc;
        let comp_ok = local_comp_size == 0 || local_comp_size == expected_comp_size;
        let uncomp_ok = local_uncomp_size == 0 || local_uncomp_size == expected_uncomp_size;
        if !crc_ok || !comp_ok || !uncomp_ok {
            return Err(DesktopError::SecurityPolicyViolation(
                "OOXML local file header metadata conflicts with central directory".to_owned(),
            ));
        }
    } else if local_comp_size != expected_comp_size
        || local_uncomp_size != expected_uncomp_size
        || local_crc != expected_crc
    {
        return Err(DesktopError::SecurityPolicyViolation(
            "OOXML local file header metadata does not match central directory".to_owned(),
        ));
    }

    let local_name_len = usize::from(read_u16_le(bytes, local_offset + 26)?);
    let local_extra_len = usize::from(read_u16_le(bytes, local_offset + 28)?);
    let local_name_start = local_offset + 30;
    let local_name_end = local_name_start
        .checked_add(local_name_len)
        .filter(|&end| end <= cd_offset)
        .ok_or_else(|| {
            DesktopError::InvalidInput("OOXML local header filename out of bounds".to_owned())
        })?;
    if &bytes[local_name_start..local_name_end] != expected_name.as_bytes() {
        return Err(DesktopError::SecurityPolicyViolation(
            "OOXML local file header filename does not match central directory".to_owned(),
        ));
    }
    let data_start = local_name_end.checked_add(local_extra_len).ok_or_else(|| {
        DesktopError::InvalidInput("OOXML local header length overflow".to_owned())
    })?;
    let data_end = data_start
        .checked_add(expected_comp_size)
        .filter(|&end| end <= cd_offset)
        .ok_or_else(|| {
            DesktopError::InvalidInput("OOXML entry data exceeds archive bounds".to_owned())
        })?;

    let entry_end = if has_data_descriptor {
        verify_zip_data_descriptor(
            bytes,
            data_end,
            cd_offset,
            expected_crc,
            expected_comp_size,
            expected_uncomp_size,
        )?
    } else {
        data_end
    };

    Ok((&bytes[data_start..data_end], entry_end))
}

/// Validates a mandatory APPNOTE.TXT §4.3.9 Data Descriptor immediately following a bit-3
/// entry's compressed payload (either 16-byte `PK\x07\x08`-prefixed or 12-byte signatureless)
/// and returns the end byte offset covering the descriptor for overlap protection.
fn verify_zip_data_descriptor(
    bytes: &[u8],
    data_end: usize,
    cd_offset: usize,
    expected_crc: u32,
    expected_comp_size: usize,
    expected_uncomp_size: usize,
) -> Result<usize, DesktopError> {
    if let Some(desc16_end) = data_end.checked_add(16).filter(|&end| end <= cd_offset)
        && read_u32_le(bytes, data_end)? == ZIP_DATA_DESCRIPTOR_SIG
    {
        let dd_crc = read_u32_le(bytes, data_end + 4)?;
        let dd_comp = usize::try_from(read_u32_le(bytes, data_end + 8)?).unwrap_or(usize::MAX);
        let dd_uncomp = usize::try_from(read_u32_le(bytes, data_end + 12)?).unwrap_or(usize::MAX);
        if dd_crc == expected_crc
            && dd_comp == expected_comp_size
            && dd_uncomp == expected_uncomp_size
        {
            return Ok(desc16_end);
        }
        // Fall through: a valid 12-byte signatureless Data Descriptor whose entry CRC-32
        // equals `ZIP_DATA_DESCRIPTOR_SIG` (0x08074B50) begins with the same 4 bytes.
    }

    if let Some(desc12_end) = data_end.checked_add(12).filter(|&end| end <= cd_offset) {
        let dd_crc = read_u32_le(bytes, data_end)?;
        let dd_comp = usize::try_from(read_u32_le(bytes, data_end + 4)?).unwrap_or(usize::MAX);
        let dd_uncomp = usize::try_from(read_u32_le(bytes, data_end + 8)?).unwrap_or(usize::MAX);
        if dd_crc != expected_crc
            || dd_comp != expected_comp_size
            || dd_uncomp != expected_uncomp_size
        {
            return Err(DesktopError::SecurityPolicyViolation(
                "OOXML ZIP signatureless data descriptor does not match central directory"
                    .to_owned(),
            ));
        }
        return Ok(desc12_end);
    }

    Err(DesktopError::SecurityPolicyViolation(
        "OOXML ZIP bit-3 entry is missing or has a truncated data descriptor".to_owned(),
    ))
}

pub(crate) fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, DesktopError> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| DesktopError::InvalidInput("ZIP u16 offset overflow".to_owned()))?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| DesktopError::InvalidInput("unexpected EOF reading ZIP u16".to_owned()))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| DesktopError::InvalidInput("invalid ZIP u16 slice".to_owned()))?;
    Ok(u16::from_le_bytes(arr))
}

pub(crate) fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, DesktopError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| DesktopError::InvalidInput("ZIP u32 offset overflow".to_owned()))?;
    let slice = bytes
        .get(offset..end)
        .ok_or_else(|| DesktopError::InvalidInput("unexpected EOF reading ZIP u32".to_owned()))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| DesktopError::InvalidInput("invalid ZIP u32 slice".to_owned()))?;
    Ok(u32::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::editor_runtime::DEFAULT_MAX_EDITOR_DOCUMENT_BYTES;

    /// Builds a real Deflate ZIP archive where entries use general-purpose bit 3
    /// (streaming Data Descriptor with 0s in the local header + 16-byte `PK\x07\x08` descriptor).
    fn build_deflate_zip_with_data_descriptor(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central_dir = Vec::new();
        let entry_count = u16::try_from(entries.len()).expect("entry count");
        let flags: u16 = ZIP_FLAG_DATA_DESCRIPTOR | 0x0002 | ZIP_FLAG_UTF8;

        for &(name, data) in entries {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(data).expect("deflate write");
            let compressed = encoder.finish().expect("deflate finish");
            let crc = crc32_ieee(data);
            let comp_len = u32::try_from(compressed.len()).expect("comp len");
            let uncomp_len = u32::try_from(data.len()).expect("uncomp len");
            let local_offset = u32::try_from(out.len()).expect("local offset");
            let name_len = u16::try_from(name.len()).expect("name len");

            // Local file header with zeroed crc/comp/uncomp (streaming writer convention).
            out.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&ZIP_METHOD_DEFLATE.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&compressed);

            // 16-byte Data Descriptor
            out.extend_from_slice(&ZIP_DATA_DESCRIPTOR_SIG.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());

            // Central directory header with authoritative crc/comp/uncomp
            central_dir.extend_from_slice(&ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes());
            central_dir.extend_from_slice(&20u16.to_le_bytes());
            central_dir.extend_from_slice(&20u16.to_le_bytes());
            central_dir.extend_from_slice(&flags.to_le_bytes());
            central_dir.extend_from_slice(&ZIP_METHOD_DEFLATE.to_le_bytes());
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
            central_dir.extend_from_slice(name.as_bytes());
        }

        let cd_offset = u32::try_from(out.len()).expect("cd offset");
        let cd_size = u32::try_from(central_dir.len()).expect("cd size");
        out.extend_from_slice(&central_dir);
        out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&entry_count.to_le_bytes());
        out.extend_from_slice(&entry_count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn deflate_docx_with_data_descriptors_preserves_styles_theme_media_and_runs_on_roundtrip() {
        let styles_xml = b"<w:styles xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:style w:type=\"paragraph\" w:styleId=\"Heading1\"/></w:styles>";
        let theme_xml = b"<a:theme xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" name=\"VeilTheme\"/>";
        let media_png = b"\x89PNG\r\n\x1a\nFAKE_EMBEDDED_IMAGE_BYTES";
        let doc_xml = concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>",
            "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">",
            "<w:body>",
            "<w:p w:rsidR=\"00A1\"><w:pPr><w:pStyle w:val=\"Heading1\"/></w:pPr><w:r><w:rPr><w:b/><w:color w:val=\"112233\"/></w:rPr><w:t>Quarterly Report</w:t></w:r></w:p>",
            "<w:p><w:r><w:rPr><w:i/></w:rPr><w:t>Untouched </w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t>Mixed Runs</w:t></w:r></w:p>",
            "<w:sectPr><w:pgSz w:w=\"12240\" w:h=\"15840\"/></w:sectPr>",
            "</w:body></w:document>"
        );
        let original = build_deflate_zip_with_data_descriptor(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("_rels/.rels", b"<Relationships/>"),
            ("word/document.xml", doc_xml.as_bytes()),
            ("word/styles.xml", styles_xml),
            ("word/theme/theme1.xml", theme_xml),
            ("word/media/image1.png", media_png),
        ]);

        let mut parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Docx,
            &original,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("parse deflated docx with data descriptors");
        let EditableDocumentContent::Docx(ref mut doc) = parsed else {
            panic!("expected Docx");
        };
        assert_eq!(
            doc.paragraphs,
            vec!["Quarterly Report", "Untouched Mixed Runs"]
        );

        // Edit paragraph 0 and append paragraph 2 while leaving paragraph 1 untouched.
        doc.paragraphs[0] = "Updated Heading".to_owned();
        doc.paragraphs.push("Appended Footer".to_owned());

        let repacked = reserialize_document_content_preserving_package(
            &original,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("repack preserving docx package");

        let archive = parse_zip_archive(&repacked, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES)
            .expect("parse repacked");
        assert_eq!(archive.get("word/styles.xml"), Some(styles_xml.as_slice()));
        assert_eq!(
            archive.get("word/theme/theme1.xml"),
            Some(theme_xml.as_slice())
        );
        assert_eq!(
            archive.get("word/media/image1.png"),
            Some(media_png.as_slice())
        );
        // Preserves Deflate compression method.
        assert!(
            archive
                .entries
                .iter()
                .all(|e| e.method == ZIP_METHOD_DEFLATE)
        );

        let updated_doc_xml =
            std::str::from_utf8(archive.get("word/document.xml").expect("doc xml")).expect("utf8");
        assert!(updated_doc_xml.contains("<w:pStyle w:val=\"Heading1\"/>"));
        assert!(updated_doc_xml.contains("<w:color w:val=\"112233\"/>"));
        assert!(updated_doc_xml.contains("Updated Heading"));
        // Untouched paragraph 1 kept byte-for-byte with mixed runs.
        assert!(updated_doc_xml.contains("<w:rPr><w:i/></w:rPr><w:t>Untouched </w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t>Mixed Runs</w:t>"));
        // Appended paragraph inserted before <w:sectPr>.
        let appended_pos = updated_doc_xml.find("Appended Footer").expect("appended");
        let sect_pos = updated_doc_xml.find("<w:sectPr>").expect("sectPr");
        assert!(appended_pos < sect_pos);

        // Re-parsing yields exact updated paragraphs.
        let reparsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Docx,
            &repacked,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("reparse repacked docx");
        assert_eq!(
            reparsed,
            EditableDocumentContent::Docx(DocxDocument {
                paragraphs: vec![
                    "Updated Heading".to_owned(),
                    "Untouched Mixed Runs".to_owned(),
                    "Appended Footer".to_owned(),
                ],
            })
        );
    }

    #[test]
    fn deflate_xlsx_preserves_shared_strings_styles_cols_and_cell_style_attrs_on_roundtrip() {
        let styles_xml =
            b"<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"/>";
        let shared_strings = b"<?xml version=\"1.0\"?><sst xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><si><t>Revenue</t></si><si><t>Forecast</t></si></sst>";
        let workbook_xml = b"<?xml version=\"1.0\"?><workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets><sheet name=\"Summary\" sheetId=\"1\" r:id=\"rId2\"/></sheets></workbook>";
        let workbook_rels = b"<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>";
        let sheet1_xml = b"<?xml version=\"1.0\"?><worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetViews><sheetView tabSelected=\"1\" workbookViewId=\"0\"/></sheetViews><cols><col min=\"1\" max=\"2\" width=\"24\" customWidth=\"1\"/></cols><sheetData><row r=\"1\" ht=\"22\" customHeight=\"1\"><c r=\"A1\" s=\"2\" t=\"s\"><v>0</v></c><c r=\"B1\" s=\"5\" t=\"s\"><v>1</v></c></row></sheetData></worksheet>";
        let ct_xml = b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/></Types>";

        let original = build_deflate_zip_archive(&[
            ("[Content_Types].xml", ct_xml),
            ("_rels/.rels", b"<Relationships/>"),
            ("xl/workbook.xml", workbook_xml),
            ("xl/_rels/workbook.xml.rels", workbook_rels),
            ("xl/styles.xml", styles_xml),
            ("xl/sharedStrings.xml", shared_strings),
            ("xl/worksheets/sheet1.xml", sheet1_xml),
        ])
        .expect("build deflate xlsx");

        let mut parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &original,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("parse deflate xlsx");
        let EditableDocumentContent::Xlsx(ref mut wb) = parsed else {
            panic!("expected Xlsx");
        };
        assert_eq!(wb.sheets[0].name, "Summary");
        assert_eq!(wb.sheets[0].rows, vec![vec!["Revenue", "Forecast"]]);

        // Edit B1 while leaving A1 (shared string) untouched, and add a second sheet.
        wb.sheets[0].rows[0][1] = "Actuals".to_owned();
        wb.sheets.push(XlsxSheet {
            name: "Notes".to_owned(),
            rows: vec![vec!["Audit OK".to_owned()]],
        });

        let repacked = reserialize_document_content_preserving_package(
            &original,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("repack xlsx preserving formatting");

        let archive = parse_zip_archive(&repacked, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES)
            .expect("parse repacked");
        assert_eq!(archive.get("xl/styles.xml"), Some(styles_xml.as_slice()));
        assert_eq!(
            archive.get("xl/sharedStrings.xml"),
            Some(shared_strings.as_slice())
        );

        let updated_sheet1 =
            std::str::from_utf8(archive.get("xl/worksheets/sheet1.xml").expect("sheet1"))
                .expect("utf8");
        assert!(
            updated_sheet1
                .contains("<cols><col min=\"1\" max=\"2\" width=\"24\" customWidth=\"1\"/></cols>")
        );
        assert!(updated_sheet1.contains("ht=\"22\" customHeight=\"1\""));
        // A1 kept untouched with shared string reference `t="s"` and style `s="2"`.
        assert!(updated_sheet1.contains("<c r=\"A1\" s=\"2\" t=\"s\"><v>0</v></c>"));
        // Edited B1 preserved `s="5"` style attribute!
        assert!(updated_sheet1.contains(
            "<c r=\"B1\" s=\"5\" t=\"inlineStr\"><is><t xml:space=\"preserve\">Actuals</t></is></c>"
        ));

        let reparsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &repacked,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("reparse repacked xlsx");
        let EditableDocumentContent::Xlsx(ref reparsed_wb) = reparsed else {
            panic!("expected Xlsx");
        };
        assert_eq!(reparsed_wb.sheets.len(), 2);
        assert_eq!(reparsed_wb.sheets[0].rows, vec![vec!["Revenue", "Actuals"]]);
        assert_eq!(reparsed_wb.sheets[1].name, "Notes");
        assert_eq!(reparsed_wb.sheets[1].rows, vec![vec!["Audit OK"]]);
    }

    #[test]
    fn deflate_pptx_preserves_slide_layouts_theme_media_and_text_formatting_on_roundtrip() {
        let theme_xml = b"<a:theme xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" name=\"BoardDeck\"/>";
        let layout_xml = b"<p:sldLayout xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\"/>";
        let slide1_rels = b"<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout\" Target=\"../slideLayouts/slideLayout1.xml\"/></Relationships>";
        let pres_xml = b"<?xml version=\"1.0\"?><p:presentation xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><p:sldIdLst><p:sldId id=\"256\" r:id=\"rId2\"/></p:sldIdLst></p:presentation>";
        let pres_rels = b"<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme\" Target=\"theme/theme1.xml\"/><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide1.xml\"/></Relationships>";
        let slide1_xml = b"<?xml version=\"1.0\"?><p:sld xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\" xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\"><p:cSld><p:bg><p:bgPr/></p:bg><p:spTree><p:sp><p:txBody><a:p><a:pPr algn=\"ctr\"/><a:r><a:rPr b=\"1\" sz=\"3200\"/><a:t>Old Title</a:t></a:r></a:p></p:txBody></p:sp><p:sp><p:txBody><a:p><a:pPr marL=\"228600\"/><a:r><a:rPr sz=\"1800\"/><a:t>Bullet One</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>";
        let ct_xml = b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/></Types>";

        let original = build_deflate_zip_archive(&[
            ("[Content_Types].xml", ct_xml),
            ("_rels/.rels", b"<Relationships/>"),
            ("ppt/presentation.xml", pres_xml),
            ("ppt/_rels/presentation.xml.rels", pres_rels),
            ("ppt/theme/theme1.xml", theme_xml),
            ("ppt/slideLayouts/slideLayout1.xml", layout_xml),
            ("ppt/slides/slide1.xml", slide1_xml),
            ("ppt/slides/_rels/slide1.xml.rels", slide1_rels),
        ])
        .expect("build deflate pptx");

        let mut parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &original,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("parse deflate pptx");
        let EditableDocumentContent::Pptx(ref mut deck) = parsed else {
            panic!("expected Pptx");
        };
        assert_eq!(deck.slides[0].title, "Old Title");
        assert_eq!(deck.slides[0].body, "Bullet One");

        deck.slides[0].title = "Board Review".to_owned();
        deck.slides[0].body = "Bullet One\nBullet Two".to_owned();
        deck.slides.push(PptxSlide {
            title: "Appendix".to_owned(),
            body: "Details".to_owned(),
        });

        let repacked = reserialize_document_content_preserving_package(
            &original,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("repack pptx");

        let archive = parse_zip_archive(&repacked, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES)
            .expect("parse repacked");
        assert_eq!(
            archive.get("ppt/theme/theme1.xml"),
            Some(theme_xml.as_slice())
        );
        assert_eq!(
            archive.get("ppt/slideLayouts/slideLayout1.xml"),
            Some(layout_xml.as_slice())
        );
        // New slide 2 inherited slide layout `.rels`.
        assert_eq!(
            archive.get("ppt/slides/_rels/slide2.xml.rels"),
            Some(slide1_rels.as_slice())
        );
        let updated_slide1 =
            std::str::from_utf8(archive.get("ppt/slides/slide1.xml").expect("slide1"))
                .expect("utf8");
        assert!(updated_slide1.contains("<p:bg><p:bgPr/></p:bg>"));
        assert!(updated_slide1.contains("<a:pPr algn=\"ctr\"/>"));
        assert!(updated_slide1.contains("<a:rPr b=\"1\" sz=\"3200\"/>"));
        assert!(updated_slide1.contains("Board Review"));
        assert!(updated_slide1.contains("Bullet Two"));

        let reparsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &repacked,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("reparse repacked pptx");
        let EditableDocumentContent::Pptx(ref reparsed_deck) = reparsed else {
            panic!("expected Pptx");
        };
        assert_eq!(reparsed_deck.slides.len(), 2);
        assert_eq!(reparsed_deck.slides[0].title, "Board Review");
        assert_eq!(reparsed_deck.slides[0].body, "Bullet One\nBullet Two");
        assert_eq!(reparsed_deck.slides[1].title, "Appendix");
    }

    #[test]
    fn decompression_bomb_and_adversarial_zip_guards_reject_fail_closed_without_false_positives() {
        // 1. Small legitimate highly-compressible XML (< 64 KiB floor) MUST be accepted!
        let small_xml = format!(
            "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>{}</w:t></w:r></w:p></w:body></w:document>",
            "A".repeat(8 * 1024)
        );
        let small_zip = build_deflate_zip_archive(&[("word/document.xml", small_xml.as_bytes())])
            .expect("build small deflate zip");
        assert!(
            parse_document_bytes_with_limit(
                EditableDocumentFormat::Docx,
                &small_zip,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .is_ok(),
            "small valid XML below 64 KiB ratio floor must not false-positive"
        );

        // 2. High-ratio Deflate zip bomb (5 MiB zeros -> ~5 KiB compressed, > 100:1) MUST fail closed.
        let bomb_payload = vec![b'0'; 5 * 1024 * 1024];
        let bomb_zip = build_deflate_zip_archive(&[("word/document.xml", &bomb_payload)])
            .expect("build high-ratio deflate bomb");
        assert!(matches!(
            parse_zip_archive(&bomb_zip, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 3. Lying ZIP header (declares uncomp_size = 64 bytes while Deflate stream inflates to 2 MiB).
        let big_payload = vec![b'X'; 2 * 1024 * 1024];
        let mut lying_zip = build_deflate_zip_archive(&[("word/document.xml", &big_payload)])
            .expect("build lying zip base")
            .to_vec();
        // Patch local header uncompressed size (offset 22..26) and central directory uncompressed size.
        lying_zip[22..26].copy_from_slice(&64u32.to_le_bytes());
        let cd_pos = lying_zip
            .windows(4)
            .position(|w| w == ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes())
            .expect("cd pos");
        lying_zip[cd_pos + 24..cd_pos + 28].copy_from_slice(&64u32.to_le_bytes());
        assert!(matches!(
            parse_zip_archive(&lying_zip, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 4. Encrypted ZIP entry flag (bit 0) MUST fail closed.
        let mut enc_zip = build_deflate_zip_archive(&[("word/document.xml", b"<w:document/>")])
            .expect("enc base")
            .to_vec();
        enc_zip[6..8].copy_from_slice(&ZIP_FLAG_ENCRYPTED.to_le_bytes());
        let enc_cd = enc_zip
            .windows(4)
            .position(|w| w == ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes())
            .expect("cd pos");
        enc_zip[enc_cd + 8..enc_cd + 10].copy_from_slice(&ZIP_FLAG_ENCRYPTED.to_le_bytes());
        assert!(matches!(
            parse_zip_archive(&enc_zip, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 5. Case-insensitive duplicate entry names MUST fail closed.
        let dup_zip = build_deflate_zip_archive(&[
            ("word/document.xml", b"<w:document/>"),
            ("word/Document.xml", b"<w:document/>"),
        ])
        .expect("dup zip");
        assert!(matches!(
            parse_zip_archive(&dup_zip, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 6. Path traversal / Windows drive / control chars MUST fail closed.
        for bad_name in [
            "../evil.xml",
            "word/./doc.xml",
            "/abs.xml",
            "C:evil.xml",
            "word\\doc.xml",
            "word/a\0b.xml",
        ] {
            let bad_zip = build_deflate_zip_archive(&[(bad_name, b"x")]).expect("bad zip");
            assert!(
                matches!(
                    parse_zip_archive(&bad_zip, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES),
                    Err(DesktopError::SecurityPolicyViolation(_))
                ),
                "expected SecurityPolicyViolation for `{bad_name}`"
            );
        }

        // 7. Corrupted CRC-32 on Deflate entry MUST be rejected.
        let mut bad_crc = build_deflate_zip_archive(&[("word/document.xml", b"<w:document/>")])
            .expect("crc base")
            .to_vec();
        bad_crc[14] ^= 0xFF;
        let crc_cd = bad_crc
            .windows(4)
            .position(|w| w == ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes())
            .expect("cd pos");
        bad_crc[crc_cd + 16] ^= 0xFF;
        assert!(matches!(
            parse_zip_archive(&bad_crc, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES),
            Err(DesktopError::InvalidInput(_))
        ));

        // 8. ZIP64 sentinel MUST be rejected fail-closed.
        let mut zip64 = build_deflate_zip_archive(&[("word/document.xml", b"<w:document/>")])
            .expect("zip64 base")
            .to_vec();
        let z64_cd = zip64
            .windows(4)
            .position(|w| w == ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes())
            .expect("cd pos");
        zip64[z64_cd + 24..z64_cd + 28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            parse_zip_archive(&zip64, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES),
            Err(DesktopError::InvalidInput(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn zip_data_descriptor_validation_fails_closed_and_covers_overlap_and_cd_bounds() {
        let payload =
            b"<w:document><w:body><w:p><w:r><w:t>DD</w:t></w:r></w:p></w:body></w:document>";
        let crc = crc32fast::hash(payload);
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(payload).unwrap();
        let compressed = encoder.finish().unwrap();

        let build_custom_dd = |dd_bytes: &[u8], second_entry_overlap_offset: Option<usize>| {
            let mut out = Vec::new();
            let name = b"word/document.xml";
            out.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&ZIP_FLAG_DATA_DESCRIPTOR.to_le_bytes());
            out.extend_from_slice(&ZIP_METHOD_DEFLATE.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(&compressed);
            let after_data = out.len();
            out.extend_from_slice(dd_bytes);

            let mut cd_entries: Vec<(Vec<u8>, u32, usize, usize, u16, usize)> = vec![(
                name.to_vec(),
                crc,
                compressed.len(),
                payload.len(),
                ZIP_FLAG_DATA_DESCRIPTOR,
                0,
            )];

            if let Some(overlap_delta) = second_entry_overlap_offset {
                // Place a second local entry overlapping entry 1's data descriptor bytes.
                let second_offset = after_data + overlap_delta;
                let n2 = b"other.xml";
                let p2 = b"<x/>";
                let c2 = crc32fast::hash(p2);
                let mut local2 = Vec::new();
                local2.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
                local2.extend_from_slice(&20u16.to_le_bytes());
                local2.extend_from_slice(&0u16.to_le_bytes());
                local2.extend_from_slice(&ZIP_METHOD_STORE.to_le_bytes());
                local2.extend_from_slice(&0u16.to_le_bytes());
                local2.extend_from_slice(&0u16.to_le_bytes());
                local2.extend_from_slice(&c2.to_le_bytes());
                local2.extend_from_slice(&u32::try_from(p2.len()).unwrap().to_le_bytes());
                local2.extend_from_slice(&u32::try_from(p2.len()).unwrap().to_le_bytes());
                local2.extend_from_slice(&u16::try_from(n2.len()).unwrap().to_le_bytes());
                local2.extend_from_slice(&0u16.to_le_bytes());
                local2.extend_from_slice(n2);
                local2.extend_from_slice(p2);
                if second_offset < out.len() {
                    out.truncate(second_offset);
                }
                out.extend_from_slice(&local2);
                cd_entries.push((n2.to_vec(), c2, p2.len(), p2.len(), 0, second_offset));
            }

            let cd_offset = out.len();
            for (ename, ecrc, ecomp, euncomp, eflags, eoff) in &cd_entries {
                out.extend_from_slice(&ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes());
                out.extend_from_slice(&20u16.to_le_bytes());
                out.extend_from_slice(&20u16.to_le_bytes());
                out.extend_from_slice(&eflags.to_le_bytes());
                let emethod = if *eflags == 0 {
                    ZIP_METHOD_STORE
                } else {
                    ZIP_METHOD_DEFLATE
                };
                out.extend_from_slice(&emethod.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&ecrc.to_le_bytes());
                out.extend_from_slice(&u32::try_from(*ecomp).unwrap().to_le_bytes());
                out.extend_from_slice(&u32::try_from(*euncomp).unwrap().to_le_bytes());
                out.extend_from_slice(&u16::try_from(ename.len()).unwrap().to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&u32::try_from(*eoff).unwrap().to_le_bytes());
                out.extend_from_slice(ename);
            }
            let cd_size = out.len() - cd_offset;
            out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&u16::try_from(cd_entries.len()).unwrap().to_le_bytes());
            out.extend_from_slice(&u16::try_from(cd_entries.len()).unwrap().to_le_bytes());
            out.extend_from_slice(&u32::try_from(cd_size).unwrap().to_le_bytes());
            out.extend_from_slice(&u32::try_from(cd_offset).unwrap().to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out
        };

        // 1. Valid 12-byte signatureless Data Descriptor succeeds.
        let mut valid_12 = Vec::new();
        valid_12.extend_from_slice(&crc.to_le_bytes());
        valid_12.extend_from_slice(&u32::try_from(compressed.len()).unwrap().to_le_bytes());
        valid_12.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        assert!(
            parse_zip_archive(
                &build_custom_dd(&valid_12, None),
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES
            )
            .is_ok()
        );

        // 2. Missing 0-byte Data Descriptor fails closed.
        assert!(matches!(
            parse_zip_archive(
                &build_custom_dd(&[], None),
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES
            ),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 3. Truncated 8-byte Data Descriptor (`PK\x07\x08` + CRC) fails closed.
        let mut trunc_8 = Vec::new();
        trunc_8.extend_from_slice(&ZIP_DATA_DESCRIPTOR_SIG.to_le_bytes());
        trunc_8.extend_from_slice(&crc.to_le_bytes());
        assert!(matches!(
            parse_zip_archive(
                &build_custom_dd(&trunc_8, None),
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES
            ),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 4. Malformed 12-byte signatureless Data Descriptor (wrong CRC) fails closed.
        let mut bad_12 = valid_12.clone();
        bad_12[0] ^= 0xFF;
        assert!(matches!(
            parse_zip_archive(
                &build_custom_dd(&bad_12, None),
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES
            ),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 5. Garbage 16-byte Data Descriptor fails closed.
        assert!(matches!(
            parse_zip_archive(
                &build_custom_dd(&[0xDE, 0xAD, 0xBE, 0xEF].repeat(4), None),
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES
            ),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 6. Second entry overlapping Entry 1's Data Descriptor fails closed.
        assert!(matches!(
            parse_zip_archive(
                &build_custom_dd(&valid_12, Some(0)),
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES
            ),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));

        // 7. Central Directory truncated extra/comment (`next_cursor > cd_end`) fails closed.
        let mut trunc_cd = build_deflate_zip_archive(&[("word/document.xml", payload)])
            .unwrap()
            .to_vec();
        let cd_pos = trunc_cd
            .windows(4)
            .position(|w| w == ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes())
            .unwrap();
        // Inflate extra_len in CD header beyond cd_end.
        trunc_cd[cd_pos + 30..cd_pos + 32].copy_from_slice(&500u16.to_le_bytes());
        assert!(matches!(
            parse_zip_archive(&trunc_cd, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES),
            Err(DesktopError::InvalidInput(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn docx_nested_wp_self_closing_wp_and_ppr_rpr_scoping_preserve_valid_xml_and_styles() {
        // 1. Nested `<w:p>` inside `<w:txbxContent>` must not split at inner `</w:p>` or leave orphaned closing tags.
        let nested_doc_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:body>
<w:p><w:r><w:t>Outer </w:t></w:r><w:r><w:pict><w:txbxContent><w:p><w:r><w:t>InnerBox</w:t></w:r></w:p></w:txbxContent></w:pict></w:r></w:p>
<w:p><w:r><w:t>After</w:t></w:r></w:p>
</w:body></w:document>"#;
        let nested_zip =
            build_deflate_zip_archive(&[("word/document.xml", nested_doc_xml.as_bytes())]).unwrap();
        let (mut parsed, _) = parse_and_canonicalize_with_limit(
            EditableDocumentFormat::Docx,
            &nested_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        if let EditableDocumentContent::Docx(ref mut d) = parsed {
            assert_eq!(d.paragraphs.len(), 2);
            d.paragraphs[0] = "Edited Outer".to_owned();
        }
        let saved = reserialize_document_content_preserving_package(
            &nested_zip,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let saved_arc = parse_zip_archive(&saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let saved_xml = std::str::from_utf8(saved_arc.get("word/document.xml").unwrap()).unwrap();
        assert!(
            !saved_xml.contains("</w:txbxContent>"),
            "editing nested <w:p> must not leave orphaned </w:txbxContent> tags: {saved_xml}"
        );
        // Verify well-formed XML via quick-xml event scan with balanced tag stack.
        let mut reader = Reader::from_str(saved_xml);
        let mut buf = Vec::new();
        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(err) => panic!("patched nested <w:p> XML is malformed: {err}: {saved_xml}"),
            }
            buf.clear();
        }

        // 2. Self-closing `<w:p/>` must align 1-to-1 between parser and patcher without stripping
        //    styles on subsequent untouched paragraphs.
        let self_close_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:body>
<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:rPr><w:b/></w:rPr><w:t>First</w:t></w:r></w:p>
<w:p/>
<w:p><w:pPr><w:pStyle w:val="Quote"/></w:pPr><w:r><w:rPr><w:i/></w:rPr><w:t>Second</w:t></w:r></w:p>
</w:body></w:document>"#;
        let sc_zip =
            build_deflate_zip_archive(&[("word/document.xml", self_close_xml.as_bytes())]).unwrap();
        let (mut sc_doc, _) = parse_and_canonicalize_with_limit(
            EditableDocumentFormat::Docx,
            &sc_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        if let EditableDocumentContent::Docx(ref mut d) = sc_doc {
            assert_eq!(d.paragraphs, vec!["First", "", "Second"]);
            d.paragraphs[0] = "First Updated".to_owned();
        }
        let sc_saved = reserialize_document_content_preserving_package(
            &sc_zip,
            &sc_doc,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let sc_arc = parse_zip_archive(&sc_saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let sc_out = std::str::from_utf8(sc_arc.get("word/document.xml").unwrap()).unwrap();
        assert!(sc_out.contains("<w:pStyle w:val=\"Quote\"/>"));
        assert!(sc_out.contains("<w:i/>"));
        assert!(sc_out.contains("<w:p/>"));

        // 3. `<w:pPr>` paragraph-mark `<w:rPr>` must NOT clobber actual `<w:r><w:rPr>` run formatting.
        let ppr_rpr_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:body>
<w:p><w:pPr><w:pStyle w:val="Heading1"/><w:rPr><w:sz w:val="20"/></w:rPr></w:pPr><w:r><w:rPr><w:b/><w:color w:val="FF0000"/></w:rPr><w:t>Red Bold</w:t></w:r></w:p>
</w:body></w:document>"#;
        let pr_zip =
            build_deflate_zip_archive(&[("word/document.xml", ppr_rpr_xml.as_bytes())]).unwrap();
        let (mut pr_doc, _) = parse_and_canonicalize_with_limit(
            EditableDocumentFormat::Docx,
            &pr_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        if let EditableDocumentContent::Docx(ref mut d) = pr_doc {
            d.paragraphs[0] = "Updated Red Bold".to_owned();
        }
        let pr_saved = reserialize_document_content_preserving_package(
            &pr_zip,
            &pr_doc,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let pr_arc = parse_zip_archive(&pr_saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let pr_out = std::str::from_utf8(pr_arc.get("word/document.xml").unwrap()).unwrap();
        assert!(
            pr_out.contains("<w:r><w:rPr><w:b/><w:color w:val=\"FF0000\"/></w:rPr>"),
            "run <w:rPr> must be extracted from <w:r>, not <w:pPr>: {pr_out}"
        );
    }

    #[test]
    fn xlsx_sparse_rows_self_closing_row_and_malicious_style_attr_injection_are_handled_safely() {
        let workbook_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<sheets><sheet name="Sparse" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
        let workbook_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
        let shared_strings = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2"><si><t>Row1Val</t></si><si><t>Row5Val</t></si></sst>"#;
        // Includes sparse row r="5" with ht="30", cell style s="7", self-closing <row r="3"/>,
        // and a malicious single-quoted style attribute `s='1" injected="x'` on B5.
        let sheet1_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<sheetData>
<row r="1" ht="20"><c r="A1" s="1" t="s"><v>0</v></c></row>
<row r="3" ht="15"/>
<row r="5" ht="30" customHeight="1"><c r="A5" s="7" t="s"><v>1</v></c><c r="B5" s='1" injected="x' t="inlineStr"><is><t>UntrustedStyle</t></is></c></row>
</sheetData>
</worksheet>"#;

        let src_zip = build_deflate_zip_archive(&[
            ("xl/workbook.xml", workbook_xml),
            ("xl/_rels/workbook.xml.rels", workbook_rels),
            ("xl/sharedStrings.xml", shared_strings),
            ("xl/worksheets/sheet1.xml", sheet1_xml),
        ])
        .unwrap();

        let (mut doc, _) = parse_and_canonicalize_with_limit(
            EditableDocumentFormat::Xlsx,
            &src_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        if let EditableDocumentContent::Xlsx(ref mut wb) = doc {
            assert_eq!(wb.sheets[0].rows.len(), 3);
            assert_eq!(wb.sheets[0].rows[0], vec!["Row1Val"]);
            assert_eq!(wb.sheets[0].rows[1], Vec::<String>::new());
            assert_eq!(wb.sheets[0].rows[2], vec!["Row5Val", "UntrustedStyle"]);
            // Edit row r="5" cells and append a new row (should become r="6").
            wb.sheets[0].rows[2][0] = "Edited Row 5".to_owned();
            wb.sheets[0].rows[2][1] = "Edited B5".to_owned();
            wb.sheets[0].rows.push(vec!["Appended Row 6".to_owned()]);
        }

        let saved = reserialize_document_content_preserving_package(
            &src_zip,
            &doc,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let saved_arc = parse_zip_archive(&saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let out_xml =
            std::str::from_utf8(saved_arc.get("xl/worksheets/sheet1.xml").unwrap()).unwrap();

        assert!(
            out_xml.contains("<row r=\"5\" ht=\"30\" customHeight=\"1\">"),
            "sparse row r=\"5\" attributes must be preserved: {out_xml}"
        );
        assert!(
            out_xml.contains("<c r=\"A5\" s=\"7\" t=\"inlineStr\">"),
            "edited cell in sparse row r=\"5\" must keep r=\"A5\" and s=\"7\": {out_xml}"
        );
        assert!(
            out_xml.contains("<row r=\"6\"><c r=\"A6\""),
            "appended row beyond r=\"5\" must monotonically get r=\"6\": {out_xml}"
        );
        assert!(
            !out_xml.contains("injected="),
            "malicious non-numeric s attribute must NEVER inject XML attributes: {out_xml}"
        );

        // Ensure output XML parses cleanly with quick-xml.
        let mut reader = Reader::from_str(out_xml);
        let mut buf = Vec::new();
        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(err) => panic!("patched sparse xlsx XML is malformed: {err}: {out_xml}"),
            }
            buf.clear();
        }
    }

    #[test]
    fn pptx_self_closing_ap_preserves_subsequent_styled_paragraph() {
        let pres_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>"#;
        let pres_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
</Relationships>"#;
        let slide_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
<p:cSld><p:spTree><p:sp><p:txBody>
<a:p><a:r><a:rPr b="1"/><a:t>Old Title</a:t></a:r></a:p>
<a:p/>
<a:p><a:pPr algn="ctr"/><a:r><a:rPr i="1"/><a:t>Keep Styled Body</a:t></a:r></a:p>
</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let src_zip = build_deflate_zip_archive(&[
            ("ppt/presentation.xml", pres_xml),
            ("ppt/_rels/presentation.xml.rels", pres_rels),
            ("ppt/slides/slide1.xml", slide_xml),
        ])
        .unwrap();

        let (mut deck, _) = parse_and_canonicalize_with_limit(
            EditableDocumentFormat::Pptx,
            &src_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        if let EditableDocumentContent::Pptx(ref mut d) = deck {
            assert_eq!(d.slides[0].title, "Old Title");
            assert_eq!(d.slides[0].body, "\nKeep Styled Body");
            d.slides[0].title = "New Title".to_owned();
        }
        let saved = reserialize_document_content_preserving_package(
            &src_zip,
            &deck,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let saved_arc = parse_zip_archive(&saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let out_slide =
            std::str::from_utf8(saved_arc.get("ppt/slides/slide1.xml").unwrap()).unwrap();
        assert!(out_slide.contains("<a:p/>"));
        assert!(out_slide.contains("<a:pPr algn=\"ctr\"/>"));
        assert!(out_slide.contains("<a:rPr i=\"1\"/>"));
        assert!(out_slide.contains("New Title"));
    }

    #[test]
    fn docx_append_expands_self_closing_body_preserving_attributes() {
        let doc_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body w:attr="keep"/></w:document>"#;
        let src_zip = build_deflate_zip_archive(&[("word/document.xml", doc_xml)]).unwrap();

        let mut parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Docx,
            &src_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        if let EditableDocumentContent::Docx(ref mut d) = parsed {
            assert_eq!(d.paragraphs, Vec::<String>::new());
            d.paragraphs.push("FirstParaInEmptyBody".to_owned());
            d.paragraphs.push("SecondPara".to_owned());
        } else {
            panic!("expected Docx");
        }

        let saved = reserialize_document_content_preserving_package(
            &src_zip,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let saved_arc = parse_zip_archive(&saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let out_xml = std::str::from_utf8(saved_arc.get("word/document.xml").unwrap()).unwrap();
        assert!(
            out_xml.contains("<w:body w:attr=\"keep\"><w:p>"),
            "self-closing <w:body .../> must expand while preserving attributes: {out_xml}"
        );
        assert!(out_xml.contains("</w:body>"));

        let reparsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Docx,
            &saved,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(
            reparsed,
            EditableDocumentContent::Docx(DocxDocument {
                paragraphs: vec!["FirstParaInEmptyBody".to_owned(), "SecondPara".to_owned(),],
            })
        );
    }

    #[test]
    fn docx_append_ignores_sectpr_and_body_close_inside_xml_comments() {
        let doc_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>P1</w:t></w:r></w:p><!-- <w:sectPr/> </w:body> --></w:body ></w:document>"#;
        let src_zip = build_deflate_zip_archive(&[("word/document.xml", doc_xml)]).unwrap();

        let mut parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Docx,
            &src_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        if let EditableDocumentContent::Docx(ref mut d) = parsed {
            d.paragraphs.push("AppendedP2".to_owned());
        } else {
            panic!("expected Docx");
        }

        let saved = reserialize_document_content_preserving_package(
            &src_zip,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let reparsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Docx,
            &saved,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(
            reparsed,
            EditableDocumentContent::Docx(DocxDocument {
                paragraphs: vec!["P1".to_owned(), "AppendedP2".to_owned()],
            })
        );
    }

    #[test]
    fn docx_and_pptx_closing_tag_whitespace_preserves_ppr_and_rpr_formatting() {
        // 1. `.docx` with valid XML closing-tag whitespace `</w:p >`.
        let docx_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:rPr><w:b/></w:rPr><w:t>Old</w:t></w:r></w:p ></w:body></w:document>"#;
        let docx_zip = build_deflate_zip_archive(&[("word/document.xml", docx_xml)]).unwrap();
        let mut docx = parse_document_bytes_with_limit(
            EditableDocumentFormat::Docx,
            &docx_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        if let EditableDocumentContent::Docx(ref mut d) = docx {
            d.paragraphs[0] = "New".to_owned();
        }
        let saved_docx = reserialize_document_content_preserving_package(
            &docx_zip,
            &docx,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let saved_docx_arc =
            parse_zip_archive(&saved_docx, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let out_docx =
            std::str::from_utf8(saved_docx_arc.get("word/document.xml").unwrap()).unwrap();
        assert!(
            out_docx.contains("<w:pStyle w:val=\"Heading1\"/>"),
            "pPr must be preserved on </w:p >: {out_docx}"
        );
        assert!(
            out_docx.contains("<w:rPr><w:b/></w:rPr>"),
            "rPr must be preserved on </w:p >: {out_docx}"
        );
        assert!(out_docx.contains(">New</w:t>"));

        // 2. `.pptx` with valid XML closing-tag whitespace `</a:p >`.
        let pres_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>"#;
        let pres_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
</Relationships>"#;
        let slide_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
<p:cSld><p:spTree><p:sp><p:txBody>
<a:p><a:pPr algn="ctr"/><a:r><a:rPr b="1" sz="3200"/><a:t>OldTitle</a:t></a:r></a:p >
</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let pptx_zip = build_deflate_zip_archive(&[
            ("ppt/presentation.xml", pres_xml),
            ("ppt/_rels/presentation.xml.rels", pres_rels),
            ("ppt/slides/slide1.xml", slide_xml),
        ])
        .unwrap();
        let mut pptx = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &pptx_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        if let EditableDocumentContent::Pptx(ref mut d) = pptx {
            d.slides[0].title = "NewTitle".to_owned();
        }
        let saved_pptx = reserialize_document_content_preserving_package(
            &pptx_zip,
            &pptx,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let saved_pptx_arc =
            parse_zip_archive(&saved_pptx, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let out_slide =
            std::str::from_utf8(saved_pptx_arc.get("ppt/slides/slide1.xml").unwrap()).unwrap();
        assert!(
            out_slide.contains("<a:pPr algn=\"ctr\"/>"),
            "a:pPr must be preserved on </a:p >: {out_slide}"
        );
        assert!(
            out_slide.contains("<a:rPr b=\"1\" sz=\"3200\"/>"),
            "a:rPr must be preserved on </a:p >: {out_slide}"
        );
        assert!(out_slide.contains(">NewTitle</a:t>"));
    }

    #[test]
    fn signatureless_12_byte_data_descriptor_accepts_crc32_equal_to_dd_signature() {
        // Craft a genuine payload whose IEEE 802.3 CRC-32 equals `ZIP_DATA_DESCRIPTOR_SIG`
        // (`0x0807_4B50`) using the exact inverse of the reflected CRC-32 LFSR.
        let mut entry1_payload = b"veil-dd-crc-collision-test-".to_vec();
        let prefix_state = !crc32fast::hash(&entry1_payload);
        let mut target_state = !ZIP_DATA_DESCRIPTOR_SIG;
        for _ in 0..32 {
            if (target_state & 0x8000_0000) != 0 {
                target_state = ((target_state ^ 0xEDB8_8320) << 1) | 1;
            } else {
                target_state <<= 1;
            }
        }
        entry1_payload.extend_from_slice(&(prefix_state ^ target_state).to_le_bytes());
        assert_eq!(crc32fast::hash(&entry1_payload), ZIP_DATA_DESCRIPTOR_SIG);

        let entry2_payload = br#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>OK</w:t></w:r></w:p></w:body></w:document>"#;
        let entry2_crc = crc32fast::hash(entry2_payload);

        let mut out = Vec::new();
        // Entry 1: Store method with bit-3 12-byte signatureless Data Descriptor whose CRC == 0x08074B50.
        let n1 = b"word/media/bin.dat";
        let off1 = out.len();
        out.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&ZIP_FLAG_DATA_DESCRIPTOR.to_le_bytes());
        out.extend_from_slice(&ZIP_METHOD_STORE.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&u16::try_from(n1.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(n1);
        out.extend_from_slice(&entry1_payload);
        // 12-byte signatureless DD: [crc=0x08074B50, comp, uncomp]
        out.extend_from_slice(&ZIP_DATA_DESCRIPTOR_SIG.to_le_bytes());
        out.extend_from_slice(&u32::try_from(entry1_payload.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&u32::try_from(entry1_payload.len()).unwrap().to_le_bytes());

        // Entry 2 immediately follows so `data_end + 16 <= cd_offset` holds for Entry 1.
        let n2 = b"word/document.xml";
        let off2 = out.len();
        out.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&ZIP_METHOD_STORE.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&entry2_crc.to_le_bytes());
        out.extend_from_slice(&u32::try_from(entry2_payload.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&u32::try_from(entry2_payload.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&u16::try_from(n2.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(n2);
        out.extend_from_slice(entry2_payload);

        let cd_offset = out.len();
        for (name, crc, len, flags, off) in [
            (
                n1.as_slice(),
                ZIP_DATA_DESCRIPTOR_SIG,
                entry1_payload.len(),
                ZIP_FLAG_DATA_DESCRIPTOR,
                off1,
            ),
            (n2.as_slice(), entry2_crc, entry2_payload.len(), 0u16, off2),
        ] {
            out.extend_from_slice(&ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&ZIP_METHOD_STORE.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
            out.extend_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
            out.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&u32::try_from(off).unwrap().to_le_bytes());
            out.extend_from_slice(name);
        }
        let cd_size = out.len() - cd_offset;
        out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&u32::try_from(cd_size).unwrap().to_le_bytes());
        out.extend_from_slice(&u32::try_from(cd_offset).unwrap().to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());

        let parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Docx,
            &out,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("valid 12-byte signatureless DD with CRC == 0x08074B50 must parse cleanly");
        assert_eq!(
            parsed,
            EditableDocumentContent::Docx(DocxDocument {
                paragraphs: vec!["OK".to_owned()],
            })
        );
    }

    #[test]
    fn xlsx_max_row_number_edit_and_save_does_not_overflow_or_emit_row_zero() {
        let max_row = usize::MAX;
        let worksheet_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
               <sheetData>\
                 <row r=\"{max_row}\"><c r=\"A1\"><v>1</v></c></row>\
                 <row r=\"2\"><c r=\"A2\"><v>2</v></c></row>\
                 <row><c r=\"A3\"><v>3</v></c></row>\
               </sheetData>\
             </worksheet>"
        );
        let workbook_xml = br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
        let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
        let zip = build_zip_archive(&[
            ("xl/workbook.xml", workbook_xml),
            ("xl/_rels/workbook.xml.rels", rels_xml),
            ("xl/worksheets/sheet1.xml", worksheet_xml.as_bytes()),
        ])
        .unwrap();

        let mut parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("max-row xlsx must parse");
        let EditableDocumentContent::Xlsx(ref mut wb) = parsed else {
            panic!("expected xlsx");
        };
        wb.sheets[0].rows[0][0] = "Edited1".to_owned();
        wb.sheets[0].rows[1][0] = "Edited2".to_owned();
        wb.sheets[0].rows[2][0] = "Edited3".to_owned();
        wb.sheets[0].rows.push(vec!["Appended4".to_owned()]);

        let saved = reserialize_document_content_preserving_package(
            &zip,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("saving max-row xlsx must not overflow or fail");

        let saved_arc = parse_zip_archive(&saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let out_ws = std::str::from_utf8(saved_arc.get("xl/worksheets/sheet1.xml").unwrap())
            .expect("valid UTF-8 worksheet");
        assert!(
            !out_ws.contains("r=\"0\"") && !out_ws.contains("r=\"A0\""),
            "worksheet must never wrap to row 0: {out_ws}"
        );

        let reparsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &saved,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("round-trip reparsing must succeed");
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn xlsx_append_with_max_rid_part_num_and_sheet_id_avoids_overflow_and_collision() {
        let max_usize = usize::MAX;
        let max_u32 = u32::MAX;

        let sheet_part = format!("xl/worksheets/sheet{max_usize}.xml");
        let workbook_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
               <sheets><sheet name=\"MaxSheet\" sheetId=\"{max_u32}\" r:id=\"rId{max_usize}\"/></sheets>\
             </workbook>"
        );
        let rels_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
               <Relationship Id=\"rId{max_usize}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{max_usize}.xml\"/>\
             </Relationships>"
        );
        let ct_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
               <Override PartName=\"/{sheet_part}\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>\
             </Types>"
        );
        let worksheet_xml = br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Existing</t></is></c></row></sheetData></worksheet>"#;
        let xlsx_zip = build_zip_archive(&[
            ("[Content_Types].xml", ct_xml.as_bytes()),
            ("xl/workbook.xml", workbook_xml.as_bytes()),
            ("xl/_rels/workbook.xml.rels", rels_xml.as_bytes()),
            (&sheet_part, worksheet_xml),
        ])
        .unwrap();

        let mut parsed_xlsx = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &xlsx_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Xlsx(ref mut wb) = parsed_xlsx else {
            panic!("expected xlsx");
        };
        wb.sheets.push(XlsxSheet {
            name: "AddedSheet".to_owned(),
            rows: vec![vec!["Fresh".to_owned()]],
        });
        let saved_xlsx = reserialize_document_content_preserving_package(
            &xlsx_zip,
            &parsed_xlsx,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("appending xlsx sheet at max IDs must not overflow");
        let saved_xlsx_arc =
            parse_zip_archive(&saved_xlsx, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let saved_wb = std::str::from_utf8(saved_xlsx_arc.get("xl/workbook.xml").unwrap()).unwrap();
        let saved_rels =
            std::str::from_utf8(saved_xlsx_arc.get("xl/_rels/workbook.xml.rels").unwrap()).unwrap();
        assert!(
            saved_wb.contains("sheetId=\"1\"") && saved_wb.contains("r:id=\"rId1\""),
            "new sheet must receive valid unused non-zero IDs: {saved_wb}"
        );
        assert!(
            !saved_rels.contains("rId0")
                && saved_xlsx_arc.get("xl/worksheets/sheet1.xml").is_some(),
            "new worksheet part must use unused positive index: {saved_rels}"
        );
        let reparsed_xlsx = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &saved_xlsx,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(reparsed_xlsx, parsed_xlsx);
    }

    #[test]
    fn pptx_append_with_max_rid_part_num_and_slide_id_avoids_overflow_and_collision() {
        let max_usize = usize::MAX;
        let max_u32 = u32::MAX;

        let slide_part = format!("ppt/slides/slide{max_usize}.xml");
        let pres_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <p:presentation xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
               <p:sldIdLst><p:sldId id=\"{max_u32}\" r:id=\"rId{max_usize}\"/></p:sldIdLst>\
             </p:presentation>"
        );
        let pres_rels = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
               <Relationship Id=\"rId{max_usize}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide\" Target=\"slides/slide{max_usize}.xml\"/>\
             </Relationships>"
        );
        let pptx_ct = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
               <Override PartName=\"/{slide_part}\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.slide+xml\"/>\
             </Types>"
        );
        let slide1_xml = br#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>MaxSlide</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let pptx_zip = build_zip_archive(&[
            ("[Content_Types].xml", pptx_ct.as_bytes()),
            ("ppt/presentation.xml", pres_xml.as_bytes()),
            ("ppt/_rels/presentation.xml.rels", pres_rels.as_bytes()),
            (&slide_part, slide1_xml),
        ])
        .unwrap();

        let mut parsed_pptx = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &pptx_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Pptx(ref mut deck) = parsed_pptx else {
            panic!("expected pptx");
        };
        deck.slides.push(PptxSlide {
            title: "AddedSlide".to_owned(),
            body: "Line 1".to_owned(),
        });
        let saved_pptx = reserialize_document_content_preserving_package(
            &pptx_zip,
            &parsed_pptx,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("appending pptx slide at max IDs must not overflow");
        let saved_pptx_arc =
            parse_zip_archive(&saved_pptx, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let saved_pres =
            std::str::from_utf8(saved_pptx_arc.get("ppt/presentation.xml").unwrap()).unwrap();
        assert!(
            saved_pres.contains("id=\"256\"") && saved_pres.contains("r:id=\"rId1\""),
            "new slide must receive valid unused ID >= 256 and rId1: {saved_pres}"
        );
        assert!(
            saved_pptx_arc.get("ppt/slides/slide1.xml").is_some(),
            "new slide part must use unused positive index"
        );
        let reparsed_pptx = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &saved_pptx,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(reparsed_pptx, parsed_pptx);
    }

    #[test]
    fn pptx_append_handles_self_closing_whitespace_and_xml_comments() {
        // 1. PPTX with `<p:sldIdLst />` (whitespace before `/>`) must expand to exactly ONE `<p:sldIdLst>`.
        let empty_pres = br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst /></p:presentation>"#;
        let empty_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships" />"#;
        let empty_ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types" />"#;
        let empty_pptx = build_zip_archive(&[
            ("[Content_Types].xml", empty_ct),
            ("ppt/presentation.xml", empty_pres),
            ("ppt/_rels/presentation.xml.rels", empty_rels),
        ])
        .unwrap();
        let one_slide = PptxDocument {
            slides: vec![PptxSlide {
                title: "First".to_owned(),
                body: "Body".to_owned(),
            }],
        };
        let saved_empty_pptx = reserialize_document_content_preserving_package(
            &empty_pptx,
            &EditableDocumentContent::Pptx(one_slide.clone()),
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let saved_empty_arc =
            parse_zip_archive(&saved_empty_pptx, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let out_pres =
            std::str::from_utf8(saved_empty_arc.get("ppt/presentation.xml").unwrap()).unwrap();
        assert_eq!(
            find_non_overlapping_element_spans_bounded(out_pres, "p:sldIdLst", 1_024, "test")
                .unwrap()
                .len(),
            1,
            "must emit exactly one <p:sldIdLst> element: {out_pres}"
        );
        assert_eq!(
            parse_document_bytes_with_limit(
                EditableDocumentFormat::Pptx,
                &saved_empty_pptx,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap(),
            EditableDocumentContent::Pptx(one_slide)
        );

        // 2. PPTX with `<!-- </p:sldIdLst> -->` comment must preserve appended slide cleanly.
        let commented_pres = br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst><!-- </p:sldIdLst> --></p:presentation>"#;
        let commented_pres_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/></Relationships><!-- </Relationships> -->"#;
        let commented_ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/></Types><!-- </Types> -->"#;
        let slide1_xml = br#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide 1</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let commented_pptx = build_zip_archive(&[
            ("[Content_Types].xml", commented_ct),
            ("ppt/presentation.xml", commented_pres),
            ("ppt/_rels/presentation.xml.rels", commented_pres_rels),
            ("ppt/slides/slide1.xml", slide1_xml),
        ])
        .unwrap();
        let two_slides = PptxDocument {
            slides: vec![
                PptxSlide {
                    title: "Slide 1".to_owned(),
                    body: String::new(),
                },
                PptxSlide {
                    title: "Slide 2".to_owned(),
                    body: "Kept".to_owned(),
                },
            ],
        };
        let saved_commented_pptx = reserialize_document_content_preserving_package(
            &commented_pptx,
            &EditableDocumentContent::Pptx(two_slides.clone()),
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(
            parse_document_bytes_with_limit(
                EditableDocumentFormat::Pptx,
                &saved_commented_pptx,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap(),
            EditableDocumentContent::Pptx(two_slides)
        );
    }

    #[test]
    fn xlsx_append_handles_xml_comments_and_missing_sheet_data() {
        let commented_workbook = br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets><!-- </sheets> --></workbook>"#;
        let commented_wb_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships><!-- </Relationships> -->"#;
        let commented_worksheet = br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"></worksheet><!-- </worksheet> -->"#;
        let commented_xlsx_ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types><!-- </Types> -->"#;
        let commented_xlsx = build_zip_archive(&[
            ("[Content_Types].xml", commented_xlsx_ct),
            ("xl/workbook.xml", commented_workbook),
            ("xl/_rels/workbook.xml.rels", commented_wb_rels),
            ("xl/worksheets/sheet1.xml", commented_worksheet),
        ])
        .unwrap();
        let two_sheets = XlsxDocument {
            sheets: vec![
                XlsxSheet {
                    name: "Sheet1".to_owned(),
                    rows: vec![vec!["AddedToWs1".to_owned()]],
                },
                XlsxSheet {
                    name: "Sheet2".to_owned(),
                    rows: vec![vec!["KeptSheet2".to_owned()]],
                },
            ],
        };
        let saved_commented_xlsx = reserialize_document_content_preserving_package(
            &commented_xlsx,
            &EditableDocumentContent::Xlsx(two_sheets.clone()),
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(
            parse_document_bytes_with_limit(
                EditableDocumentFormat::Xlsx,
                &saved_commented_xlsx,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap(),
            EditableDocumentContent::Xlsx(two_sheets)
        );
    }

    #[test]
    fn parsed_zip_archive_enforces_case_insensitive_get_set_or_insert_and_remove() {
        let zip = build_zip_archive(&[
            ("XL/_RELS/WORKBOOK.XML.RELS", b"original-rels"),
            ("xl/workbook.xml", b"<workbook/>"),
        ])
        .unwrap();
        let mut archive = parse_zip_archive(&zip, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();

        assert!(archive.contains_key("xl/_rels/workbook.xml.rels"));
        assert!(archive.contains_key("XL/_RELS/WORKBOOK.XML.RELS"));
        assert_eq!(
            archive.get("xl/_rels/workbook.xml.rels"),
            Some(b"original-rels".as_slice())
        );

        archive.set_or_insert(
            "xl/_rels/workbook.xml.rels".to_owned(),
            ZIP_METHOD_STORE,
            Zeroizing::new(b"updated-rels".to_vec()),
        );
        assert_eq!(
            archive.entries.len(),
            2,
            "case-variant set_or_insert must update in place without adding a duplicate entry"
        );
        assert_eq!(
            archive.get("XL/_RELS/WORKBOOK.XML.RELS"),
            Some(b"updated-rels".as_slice())
        );

        let reserialized = archive.serialize().unwrap();
        let reparsed = parse_zip_archive(&reserialized, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES)
            .expect("reserialized archive must contain no case-insensitive duplicate entries");
        assert_eq!(reparsed.entries.len(), 2);
        assert_eq!(
            reparsed.get("xl/_rels/workbook.xml.rels"),
            Some(b"updated-rels".as_slice())
        );

        archive.remove("xl/_rels/workbook.xml.rels");
        assert!(!archive.contains_key("XL/_RELS/WORKBOOK.XML.RELS"));
        assert_eq!(archive.entries.len(), 1);
        assert!(archive.contains_key("XL/WORKBOOK.XML"));
    }

    #[test]
    fn xlsx_append_with_uppercase_workbook_rels_updates_in_place_without_duplicate_entries() {
        // Challenger-7 Probe 2e: uppercase `XL/_RELS/WORKBOOK.XML.RELS` + append Sheet 2.
        let ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>"#;
        let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
        let wb_xml = br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
        let wb_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
        let sheet1 = br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Existing1</t></is></c></row></sheetData></worksheet>"#;

        let zip = build_deflate_zip_archive(&[
            ("[Content_Types].xml", ct),
            ("_rels/.rels", root_rels),
            ("xl/workbook.xml", wb_xml),
            ("XL/_RELS/WORKBOOK.XML.RELS", wb_rels),
            ("xl/worksheets/sheet1.xml", sheet1),
        ])
        .unwrap();

        let mut parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Xlsx(ref mut wb) = parsed else {
            panic!("expected xlsx");
        };
        assert_eq!(wb.sheets.len(), 1);
        wb.sheets.push(XlsxSheet {
            name: "Sheet2".to_owned(),
            rows: vec![vec!["Appended2".to_owned()]],
        });

        let saved = reserialize_document_content_preserving_package(
            &zip,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let reparsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &saved,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect(
            "saved xlsx with uppercase workbook.xml.rels must re-open without duplicate entries",
        );
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn pptx_append_with_uppercase_presentation_rels_updates_in_place_without_duplicate_entries() {
        // Challenger-7 Probe 2f: uppercase `PPT/_RELS/PRESENTATION.XML.RELS` + append Slide 2.
        let ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/><Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/></Types>"#;
        let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#;
        let pres_xml = br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>"#;
        let pres_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/></Relationships>"#;
        let slide1 = br#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>SlideOne</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;

        let zip = build_deflate_zip_archive(&[
            ("[Content_Types].xml", ct),
            ("_rels/.rels", root_rels),
            ("ppt/presentation.xml", pres_xml),
            ("PPT/_RELS/PRESENTATION.XML.RELS", pres_rels),
            ("ppt/slides/slide1.xml", slide1),
        ])
        .unwrap();

        let mut parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Pptx(ref mut deck) = parsed else {
            panic!("expected pptx");
        };
        assert_eq!(deck.slides.len(), 1);
        deck.slides.push(PptxSlide {
            title: "SlideTwo".to_owned(),
            body: "Added".to_owned(),
        });

        let saved = reserialize_document_content_preserving_package(
            &zip,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let reparsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &saved,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect(
            "saved pptx with uppercase presentation.xml.rels must re-open without duplicate entries",
        );
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn pptx_append_with_uppercase_orphan_slide_rels_avoids_duplicate_entries() {
        // Challenger-7 Probe 2g: uppercase orphan `PPT/SLIDES/_RELS/SLIDE2.XML.RELS` both with
        // and without `ppt/slides/_rels/slide1.xml.rels` (`template_slide_rels` Some & None).
        let ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/><Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/></Types>"#;
        let pres_xml = br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>"#;
        let pres_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/></Relationships>"#;
        let slide1 = br#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Slide1</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let slide1_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/></Relationships>"#;
        let orphan_slide2_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/staleLayout.xml"/></Relationships>"#;

        for include_template_rels in [true, false] {
            let mut entries: Vec<(&str, &[u8])> = vec![
                ("[Content_Types].xml", ct),
                ("ppt/presentation.xml", pres_xml),
                ("ppt/_rels/presentation.xml.rels", pres_rels),
                ("ppt/slides/slide1.xml", slide1),
                ("PPT/SLIDES/_RELS/SLIDE2.XML.RELS", orphan_slide2_rels),
            ];
            if include_template_rels {
                entries.push(("ppt/slides/_rels/slide1.xml.rels", slide1_rels));
            }
            let zip = build_deflate_zip_archive(&entries).unwrap();

            let mut parsed = parse_document_bytes_with_limit(
                EditableDocumentFormat::Pptx,
                &zip,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            let EditableDocumentContent::Pptx(ref mut deck) = parsed else {
                panic!("expected pptx");
            };
            deck.slides.push(PptxSlide {
                title: "Slide2".to_owned(),
                body: "Fresh".to_owned(),
            });

            let saved = reserialize_document_content_preserving_package(
                &zip,
                &parsed,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            let saved_arc = parse_zip_archive(&saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES)
                .expect("saved pptx must contain no duplicate ZIP entries");
            assert!(
                saved_arc.contains_key("ppt/slides/slide3.xml"),
                "new slide must avoid colliding with orphan slide2.xml.rels (include_template_rels={include_template_rels})"
            );
            assert!(
                !saved_arc.contains_key("ppt/slides/slide2.xml"),
                "new slide must not inherit stale orphan slide2.xml.rels"
            );
            if include_template_rels {
                assert_eq!(
                    saved_arc.get("ppt/slides/_rels/slide3.xml.rels"),
                    Some(slide1_rels.as_slice())
                );
            }

            let reparsed = parse_document_bytes_with_limit(
                EditableDocumentFormat::Pptx,
                &saved,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .expect("re-opening saved pptx must succeed with 2 slides");
            assert_eq!(reparsed, parsed);
        }
    }

    #[test]
    fn pptx_append_with_self_closing_sld_id_lst_preserves_existing_fallback_slide() {
        // Challenger-7 Probe 3e: `<p:sldIdLst />` with existing fallback `ppt/slides/slide1.xml`.
        let pres_xml = br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst /></p:presentation>"#;
        let pres_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>"#;
        let ct = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#;
        let slide1 = br#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Fallback1</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let zip = build_zip_archive(&[
            ("[Content_Types].xml", ct),
            ("ppt/presentation.xml", pres_xml),
            ("ppt/_rels/presentation.xml.rels", pres_rels),
            ("ppt/slides/slide1.xml", slide1),
        ])
        .unwrap();

        let mut parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Pptx(ref mut deck) = parsed else {
            panic!("expected pptx");
        };
        assert_eq!(deck.slides.len(), 1);
        assert_eq!(deck.slides[0].title, "Fallback1");
        deck.slides.push(PptxSlide {
            title: "Appended2".to_owned(),
            body: "Body2".to_owned(),
        });

        let saved = reserialize_document_content_preserving_package(
            &zip,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let saved_arc = parse_zip_archive(&saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let saved_pres =
            std::str::from_utf8(saved_arc.get("ppt/presentation.xml").unwrap()).unwrap();
        assert_eq!(
            find_non_overlapping_element_spans_bounded(saved_pres, "p:sldIdLst", 1_024, "test")
                .unwrap()
                .len(),
            1
        );
        let reparsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &saved,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn pptx_append_preserves_multi_and_uppercase_fallback_slides_and_declares_xmlns_r() {
        let pres_no_xmlns_r = br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><!-- <p:sldIdLst/> --></p:presentation>"#;
        let pres_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>"#;
        let ct_with_upper = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/PPT/SLIDES/SLIDE2.XML" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/></Types>"#;
        let slide1 = br#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Fallback1</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let slide2 = br#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>FallbackUpper2</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let multi_zip = build_zip_archive(&[
            ("[Content_Types].xml", ct_with_upper),
            ("ppt/presentation.xml", pres_no_xmlns_r),
            ("ppt/_rels/presentation.xml.rels", pres_rels),
            ("ppt/slides/slide1.xml", slide1),
            ("PPT/SLIDES/SLIDE2.XML", slide2),
        ])
        .unwrap();

        let mut multi_parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &multi_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Pptx(ref mut multi_deck) = multi_parsed else {
            panic!("expected pptx");
        };
        assert_eq!(multi_deck.slides.len(), 2);
        assert_eq!(multi_deck.slides[0].title, "Fallback1");
        assert_eq!(multi_deck.slides[1].title, "FallbackUpper2");
        multi_deck.slides.push(PptxSlide {
            title: "Appended3".to_owned(),
            body: "Third".to_owned(),
        });

        let multi_saved = reserialize_document_content_preserving_package(
            &multi_zip,
            &multi_parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let multi_arc = parse_zip_archive(&multi_saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let multi_pres =
            std::str::from_utf8(multi_arc.get("ppt/presentation.xml").unwrap()).unwrap();
        assert!(
            multi_pres.contains(
                "xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\""
            ),
            "presentation.xml must declare xmlns:r when emitting r:id attributes: {multi_pres}"
        );
        let multi_ct = std::str::from_utf8(multi_arc.get("[Content_Types].xml").unwrap()).unwrap();
        assert_eq!(
            find_non_overlapping_element_spans_bounded(multi_ct, "Override", 1_024, "test")
                .unwrap()
                .len(),
            3,
            "Content_Types must have exactly 3 slide overrides without duplicating uppercase SLIDE2.XML: {multi_ct}"
        );
        let multi_reparsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &multi_saved,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(multi_reparsed, multi_parsed);
    }

    #[test]
    fn xlsx_append_preserves_existing_fallback_sheets_across_empty_and_missing_sheets_elements() {
        // Challenger-7 Probes 4c (`<sheets/>`), 4d (`<sheets />`), and 4e (`<!-- <sheets/> -->`).
        let workbook_variants: [(&str, &[u8]); 3] = [
            (
                "4c-self-closing",
                br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets/></workbook>"#,
            ),
            (
                "4d-self-closing-space",
                br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets /></workbook>"#,
            ),
            (
                "4e-comment-decoy-no-sheets",
                br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><!-- <sheets/> --></workbook>"#,
            ),
        ];
        let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>"#;
        let ct_xml = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types" />"#;
        let sheet1_xml = br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>ExistingSheet1</t></is></c></row></sheetData></worksheet>"#;

        for (label, wb_xml) in workbook_variants {
            let zip = build_zip_archive(&[
                ("[Content_Types].xml", ct_xml),
                ("xl/workbook.xml", wb_xml),
                ("xl/_rels/workbook.xml.rels", rels_xml),
                ("xl/worksheets/sheet1.xml", sheet1_xml),
            ])
            .unwrap();

            let mut parsed = parse_document_bytes_with_limit(
                EditableDocumentFormat::Xlsx,
                &zip,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            let EditableDocumentContent::Xlsx(ref mut wb) = parsed else {
                panic!("expected xlsx");
            };
            assert_eq!(wb.sheets.len(), 1, "{label}: expected 1 fallback sheet");
            assert_eq!(wb.sheets[0].rows, vec![vec!["ExistingSheet1".to_owned()]]);

            wb.sheets.push(XlsxSheet {
                name: "Sheet2".to_owned(),
                rows: vec![vec!["AppendedSheet2".to_owned()]],
            });

            let saved = reserialize_document_content_preserving_package(
                &zip,
                &parsed,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            let saved_arc = parse_zip_archive(&saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
            let out_wb = std::str::from_utf8(saved_arc.get("xl/workbook.xml").unwrap()).unwrap();
            assert_eq!(
                find_non_overlapping_element_spans_bounded(out_wb, "sheets", 1_024, "test")
                    .unwrap()
                    .len(),
                1,
                "{label}: workbook.xml must contain exactly one <sheets> element: {out_wb}"
            );
            assert!(
                out_wb.contains(
                    "xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\""
                ),
                "{label}: workbook.xml must declare xmlns:r: {out_wb}"
            );

            let reparsed = parse_document_bytes_with_limit(
                EditableDocumentFormat::Xlsx,
                &saved,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            assert_eq!(
                reparsed, parsed,
                "{label}: round-trip must preserve both Sheet1 and Sheet2 in order"
            );
        }
    }

    #[test]
    fn xlsx_append_preserves_multi_and_uppercase_fallback_sheets_without_duplicate_overrides() {
        let wb_no_r = br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets/></workbook>"#;
        let rels_xml = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>"#;
        let ct_with_upper = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/XL/WORKSHEETS/SHEET2.XML" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>"#;
        let sheet1_xml = br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>ExistingSheet1</t></is></c></row></sheetData></worksheet>"#;
        let sheet2_xml = br#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>UpperFallback2</t></is></c></row></sheetData></worksheet>"#;
        let multi_zip = build_zip_archive(&[
            ("[Content_Types].xml", ct_with_upper),
            ("xl/workbook.xml", wb_no_r),
            ("xl/_rels/workbook.xml.rels", rels_xml),
            ("xl/worksheets/sheet1.xml", sheet1_xml),
            ("XL/WORKSHEETS/SHEET2.XML", sheet2_xml),
        ])
        .unwrap();

        let mut multi_parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &multi_zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Xlsx(ref mut multi_wb) = multi_parsed else {
            panic!("expected xlsx");
        };
        assert_eq!(multi_wb.sheets.len(), 2);
        multi_wb.sheets.push(XlsxSheet {
            name: "Sheet & 3".to_owned(),
            rows: vec![vec!["Appended3".to_owned()]],
        });

        let multi_saved = reserialize_document_content_preserving_package(
            &multi_zip,
            &multi_parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let multi_arc = parse_zip_archive(&multi_saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let multi_wb_xml = std::str::from_utf8(multi_arc.get("xl/workbook.xml").unwrap()).unwrap();
        assert!(
            multi_wb_xml.contains(
                "xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\""
            ),
            "workbook.xml must declare xmlns:r: {multi_wb_xml}"
        );
        let multi_ct = std::str::from_utf8(multi_arc.get("[Content_Types].xml").unwrap()).unwrap();
        assert_eq!(
            find_non_overlapping_element_spans_bounded(multi_ct, "Override", 1_024, "test")
                .unwrap()
                .len(),
            3,
            "Content_Types must not duplicate uppercase SHEET2.XML override: {multi_ct}"
        );
        let multi_reparsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &multi_saved,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(multi_reparsed, multi_parsed);
    }

    fn assert_xml_namespaces_valid(xml: &str, context: &str) {
        use quick_xml::NsReader;
        use quick_xml::name::ResolveResult;

        let mut reader = NsReader::from_str(xml);
        let mut buf = Vec::new();
        loop {
            match reader.read_resolved_event_into(&mut buf) {
                Ok((ns_res, Event::Start(e) | Event::Empty(e))) => {
                    assert!(
                        !matches!(ns_res, ResolveResult::Unknown(_)),
                        "{context}: unbound element namespace prefix in `{xml}`"
                    );
                    for attr in e.attributes() {
                        let attr = attr.unwrap_or_else(|err| {
                            panic!("{context}: malformed attribute ({err}) in `{xml}`")
                        });
                        let (attr_ns, _) = reader.resolver().resolve_attribute(attr.key);
                        assert!(
                            !matches!(attr_ns, ResolveResult::Unknown(_)),
                            "{context}: unbound attribute namespace prefix `{}` in `{xml}`",
                            attr.key.as_ref()
                        );
                    }
                }
                Ok((_, Event::Eof)) => break,
                Ok(_) => {}
                Err(err) => panic!("{context}: invalid XML ({err}) in `{xml}`"),
            }
            buf.clear();
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pptx_uppercase_content_types_override_removed_on_slide_delete_both_paths() {
        // Challenger-9 Probe 2b: uppercase `[CONTENT_TYPES].XML` with `PartName="/PPT/SLIDES/SLIDE2.XML"`
        // and lowercase rels `Target="slides/slide2.xml"` must remove the `<Override>` cleanly
        // on both trailing-slide truncation and explicit `DeletePptxSlide` hint deletion.
        let ct_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Override PartName="/PPT/PRESENTATION.XML" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/PPT/SLIDES/SLIDE1.XML" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
  <Override PartName="/PPT/SLIDES/SLIDE2.XML" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
</Types>"#;
        let pres_xml = br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst></p:presentation>"#;
        let pres_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide2.xml"/></Relationships>"#;
        let slide1 = build_fresh_slide_xml(&PptxSlide {
            title: "S1".to_owned(),
            body: "B1".to_owned(),
        });
        let slide2 = build_fresh_slide_xml(&PptxSlide {
            title: "S2".to_owned(),
            body: "B2".to_owned(),
        });
        let slide_rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>"#;

        let zip = build_deflate_zip_archive(&[
            ("[CONTENT_TYPES].XML", ct_xml),
            ("PPT/PRESENTATION.XML", pres_xml),
            ("PPT/_RELS/PRESENTATION.XML.RELS", pres_rels),
            ("PPT/SLIDES/SLIDE1.XML", slide1.as_bytes()),
            ("PPT/SLIDES/SLIDE2.XML", slide2.as_bytes()),
            ("PPT/SLIDES/_RELS/SLIDE1.XML.RELS", slide_rels),
            ("PPT/SLIDES/_RELS/SLIDE2.XML.RELS", slide_rels),
        ])
        .unwrap();

        // Step 1: edit Slide 1 + append Slide 3.
        let mut parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Pptx(ref mut deck) = parsed else {
            panic!("expected pptx");
        };
        deck.slides[0].title = "S1 Edited".to_owned();
        deck.slides.push(PptxSlide {
            title: "S3".to_owned(),
            body: "B3".to_owned(),
        });
        let with_3 = reserialize_document_content_preserving_package(
            &zip,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();

        // Step 2a: truncate Slides 2 & 3 (trailing deletion path).
        let mut truncated = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &with_3,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Pptx(ref mut deck_trunc) = truncated else {
            panic!("expected pptx");
        };
        deck_trunc.slides.truncate(1);
        let saved_trunc = reserialize_document_content_preserving_package(
            &with_3,
            &truncated,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let arc_trunc = parse_zip_archive(&saved_trunc, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        assert!(!arc_trunc.contains_key("ppt/slides/slide2.xml"));
        assert!(!arc_trunc.contains_key("ppt/slides/slide3.xml"));
        let ct_trunc = std::str::from_utf8(arc_trunc.get("[Content_Types].xml").unwrap()).unwrap();
        assert_xml_namespaces_valid(ct_trunc, "2b-trunc ct");
        assert!(
            !content_types_has_override(ct_trunc, "/ppt/slides/slide2.xml"),
            "dangling uppercase SLIDE2.XML override remained after truncation: {ct_trunc}"
        );
        assert!(
            !content_types_has_override(ct_trunc, "/ppt/slides/slide3.xml"),
            "dangling slide3.xml override remained after truncation: {ct_trunc}"
        );
        assert!(content_types_has_override(
            ct_trunc,
            "/ppt/slides/slide1.xml"
        ));

        // Step 2b: explicit `DeletePptxSlide(1)` hint path on the original 2-slide uppercase deck.
        let mut hinted = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &zip,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Pptx(ref mut deck_hint) = hinted else {
            panic!("expected pptx");
        };
        deck_hint.slides.remove(1);
        let saved_hint = reserialize_document_content_preserving_package(
            &zip,
            &hinted,
            Some(OoxmlPatchHint::DeletePptxSlide(1)),
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let arc_hint = parse_zip_archive(&saved_hint, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        assert!(!arc_hint.contains_key("ppt/slides/slide2.xml"));
        let ct_hint = std::str::from_utf8(arc_hint.get("[Content_Types].xml").unwrap()).unwrap();
        assert_xml_namespaces_valid(ct_hint, "2b-hint ct");
        assert!(
            !content_types_has_override(ct_hint, "/ppt/slides/slide2.xml"),
            "dangling uppercase SLIDE2.XML override remained after DeletePptxSlide hint: {ct_hint}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn xlsx_prefixed_workbook_rels_and_content_types_roundtrip_without_silent_loss() {
        // Challenger-9 Probes 3e, 3e2, 3f, 3i + self-closing `<x:workbook/>` + `<x:worksheet>`.
        let sheet1_prefixed = br#"<?xml version="1.0" encoding="UTF-8"?><x:worksheet xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><x:sheetData><x:row r="1"><x:c r="A1" t="inlineStr"><x:is><x:t>ExistingVal</x:t></x:is></x:c></x:row></x:sheetData></x:worksheet>"#;
        let rels_empty = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>"#;
        let ct_empty = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#;

        // Probes 3e (`<x:workbook><x:sheets/>`), 3e2 (`<x:workbook><sheets/>` no xmlns:r),
        // and self-closing `<x:workbook xmlns:x="..."/>`.
        let fallback_cases: [(&str, &[u8]); 3] = [
            (
                "3e-x-workbook-x-sheets",
                br#"<?xml version="1.0" encoding="UTF-8"?><x:workbook xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><x:sheets/></x:workbook>"#,
            ),
            (
                "3e2-x-workbook-unprefixed-sheets",
                br#"<?xml version="1.0" encoding="UTF-8"?><x:workbook xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets/></x:workbook>"#,
            ),
            (
                "3e3-self-closing-x-workbook",
                br#"<?xml version="1.0" encoding="UTF-8"?><x:workbook xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>"#,
            ),
        ];

        for (label, wb_xml) in fallback_cases {
            let zip = build_deflate_zip_archive(&[
                ("[Content_Types].xml", ct_empty),
                ("xl/workbook.xml", wb_xml),
                ("xl/_rels/workbook.xml.rels", rels_empty),
                ("xl/worksheets/sheet1.xml", sheet1_prefixed),
            ])
            .unwrap();
            let mut parsed = parse_document_bytes_with_limit(
                EditableDocumentFormat::Xlsx,
                &zip,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            let EditableDocumentContent::Xlsx(ref mut wb) = parsed else {
                panic!("expected xlsx");
            };
            assert_eq!(wb.sheets.len(), 1, "{label}");
            assert_eq!(wb.sheets[0].rows, vec![vec!["ExistingVal".to_owned()]]);
            wb.sheets[0].rows[0][0] = "EditedVal".to_owned();
            wb.sheets.push(XlsxSheet {
                name: "AddedSheet".to_owned(),
                rows: vec![vec!["AddedVal".to_owned()]],
            });

            let saved = reserialize_document_content_preserving_package(
                &zip,
                &parsed,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            let arc = parse_zip_archive(&saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
            let out_wb = std::str::from_utf8(arc.get("xl/workbook.xml").unwrap()).unwrap();
            assert_xml_namespaces_valid(out_wb, label);
            let out_ws1 =
                std::str::from_utf8(arc.get("xl/worksheets/sheet1.xml").unwrap()).unwrap();
            assert_xml_namespaces_valid(out_ws1, label);

            let reparsed = parse_document_bytes_with_limit(
                EditableDocumentFormat::Xlsx,
                &saved,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            assert_eq!(reparsed, parsed, "{label}: round-trip mismatch");
        }

        // Probe 3f (registered `<x:sheet>`) + Probe 3i (`<rel:Relationships>` & `<ct:Types>`).
        let wb_3f = br#"<?xml version="1.0" encoding="UTF-8"?><x:workbook xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><x:sheets><x:sheet name="Budget" sheetId="1" r:id="rId1"/></x:sheets></x:workbook>"#;
        let rels_3i = br#"<?xml version="1.0" encoding="UTF-8"?><rel:Relationships xmlns:rel="http://schemas.openxmlformats.org/package/2006/relationships"><rel:Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></rel:Relationships>"#;
        let ct_3i = br#"<?xml version="1.0" encoding="UTF-8"?><ct:Types xmlns:ct="http://schemas.openxmlformats.org/package/2006/content-types"><ct:Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></ct:Types>"#;

        let zip_3fi = build_deflate_zip_archive(&[
            ("[Content_Types].xml", ct_3i),
            ("xl/workbook.xml", wb_3f),
            ("xl/_rels/workbook.xml.rels", rels_3i),
            ("xl/worksheets/sheet1.xml", sheet1_prefixed),
        ])
        .unwrap();

        let mut parsed_3fi = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &zip_3fi,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Xlsx(ref mut wb_3fi) = parsed_3fi else {
            panic!("expected xlsx");
        };
        assert_eq!(wb_3fi.sheets.len(), 1);
        assert_eq!(wb_3fi.sheets[0].name, "Budget");
        wb_3fi.sheets.push(XlsxSheet {
            name: "Forecast".to_owned(),
            rows: vec![vec!["ForecastVal".to_owned()]],
        });

        let saved_3fi = reserialize_document_content_preserving_package(
            &zip_3fi,
            &parsed_3fi,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let arc_3fi = parse_zip_archive(&saved_3fi, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let out_wb = std::str::from_utf8(arc_3fi.get("xl/workbook.xml").unwrap()).unwrap();
        let out_rels =
            std::str::from_utf8(arc_3fi.get("xl/_rels/workbook.xml.rels").unwrap()).unwrap();
        let out_ct = std::str::from_utf8(arc_3fi.get("[Content_Types].xml").unwrap()).unwrap();
        assert_xml_namespaces_valid(out_wb, "3fi workbook");
        assert_xml_namespaces_valid(out_rels, "3fi rels");
        assert_xml_namespaces_valid(out_ct, "3fi ct");
        assert!(out_wb.contains("<x:sheet name=\"Forecast\""), "{out_wb}");
        assert!(out_rels.contains("<rel:Relationship "), "{out_rels}");
        assert!(out_ct.contains("<ct:Override "), "{out_ct}");

        let reparsed_3fi = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &saved_3fi,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(reparsed_3fi, parsed_3fi);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pptx_default_namespace_presentation_append_and_delete_roundtrip() {
        // Challenger-9 Probes 3g (append) and 3g2 (delete) on valid default-namespace
        // `<presentation><sldIdLst><sldId/></sldIdLst></presentation>` plus missing `<sldIdLst>`.
        let pres_3g = br#"<?xml version="1.0" encoding="UTF-8"?><presentation xmlns="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sldIdLst><sldId id="256" r:id="rId1"/></sldIdLst></presentation>"#;
        let rels_1 = br#"<?xml version="1.0" encoding="UTF-8"?><rel:Relationships xmlns:rel="http://schemas.openxmlformats.org/package/2006/relationships"><rel:Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/></rel:Relationships>"#;
        let ct_1 = br#"<?xml version="1.0" encoding="UTF-8"?><ct:Types xmlns:ct="http://schemas.openxmlformats.org/package/2006/content-types"><ct:Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/></ct:Types>"#;
        let slide1 = build_fresh_slide_xml(&PptxSlide {
            title: "First".to_owned(),
            body: "Body 1".to_owned(),
        });

        let zip_3g = build_deflate_zip_archive(&[
            ("[Content_Types].xml", ct_1),
            ("ppt/presentation.xml", pres_3g),
            ("ppt/_rels/presentation.xml.rels", rels_1),
            ("ppt/slides/slide1.xml", slide1.as_bytes()),
        ])
        .unwrap();

        let mut parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &zip_3g,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Pptx(ref mut deck) = parsed else {
            panic!("expected pptx");
        };
        assert_eq!(deck.slides.len(), 1);
        deck.slides.push(PptxSlide {
            title: "Second".to_owned(),
            body: "Body 2".to_owned(),
        });

        // Probe 3g: append Slide 2.
        let saved_2 = reserialize_document_content_preserving_package(
            &zip_3g,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let arc_2 = parse_zip_archive(&saved_2, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let out_pres = std::str::from_utf8(arc_2.get("ppt/presentation.xml").unwrap()).unwrap();
        let out_rels =
            std::str::from_utf8(arc_2.get("ppt/_rels/presentation.xml.rels").unwrap()).unwrap();
        let out_ct = std::str::from_utf8(arc_2.get("[Content_Types].xml").unwrap()).unwrap();
        assert_xml_namespaces_valid(out_pres, "3g pres");
        assert_xml_namespaces_valid(out_rels, "3g rels");
        assert_xml_namespaces_valid(out_ct, "3g ct");
        assert!(out_pres.contains("<sldId id=\"257\""), "{out_pres}");
        let reparsed_2 = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &saved_2,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(reparsed_2, parsed);

        // Probe 3g2: delete Slide 2 via truncation and via `DeletePptxSlide(1)` hint.
        for hint in [None, Some(OoxmlPatchHint::DeletePptxSlide(1))] {
            let mut shrunk = reparsed_2.clone();
            let EditableDocumentContent::Pptx(ref mut deck_shrunk) = shrunk else {
                panic!("expected pptx");
            };
            deck_shrunk.slides.truncate(1);
            let saved_1 = reserialize_document_content_preserving_package(
                &saved_2,
                &shrunk,
                hint,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            let arc_1 = parse_zip_archive(&saved_1, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
            let pres_after =
                std::str::from_utf8(arc_1.get("ppt/presentation.xml").unwrap()).unwrap();
            let rels_after =
                std::str::from_utf8(arc_1.get("ppt/_rels/presentation.xml.rels").unwrap()).unwrap();
            let ct_after = std::str::from_utf8(arc_1.get("[Content_Types].xml").unwrap()).unwrap();
            assert_xml_namespaces_valid(pres_after, "3g2 pres");
            assert_xml_namespaces_valid(rels_after, "3g2 rels");
            assert_xml_namespaces_valid(ct_after, "3g2 ct");
            assert_eq!(
                find_non_overlapping_element_spans_by_local_name_bounded(
                    pres_after, "sldId", 1_024, "test",
                )
                .unwrap()
                .len(),
                1,
                "dangling <sldId> remained (hint={hint:?}): {pres_after}"
            );
            assert_eq!(
                find_non_overlapping_element_spans_by_local_name_bounded(
                    rels_after,
                    "Relationship",
                    1_024,
                    "test",
                )
                .unwrap()
                .len(),
                1,
                "dangling <rel:Relationship> remained (hint={hint:?}): {rels_after}"
            );
            assert!(
                !content_types_has_override(ct_after, "/ppt/slides/slide2.xml"),
                "dangling <ct:Override> remained (hint={hint:?}): {ct_after}"
            );
            let reparsed_1 = parse_document_bytes_with_limit(
                EditableDocumentFormat::Pptx,
                &saved_1,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            assert_eq!(reparsed_1, shrunk);
        }

        // Also verify default-namespace `<presentation xmlns="..."/>` (missing `<sldIdLst>` & `xmlns:r`).
        let pres_empty = br#"<?xml version="1.0" encoding="UTF-8"?><presentation xmlns="http://schemas.openxmlformats.org/presentationml/2006/main"/>"#;
        let zip_empty = build_deflate_zip_archive(&[
            ("ppt/presentation.xml", pres_empty),
            ("ppt/slides/slide1.xml", slide1.as_bytes()),
        ])
        .unwrap();
        let saved_empty = reserialize_document_content_preserving_package(
            &zip_empty,
            &parsed,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let arc_empty = parse_zip_archive(&saved_empty, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let out_empty_pres =
            std::str::from_utf8(arc_empty.get("ppt/presentation.xml").unwrap()).unwrap();
        assert_xml_namespaces_valid(out_empty_pres, "default-ns self-closing presentation");
        assert!(out_empty_pres.contains("<sldIdLst><sldId "));
        let reparsed_empty = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &saved_empty,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(reparsed_empty, parsed);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ooxml_append_fails_closed_when_required_container_is_missing_and_preserves_default_ns_docx()
    {
        let sheet1 = build_fresh_worksheet_xml(&[vec!["V1".to_owned()]]);
        let two_sheets = EditableDocumentContent::Xlsx(XlsxDocument {
            sheets: vec![
                XlsxSheet {
                    name: "Sheet1".to_owned(),
                    rows: vec![vec!["V1".to_owned()]],
                },
                XlsxSheet {
                    name: "Sheet2".to_owned(),
                    rows: vec![vec!["V2".to_owned()]],
                },
            ],
        });

        // Missing `<workbook>` container in `xl/workbook.xml`.
        let bad_wb_zip = build_zip_archive(&[
            ("xl/workbook.xml", b"<broken/>"),
            ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
        ])
        .unwrap();
        assert!(matches!(
            reserialize_document_content_preserving_package(
                &bad_wb_zip,
                &two_sheets,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        // Missing `<Relationships>` container in `xl/_rels/workbook.xml.rels`.
        let valid_wb = br#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets/></workbook>"#;
        let bad_rels_zip = build_zip_archive(&[
            ("xl/workbook.xml", valid_wb),
            ("xl/_rels/workbook.xml.rels", b"<broken/>"),
            ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
        ])
        .unwrap();
        assert!(matches!(
            reserialize_document_content_preserving_package(
                &bad_rels_zip,
                &two_sheets,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        // Missing `<Types>` container in `[Content_Types].xml`.
        let bad_ct_zip = build_zip_archive(&[
            ("[Content_Types].xml", b"<broken/>"),
            ("xl/workbook.xml", valid_wb),
            ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
        ])
        .unwrap();
        assert!(matches!(
            reserialize_document_content_preserving_package(
                &bad_ct_zip,
                &two_sheets,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        // Missing `<presentation>` container in `.pptx`.
        let slide1 = build_fresh_slide_xml(&PptxSlide {
            title: "T1".to_owned(),
            body: "B1".to_owned(),
        });
        let two_slides = EditableDocumentContent::Pptx(PptxDocument {
            slides: vec![
                PptxSlide {
                    title: "T1".to_owned(),
                    body: "B1".to_owned(),
                },
                PptxSlide {
                    title: "T2".to_owned(),
                    body: "B2".to_owned(),
                },
            ],
        });
        let bad_pres_zip = build_zip_archive(&[
            ("ppt/presentation.xml", b"<broken/>"),
            ("ppt/slides/slide1.xml", slide1.as_bytes()),
        ])
        .unwrap();
        assert!(matches!(
            reserialize_document_content_preserving_package(
                &bad_pres_zip,
                &two_slides,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        // Missing `<body>` container in `.docx` on paragraph append.
        let bad_docx_zip = build_zip_archive(&[("word/document.xml", b"<broken/>")]).unwrap();
        let docx_two = EditableDocumentContent::Docx(DocxDocument {
            paragraphs: vec!["First".to_owned(), "Second".to_owned()],
        });
        assert!(matches!(
            reserialize_document_content_preserving_package(
                &bad_docx_zip,
                &docx_two,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        // Default-namespace `.docx` (`<document xmlns="..."><body><p><r><t>...</t></r></p></body></document>`).
        let default_ns_docx = br#"<?xml version="1.0" encoding="UTF-8"?><document xmlns="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><body><p><r><t>First</t></r></p></body></document>"#;
        let docx_zip = build_zip_archive(&[("word/document.xml", default_ns_docx)]).unwrap();
        let saved_docx = reserialize_document_content_preserving_package(
            &docx_zip,
            &docx_two,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let docx_arc = parse_zip_archive(&saved_docx, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let out_doc_xml = std::str::from_utf8(docx_arc.get("word/document.xml").unwrap()).unwrap();
        assert_xml_namespaces_valid(out_doc_xml, "default-ns docx");
        let reparsed_docx = parse_document_bytes_with_limit(
            EditableDocumentFormat::Docx,
            &saved_docx,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(reparsed_docx, docx_two);
    }

    #[test]
    fn parsed_zip_archive_serialize_rejects_exceeding_max_zip_entries() {
        let mut archive = ParsedZipArchive {
            entries: Vec::with_capacity(MAX_ZIP_ENTRIES + 1),
            index: BTreeMap::new(),
        };
        for idx in 0..=MAX_ZIP_ENTRIES {
            archive.set_or_insert(
                format!("part_{idx}.xml"),
                ZIP_METHOD_STORE,
                Zeroizing::new(b"<a/>".to_vec()),
            );
        }
        assert!(matches!(
            archive.serialize(),
            Err(DesktopError::SecurityPolicyViolation(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pptx_non_r_relationship_prefixes_order_append_and_delete_roundtrip() {
        // Challenger-11 Probe 7a: reversed slide ordering with `xmlns:rel` (`rel:id="rId1"` ->
        // `slide2.xml`, `rel:id="rId2"` -> `slide1.xml`) — numeric unprefixed `id="256"` must
        // never shadow `rel:id`, and deleting Slide 2 must remove its `<p:sldId>`, `<Relationship>`,
        // and `<Override>` cleanly.
        let pres_7a = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:rel="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" rel:id="rId1"/><p:sldId id="257" rel:id="rId2"/></p:sldIdLst></p:presentation>"#;
        let rels_7a = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide2.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/></Relationships>"#;
        let ct_7a = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/><Override PartName="/ppt/slides/slide2.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/></Types>"#;
        let slide1_xml = build_fresh_slide_xml(&PptxSlide {
            title: "PhysicalOne".to_owned(),
            body: "Second logical slide".to_owned(),
        });
        let slide2_xml = build_fresh_slide_xml(&PptxSlide {
            title: "PhysicalTwo".to_owned(),
            body: "First logical slide".to_owned(),
        });

        let zip_7a = build_deflate_zip_archive(&[
            ("[Content_Types].xml", ct_7a),
            ("ppt/presentation.xml", pres_7a),
            ("ppt/_rels/presentation.xml.rels", rels_7a),
            ("ppt/slides/slide1.xml", slide1_xml.as_bytes()),
            ("ppt/slides/slide2.xml", slide2_xml.as_bytes()),
        ])
        .unwrap();

        let parsed_7a = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &zip_7a,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Pptx(ref deck_7a) = parsed_7a else {
            panic!("expected pptx");
        };
        assert_eq!(deck_7a.slides.len(), 2);
        assert_eq!(deck_7a.slides[0].title, "PhysicalTwo");
        assert_eq!(deck_7a.slides[1].title, "PhysicalOne");

        // Delete logical Slide 2 (`rId2` -> `slide1.xml`) via both truncation and explicit hint.
        for hint in [None, Some(OoxmlPatchHint::DeletePptxSlide(1))] {
            let shrunk = EditableDocumentContent::Pptx(PptxDocument {
                slides: vec![deck_7a.slides[0].clone()],
            });
            let saved_del = reserialize_document_content_preserving_package(
                &zip_7a,
                &shrunk,
                hint,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            let arc_del = parse_zip_archive(&saved_del, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
            let out_pres =
                std::str::from_utf8(arc_del.get("ppt/presentation.xml").unwrap()).unwrap();
            let out_rels =
                std::str::from_utf8(arc_del.get("ppt/_rels/presentation.xml.rels").unwrap())
                    .unwrap();
            let out_ct = std::str::from_utf8(arc_del.get("[Content_Types].xml").unwrap()).unwrap();
            assert_xml_namespaces_valid(out_pres, "7a delete pres");
            assert_xml_namespaces_valid(out_rels, "7a delete rels");
            assert_xml_namespaces_valid(out_ct, "7a delete ct");
            assert_eq!(
                find_non_overlapping_element_spans_by_local_name_bounded(
                    out_pres, "sldId", 1_024, "test",
                )
                .unwrap()
                .len(),
                1,
                "expected single <p:sldId> after delete (hint={hint:?}): {out_pres}"
            );
            assert!(
                !out_pres.contains("rId2"),
                "dangling rel:id=\"rId2\" remained (hint={hint:?}): {out_pres}"
            );
            assert_eq!(
                find_non_overlapping_element_spans_by_local_name_bounded(
                    out_rels,
                    "Relationship",
                    1_024,
                    "test",
                )
                .unwrap()
                .len(),
                1,
                "dangling <Relationship> remained (hint={hint:?}): {out_rels}"
            );
            assert!(
                !content_types_has_override(out_ct, "/ppt/slides/slide1.xml"),
                "dangling <Override> remained (hint={hint:?}): {out_ct}"
            );
            let reparsed_del = parse_document_bytes_with_limit(
                EditableDocumentFormat::Pptx,
                &saved_del,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            assert_eq!(reparsed_del, shrunk);
        }

        // Challenger-11 Probe 7a2: JAXB/ElementTree-style `<ns0:presentation>` + `ns1:id="rId1"`
        // + append Slide 2 -> must produce exactly 2 `<ns0:sldId>` entries (no duplicate Slide 1)
        // and valid namespaces, and deleting Slide 1 (`ns1:id="rId1"`) must cleanly remove it.
        let pres_7a2 = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><ns0:presentation xmlns:ns0="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:ns1="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><ns0:sldIdLst><ns0:sldId id="256" ns1:id="rId1"/></ns0:sldIdLst></ns0:presentation>"#;
        let rels_7a2 = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/></Relationships>"#;
        let ct_7a2 = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/></Types>"#;

        let zip_7a2 = build_deflate_zip_archive(&[
            ("[Content_Types].xml", ct_7a2),
            ("ppt/presentation.xml", pres_7a2),
            ("ppt/_rels/presentation.xml.rels", rels_7a2),
            ("ppt/slides/slide1.xml", slide1_xml.as_bytes()),
        ])
        .unwrap();

        let mut parsed_7a2 = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &zip_7a2,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let EditableDocumentContent::Pptx(ref mut deck_7a2) = parsed_7a2 else {
            panic!("expected pptx");
        };
        assert_eq!(deck_7a2.slides.len(), 1);
        deck_7a2.slides.push(PptxSlide {
            title: "AppendedSlide".to_owned(),
            body: "AppendedBody".to_owned(),
        });

        let saved_7a2 = reserialize_document_content_preserving_package(
            &zip_7a2,
            &parsed_7a2,
            None,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let arc_7a2 = parse_zip_archive(&saved_7a2, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let out_pres_7a2 =
            std::str::from_utf8(arc_7a2.get("ppt/presentation.xml").unwrap()).unwrap();
        let out_rels_7a2 =
            std::str::from_utf8(arc_7a2.get("ppt/_rels/presentation.xml.rels").unwrap()).unwrap();
        let out_ct_7a2 = std::str::from_utf8(arc_7a2.get("[Content_Types].xml").unwrap()).unwrap();
        assert_xml_namespaces_valid(out_pres_7a2, "7a2 append pres");
        assert_xml_namespaces_valid(out_rels_7a2, "7a2 append rels");
        assert_xml_namespaces_valid(out_ct_7a2, "7a2 append ct");
        assert_eq!(
            find_non_overlapping_element_spans_by_local_name_bounded(
                out_pres_7a2,
                "sldId",
                1_024,
                "test",
            )
            .unwrap()
            .len(),
            2,
            "duplicate <ns0:sldId> emitted on append: {out_pres_7a2}"
        );
        let reparsed_7a2 = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &saved_7a2,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(reparsed_7a2, parsed_7a2);

        // Now delete Slide 1 (`ns1:id="rId1"`) using `DeletePptxSlide(0)` and verify only Slide 2 remains.
        let only_second = EditableDocumentContent::Pptx(PptxDocument {
            slides: vec![PptxSlide {
                title: "AppendedSlide".to_owned(),
                body: "AppendedBody".to_owned(),
            }],
        });
        let saved_del_first = reserialize_document_content_preserving_package(
            &saved_7a2,
            &only_second,
            Some(OoxmlPatchHint::DeletePptxSlide(0)),
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        let arc_del_first =
            parse_zip_archive(&saved_del_first, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
        let pres_del_first =
            std::str::from_utf8(arc_del_first.get("ppt/presentation.xml").unwrap()).unwrap();
        assert_xml_namespaces_valid(pres_del_first, "7a2 delete first pres");
        assert_eq!(
            find_non_overlapping_element_spans_by_local_name_bounded(
                pres_del_first,
                "sldId",
                1_024,
                "test",
            )
            .unwrap()
            .len(),
            1,
            "ns1:id slide was not deleted: {pres_del_first}"
        );
        assert!(!pres_del_first.contains("ns1:id=\"rId1\""));
        let reparsed_del_first = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &saved_del_first,
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .unwrap();
        assert_eq!(reparsed_del_first, only_second);
    }

    #[test]
    fn xlsx_preserves_sheetdata_local_xmlns_attributes_on_edit_and_self_closing_expand() {
        // Challenger-11 Probe 7c: `<x:sheetData xmlns:x="...">` inside default-ns `<worksheet>`.
        let wb_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="LocalNs" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
        let rels_xml = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;

        let cases: &[(&str, &[u8])] = &[
            (
                "open-tag local xmlns:x",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><x:sheetData xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><x:row r="1"><x:c r="A1" t="inlineStr"><x:is><x:t>Before</x:t></x:is></x:c></x:row></x:sheetData></worksheet>"#,
            ),
            (
                "self-closing local xmlns:x",
                br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><x:sheetData xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main" /></worksheet>"#,
            ),
        ];

        for &(label, ws_bytes) in cases {
            let zip = build_deflate_zip_archive(&[
                ("xl/workbook.xml", wb_xml),
                ("xl/_rels/workbook.xml.rels", rels_xml),
                ("xl/worksheets/sheet1.xml", ws_bytes),
            ])
            .unwrap();
            let edited = EditableDocumentContent::Xlsx(XlsxDocument {
                sheets: vec![XlsxSheet {
                    name: "LocalNs".to_owned(),
                    rows: vec![vec!["After".to_owned()]],
                }],
            });
            let saved = reserialize_document_content_preserving_package(
                &zip,
                &edited,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            let arc = parse_zip_archive(&saved, DEFAULT_MAX_EDITOR_DOCUMENT_BYTES).unwrap();
            let out_ws = std::str::from_utf8(arc.get("xl/worksheets/sheet1.xml").unwrap()).unwrap();
            assert_xml_namespaces_valid(out_ws, label);
            assert!(
                out_ws.contains(
                    "<x:sheetData xmlns:x=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">"
                ),
                "{label}: local xmlns:x was stripped: {out_ws}"
            );
            let reparsed = parse_document_bytes_with_limit(
                EditableDocumentFormat::Xlsx,
                &saved,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            )
            .unwrap();
            assert_eq!(reparsed, edited, "{label}: round-trip mismatch");
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ooxml_patch_fails_closed_on_existing_non_utf8_rels_and_content_types() {
        // Challenger-11 Probe 7d: existing corrupt non-UTF-8 `*.xml.rels` or `[Content_Types].xml`
        // must fail closed with `DesktopError::InvalidInput` rather than being overwritten or skipped.
        let non_utf8: &[u8] = &[0xFF, 0xFE, 0xFD];
        let valid_wb = br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets/></workbook>"#;
        let sheet1 = build_fresh_worksheet_xml(&[vec!["V1".to_owned()]]);
        let two_sheets = EditableDocumentContent::Xlsx(XlsxDocument {
            sheets: vec![
                XlsxSheet {
                    name: "Sheet1".to_owned(),
                    rows: vec![vec!["V1".to_owned()]],
                },
                XlsxSheet {
                    name: "Sheet2".to_owned(),
                    rows: vec![vec!["V2".to_owned()]],
                },
            ],
        });

        // `.xlsx` append with non-UTF-8 `xl/_rels/workbook.xml.rels`.
        let xlsx_bad_rels = build_zip_archive(&[
            ("xl/workbook.xml", valid_wb),
            ("xl/_rels/workbook.xml.rels", non_utf8),
            ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
        ])
        .unwrap();
        assert!(matches!(
            reserialize_document_content_preserving_package(
                &xlsx_bad_rels,
                &two_sheets,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        // `.xlsx` append with non-UTF-8 `[Content_Types].xml`.
        let xlsx_bad_ct = build_zip_archive(&[
            ("[Content_Types].xml", non_utf8),
            ("xl/workbook.xml", valid_wb),
            ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
        ])
        .unwrap();
        assert!(matches!(
            reserialize_document_content_preserving_package(
                &xlsx_bad_ct,
                &two_sheets,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        // `.pptx` append & delete with non-UTF-8 `ppt/_rels/presentation.xml.rels` or `[Content_Types].xml`.
        let valid_pres = br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:sldIdLst/></p:presentation>"#;
        let slide1 = build_fresh_slide_xml(&PptxSlide {
            title: "S1".to_owned(),
            body: "B1".to_owned(),
        });
        let slide2 = build_fresh_slide_xml(&PptxSlide {
            title: "S2".to_owned(),
            body: "B2".to_owned(),
        });
        let two_slides = EditableDocumentContent::Pptx(PptxDocument {
            slides: vec![
                PptxSlide {
                    title: "S1".to_owned(),
                    body: "B1".to_owned(),
                },
                PptxSlide {
                    title: "S2".to_owned(),
                    body: "B2".to_owned(),
                },
            ],
        });
        let one_slide = EditableDocumentContent::Pptx(PptxDocument {
            slides: vec![PptxSlide {
                title: "S1".to_owned(),
                body: "B1".to_owned(),
            }],
        });

        let pptx_bad_rels = build_zip_archive(&[
            ("ppt/presentation.xml", valid_pres),
            ("ppt/_rels/presentation.xml.rels", non_utf8),
            ("ppt/slides/slide1.xml", slide1.as_bytes()),
        ])
        .unwrap();
        assert!(matches!(
            reserialize_document_content_preserving_package(
                &pptx_bad_rels,
                &two_slides,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        let pptx_bad_ct = build_zip_archive(&[
            ("[Content_Types].xml", non_utf8),
            ("ppt/presentation.xml", valid_pres),
            ("ppt/slides/slide1.xml", slide1.as_bytes()),
        ])
        .unwrap();
        assert!(matches!(
            reserialize_document_content_preserving_package(
                &pptx_bad_ct,
                &two_slides,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        // `.pptx` delete (both truncation and `DeletePptxSlide` hint) with non-UTF-8 `.rels` / `[Content_Types].xml`.
        for entries in [
            vec![
                ("ppt/presentation.xml", valid_pres.as_slice()),
                ("ppt/_rels/presentation.xml.rels", non_utf8),
                ("ppt/slides/slide1.xml", slide1.as_bytes()),
                ("ppt/slides/slide2.xml", slide2.as_bytes()),
            ],
            vec![
                ("[Content_Types].xml", non_utf8),
                ("ppt/presentation.xml", valid_pres.as_slice()),
                ("ppt/slides/slide1.xml", slide1.as_bytes()),
                ("ppt/slides/slide2.xml", slide2.as_bytes()),
            ],
        ] {
            let pptx_del_bad = build_zip_archive(&entries).unwrap();
            for hint in [None, Some(OoxmlPatchHint::DeletePptxSlide(1))] {
                assert!(matches!(
                    reserialize_document_content_preserving_package(
                        &pptx_del_bad,
                        &one_slide,
                        hint,
                        DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
                    ),
                    Err(DesktopError::InvalidInput(_))
                ));
            }
        }
    }

    #[test]
    fn docx_append_fails_closed_when_body_is_missing_even_with_top_level_sectpr() {
        // Challenger-11 Probe 7g: `<w:document><w:sectPr/></w:document>` without `<body>`
        // must fail closed rather than splicing `<w:p>` outside `<body>`.
        let doc_without_body = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:sectPr/></w:document>"#;
        let zip = build_zip_archive(&[("word/document.xml", doc_without_body)]).unwrap();
        let updated = EditableDocumentContent::Docx(DocxDocument {
            paragraphs: vec!["Orphan".to_owned()],
        });
        assert!(matches!(
            reserialize_document_content_preserving_package(
                &zip,
                &updated,
                None,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            ),
            Err(DesktopError::InvalidInput(_))
        ));

        // Optional polish check: `split_qualified_xml_name` rejects delimiter punctuation in prefix.
        assert_eq!(split_qualified_xml_name("a\"b:sheets"), None);
        assert_eq!(split_qualified_xml_name("a'b:sheets"), None);
        assert_eq!(split_qualified_xml_name("a<b:sheets"), None);
        assert_eq!(split_qualified_xml_name("a>b:sheets"), None);
        assert_eq!(split_qualified_xml_name("a=b:sheets"), None);
        assert_eq!(split_qualified_xml_name("a&b:sheets"), None);
        assert_eq!(split_qualified_xml_name("a/b:sheets"), None);
        assert_eq!(split_qualified_xml_name("a b:sheets"), None);
        assert_eq!(
            split_qualified_xml_name("ns0:sheets"),
            Some(("ns0:", "sheets"))
        );
    }

    #[test]
    fn editable_markdown_rejects_binary_magic_headers() {
        for payload in [
            b"%PDF-1.4\n1 0 obj <<>> endobj\n".as_slice(),
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".as_slice(),
            b"\xff\xd8\xff\xe0fake-jpeg".as_slice(),
            b"RIFF1234WEBPVP8 fake-webp".as_slice(),
        ] {
            let res = parse_document_bytes_with_limit(
                EditableDocumentFormat::Markdown,
                payload,
                DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
            );
            assert!(
                matches!(res, Err(DesktopError::InvalidInput(_))),
                "expected binary magic payload to be rejected for Editable Markdown, got {res:?}"
            );
        }

        let valid = parse_document_bytes_with_limit(
            EditableDocumentFormat::Markdown,
            b"# Valid Markdown\n",
            DEFAULT_MAX_EDITOR_DOCUMENT_BYTES,
        )
        .expect("valid markdown passes");
        assert!(matches!(
            valid,
            EditableDocumentContent::Markdown { ref text } if text == "# Valid Markdown\n"
        ));
    }

    #[test]
    fn xlsx_shared_string_expansion_bomb_fails_closed_within_limit() {
        use std::fmt::Write as _;

        // Construct a small Stored `.xlsx` (~12 KiB) containing ONE 8 KiB shared string
        // referenced 200 times across two worksheets (~1.6 MiB expanded) and verify
        // parsing fails closed immediately when `max_document_bytes` is 64 KiB.
        let payload_chunk = "A".repeat(8 * 1024);
        let shared_strings_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="1" uniqueCount="1"><si><t>{payload_chunk}</t></si></sst>"#
        );
        let workbook_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/><sheet name="Sheet2" sheetId="2" r:id="rId2"/></sheets></workbook>"#;
        let rels_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/></Relationships>"#;

        let mut sheet1_rows = String::new();
        for r in 1..=5 {
            let _ = write!(
                sheet1_rows,
                r#"<row r="{r}"><c r="A{r}" t="s"><v>0</v></c></row>"#
            );
        }
        let sheet1_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{sheet1_rows}</sheetData></worksheet>"#
        );

        let mut sheet2_rows = String::new();
        for r in 1..=195 {
            let _ = write!(
                sheet2_rows,
                r#"<row r="{r}"><c r="A{r}" t="s"><v>0</v></c></row>"#
            );
        }
        let sheet2_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{sheet2_rows}</sheetData></worksheet>"#
        );

        let zip = build_zip_archive(&[
            ("xl/workbook.xml", workbook_xml.as_bytes()),
            ("xl/_rels/workbook.xml.rels", rels_xml.as_bytes()),
            ("xl/sharedStrings.xml", shared_strings_xml.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet1_xml.as_bytes()),
            ("xl/worksheets/sheet2.xml", sheet2_xml.as_bytes()),
        ])
        .unwrap();

        let max_doc_bytes = 64 * 1024;
        assert!(
            zip.len() < max_doc_bytes,
            "compressed/stored bomb fixture ({} bytes) must fit cleanly under max_document_bytes ({max_doc_bytes})",
            zip.len()
        );

        // Multi-sheet bomb (5 * 8 KiB = 40 KiB in Sheet1 + 195 * 8 KiB in Sheet2) MUST fail closed
        // on Sheet2 once cumulative expanded bytes exceed 64 KiB.
        let err =
            parse_document_bytes_with_limit(EditableDocumentFormat::Xlsx, &zip, max_doc_bytes)
                .expect_err(
                    "shared-string expansion bomb exceeding max_document_bytes must fail closed",
                );
        assert!(
            matches!(
                err,
                DesktopError::SecurityPolicyViolation(ref msg)
                    if msg.contains("expanded cell text")
            ),
            "expected SecurityPolicyViolation for expanded cell text, got: {err:?}"
        );

        // Verify a workbook within `max_document_bytes` (only Sheet1: 5 * 8 KiB = 40 KiB <= 64 KiB) succeeds.
        let single_wb_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
        let small_zip = build_zip_archive(&[
            ("xl/workbook.xml", single_wb_xml.as_bytes()),
            ("xl/_rels/workbook.xml.rels", rels_xml.as_bytes()),
            ("xl/sharedStrings.xml", shared_strings_xml.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet1_xml.as_bytes()),
        ])
        .unwrap();
        let ok = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &small_zip,
            max_doc_bytes,
        )
        .expect("bounded workbook under max_document_bytes must parse cleanly");
        assert!(matches!(
            ok,
            EditableDocumentContent::Xlsx(ref doc) if doc.sheets.len() == 1 && doc.sheets[0].rows.len() == 5
        ));
    }

    #[test]
    fn docx_rejects_excessive_paragraph_count_and_run_count_and_text_bytes() {
        let many_paras = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{}</w:body></w:document>"#,
            "<w:p/>".repeat(MAX_DOCX_PARAGRAPHS + 1)
        );
        let zip_paras = build_zip_archive(&[("word/document.xml", many_paras.as_bytes())]).unwrap();
        let err = parse_document_bytes_with_limit(
            EditableDocumentFormat::Docx,
            &zip_paras,
            32 * 1024 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(err, DesktopError::SecurityPolicyViolation(ref m) if m.contains("paragraph count"))
        );

        let many_runs = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p>{}</w:p></w:body></w:document>"#,
            "<w:r><w:t>a</w:t></w:r>".repeat(MAX_DOCX_TOTAL_RUNS + 1)
        );
        let zip_runs = build_zip_archive(&[("word/document.xml", many_runs.as_bytes())]).unwrap();
        let err_runs = parse_document_bytes_with_limit(
            EditableDocumentFormat::Docx,
            &zip_runs,
            32 * 1024 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(err_runs, DesktopError::SecurityPolicyViolation(ref m) if m.contains("text run count"))
        );

        // Custom small text budget rejects decoded text exceeding max_total_bytes.
        let xml_small = r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>0123456789</w:t></w:r></w:p></w:body></w:document>"#;
        let err_text = parse_docx_xml_bounded(xml_small, 5).unwrap_err();
        assert!(
            matches!(err_text, DesktopError::SecurityPolicyViolation(ref m) if m.contains("decoded text"))
        );
    }

    #[test]
    fn xlsx_rejects_duplicate_worksheet_parts_excessive_sheets_rows_and_shared_strings() {
        // 1. Duplicate worksheet part reference via different r:id / casing.
        let dup_wb = r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/><sheet name="S2" sheetId="2" r:id="rId2"/></sheets></workbook>"#;
        let dup_rels = r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/Sheet1.xml"/></Relationships>"#;
        let empty_sheet = r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData></worksheet>"#;
        let zip_dup = build_zip_archive(&[
            ("xl/workbook.xml", dup_wb.as_bytes()),
            ("xl/_rels/workbook.xml.rels", dup_rels.as_bytes()),
            ("xl/worksheets/sheet1.xml", empty_sheet.as_bytes()),
        ])
        .unwrap();
        let err_dup = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &zip_dup,
            32 * 1024 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(err_dup, DesktopError::SecurityPolicyViolation(ref m) if m.contains("duplicate worksheet part"))
        );

        // 2. Multi-sheet empty structural row bomb: 6 sheets * 9,000 empty <row/> = 54,000 > MAX_XLSX_TOTAL_ROWS (50,000), 0 cells!
        let rows_9k = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{}</sheetData></worksheet>"#,
            "<row/>".repeat(9_000)
        );
        let mut sheets_xml = String::new();
        let mut rels_xml = String::new();
        let mut owned_sheets = Vec::new();
        for i in 1..=6 {
            let _ = write!(
                sheets_xml,
                r#"<sheet name="S{i}" sheetId="{i}" r:id="rId{i}"/>"#
            );
            let _ = write!(
                rels_xml,
                r#"<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i}.xml"/>"#
            );
            owned_sheets.push((format!("xl/worksheets/sheet{i}.xml"), rows_9k.as_bytes()));
        }
        let wb_6 = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>{sheets_xml}</sheets></workbook>"#
        );
        let rels_6 = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{rels_xml}</Relationships>"#
        );
        let mut entries: Vec<(&str, &[u8])> = vec![
            ("xl/workbook.xml", wb_6.as_bytes()),
            ("xl/_rels/workbook.xml.rels", rels_6.as_bytes()),
        ];
        for (p, data) in &owned_sheets {
            entries.push((p.as_str(), *data));
        }
        let zip_rows = build_zip_archive(&entries).unwrap();
        let err_rows = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &zip_rows,
            32 * 1024 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(err_rows, DesktopError::SecurityPolicyViolation(ref m) if m.contains("cumulative row count"))
        );

        // 3. sharedStrings.xml exceeding MAX_XLSX_SHARED_STRINGS fails closed.
        let ss_overflow = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><sst>{}</sst>"#,
            "<si/>".repeat(MAX_XLSX_SHARED_STRINGS + 1)
        );
        let err_ss = parse_xlsx_shared_strings_bounded(&ss_overflow, 32 * 1024 * 1024).unwrap_err();
        assert!(
            matches!(err_ss, DesktopError::SecurityPolicyViolation(ref m) if m.contains("sharedStrings"))
        );
    }

    #[test]
    fn pptx_rejects_duplicate_slide_part_refs_excessive_slides_and_paragraph_budget() {
        let dup_pres = r#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst></p:presentation>"#;
        let dup_rels = r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/Slide1.xml"/></Relationships>"#;
        let slide1 = r#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Hello</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let zip_dup = build_zip_archive(&[
            ("ppt/presentation.xml", dup_pres.as_bytes()),
            ("ppt/_rels/presentation.xml.rels", dup_rels.as_bytes()),
            ("ppt/slides/slide1.xml", slide1.as_bytes()),
        ])
        .unwrap();
        let err_dup = parse_document_bytes_with_limit(
            EditableDocumentFormat::Pptx,
            &zip_dup,
            32 * 1024 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(err_dup, DesktopError::SecurityPolicyViolation(ref m) if m.contains("duplicate slide part"))
        );

        // Excessive paragraphs in a single slide rejected.
        let many_ap = format!(
            "<p:sld><p:cSld><p:spTree><p:sp><p:txBody>{}</p:txBody></p:sp></p:spTree></p:cSld></p:sld>",
            "<a:p/>".repeat(MAX_PPTX_TOTAL_PARAGRAPHS + 1)
        );
        let mut p_cnt = 0;
        let mut t_bytes = 0;
        let err_ap = parse_single_pptx_slide_xml_bounded(
            &many_ap,
            &mut p_cnt,
            &mut t_bytes,
            32 * 1024 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(err_ap, DesktopError::SecurityPolicyViolation(ref m) if m.contains("paragraph count"))
        );
    }

    #[test]
    fn unescape_xml_handles_malformed_ampersands_in_linear_time() {
        assert_eq!(
            unescape_xml("&amp;&lt;&gt;&quot;&apos;&#65;&#x42;&#x1F600;"),
            "&<>\"'AB😀"
        );
        assert_eq!(unescape_xml("&unknown;&&amp;"), "&unknown;&&");

        let amps = "&".repeat(100_000);
        let start = std::time::Instant::now();
        let out = unescape_xml(&amps);
        let elapsed = start.elapsed();
        assert_eq!(out.len(), 100_000);
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "linear unescape_xml took too long: {elapsed:?}"
        );

        let trailing_semi = format!("{};", "&".repeat(50_000));
        assert_eq!(unescape_xml(&trailing_semi), trailing_semi);
    }

    #[test]
    fn bounded_span_scanners_and_patchers_reject_overflow_and_duplicate_parts_early() {
        // 1. Bounded span scanner rejects immediately on element (max + 1) without scanning huge suffix.
        let xml_p = format!("<root>{}</root>", "<w:p/>".repeat(50_000));
        let err_span =
            find_non_overlapping_element_spans_bounded(&xml_p, "w:p", 16, "test elements")
                .unwrap_err();
        assert!(matches!(
            err_span,
            DesktopError::SecurityPolicyViolation(ref m) if m.contains("test elements")
        ));

        let xml_c = format!("<row>{}</row>", "<c/>".repeat(50_000));
        let err_local = find_non_overlapping_element_spans_by_local_name_bounded(
            &xml_c,
            "c",
            MAX_XLSX_COLS,
            "row cells",
        )
        .unwrap_err();
        assert!(matches!(
            err_local,
            DesktopError::SecurityPolicyViolation(ref m) if m.contains("row cells")
        ));

        // 2. patch_xlsx_package rejects case-insensitive duplicate worksheet part references.
        let dup_wb = r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/><sheet name="S2" sheetId="2" r:id="rId2"/></sheets></workbook>"#;
        let dup_wb_rels = r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/Sheet1.xml"/></Relationships>"#;
        let sheet1 = r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>ok</t></is></c></row></sheetData></worksheet>"#;
        let dup_xlsx_bytes = build_zip_archive(&[
            ("xl/workbook.xml", dup_wb.as_bytes()),
            ("xl/_rels/workbook.xml.rels", dup_wb_rels.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
        ])
        .unwrap();
        let edited_wb = EditableDocumentContent::Xlsx(XlsxDocument {
            sheets: vec![XlsxSheet {
                name: "S1".to_owned(),
                rows: vec![vec!["edited".to_owned()]],
            }],
        });
        let err_patch_xlsx = reserialize_document_content_preserving_package(
            &dup_xlsx_bytes,
            &edited_wb,
            None,
            32 * 1024 * 1024,
        )
        .unwrap_err();
        assert!(matches!(
            err_patch_xlsx,
            DesktopError::SecurityPolicyViolation(ref m) if m.contains("duplicate worksheet part")
        ));

        // 3. patch_pptx_package rejects case-insensitive duplicate slide part references.
        let dup_pres = r#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/><p:sldId id="257" r:id="rId2"/></p:sldIdLst></p:presentation>"#;
        let dup_pres_rels = r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/Slide1.xml"/></Relationships>"#;
        let slide1 = r#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Hello</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        let dup_pptx_bytes = build_zip_archive(&[
            ("ppt/presentation.xml", dup_pres.as_bytes()),
            ("ppt/_rels/presentation.xml.rels", dup_pres_rels.as_bytes()),
            ("ppt/slides/slide1.xml", slide1.as_bytes()),
        ])
        .unwrap();
        let edited_deck = EditableDocumentContent::Pptx(PptxDocument {
            slides: vec![PptxSlide {
                title: "Edited".to_owned(),
                body: String::new(),
            }],
        });
        let err_patch_pptx = reserialize_document_content_preserving_package(
            &dup_pptx_bytes,
            &edited_deck,
            None,
            32 * 1024 * 1024,
        )
        .unwrap_err();
        assert!(matches!(
            err_patch_pptx,
            DesktopError::SecurityPolicyViolation(ref m) if m.contains("duplicate slide part")
        ));
    }

    #[test]
    fn xlsx_inlinestr_text_run_overflow_and_v_first_match_are_bounded() {
        let wb_xml = r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
        let wb_rels = r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;

        // 1. Single inlineStr cell packed with > MAX_XLSX_CELL_TEXT_ELEMENTS empty `<t/>`
        //    elements MUST fail closed immediately rather than allocating unbounded spans
        //    and returning `Ok("")`.
        let inline_bomb_sheet = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is>{}</is></c></row></sheetData></worksheet>"#,
            "<t/>".repeat(MAX_XLSX_CELL_TEXT_ELEMENTS + 10_000)
        );
        let inline_bomb_xlsx = build_zip_archive(&[
            ("xl/workbook.xml", wb_xml.as_bytes()),
            ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
            ("xl/worksheets/sheet1.xml", inline_bomb_sheet.as_bytes()),
        ])
        .unwrap();

        let start = std::time::Instant::now();
        let err_parse = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &inline_bomb_xlsx,
            32 * 1024 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(
                err_parse,
                DesktopError::SecurityPolicyViolation(ref m) if m.contains("inlineStr text run count")
            ),
            "expected SecurityPolicyViolation for inlineStr <t/> overflow, got: {err_parse:?}"
        );
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "inlineStr <t/> overflow rejection took too long: {:?}",
            start.elapsed()
        );

        // Patching path must enforce the exact same fail-closed bound.
        let edited_wb = EditableDocumentContent::Xlsx(XlsxDocument {
            sheets: vec![XlsxSheet {
                name: "S1".to_owned(),
                rows: vec![vec!["edited".to_owned()]],
            }],
        });
        let err_patch = reserialize_document_content_preserving_package(
            &inline_bomb_xlsx,
            &edited_wb,
            None,
            32 * 1024 * 1024,
        )
        .unwrap_err();
        assert!(matches!(
            err_patch,
            DesktopError::SecurityPolicyViolation(ref m) if m.contains("inlineStr text run count")
        ));

        // 2. Numeric and shared-string (`t="s"`) cells containing hundreds of thousands of
        //    `<v/>` elements use zero-Vec first-match short-circuiting cleanly.
        let shared_strings = r#"<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>hello</t></si></sst>"#;
        let many_v_empty = "<v/>".repeat(200_000);
        let v_sheet = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1">{many_v_empty}</c><c r="B1" t="s">{many_v_empty}</c></row><row r="2"><c r="A2"><v>42</v>{many_v_empty}</c><c r="B2" t="s"><v>0</v>{many_v_empty}</c></row></sheetData></worksheet>"#
        );
        let v_xlsx = build_zip_archive(&[
            ("xl/workbook.xml", wb_xml.as_bytes()),
            ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
            ("xl/sharedStrings.xml", shared_strings.as_bytes()),
            ("xl/worksheets/sheet1.xml", v_sheet.as_bytes()),
        ])
        .unwrap();

        let v_start = std::time::Instant::now();
        let parsed = parse_document_bytes_with_limit(
            EditableDocumentFormat::Xlsx,
            &v_xlsx,
            32 * 1024 * 1024,
        )
        .unwrap();
        assert!(
            v_start.elapsed() < std::time::Duration::from_secs(2),
            "XLSX <v/> first-match scan took too long: {:?}",
            v_start.elapsed()
        );
        match &parsed {
            EditableDocumentContent::Xlsx(wb) => {
                assert_eq!(wb.sheets.len(), 1);
                assert_eq!(
                    wb.sheets[0].rows,
                    vec![
                        vec![String::new(), String::new()],
                        vec!["42".to_owned(), "hello".to_owned()],
                    ]
                );
            }
            other => panic!("expected Xlsx, got {other:?}"),
        }
    }

    #[test]
    fn docx_body_prefix_short_circuits_and_paragraph_text_runs_fail_closed() {
        // 1. `docx_wordml_prefix` uses zero-Vec first-match so a document packed with
        //    hundreds of thousands of `<body/>` elements before the real body short-circuits
        //    immediately on the first match without allocating any span Vec.
        let many_bodies = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">{}<w:body><w:p><w:r><w:t>ok</w:t></w:r></w:p></w:body></w:document>"#,
            "<body/>".repeat(200_000)
        );
        let prefix_start = std::time::Instant::now();
        assert_eq!(docx_wordml_prefix(&many_bodies), "");
        assert!(
            prefix_start.elapsed() < std::time::Duration::from_secs(1),
            "docx_wordml_prefix took too long on repeated <body/>: {:?}",
            prefix_start.elapsed()
        );

        let many_w_bodies = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">{}</w:document>"#,
            "<w:body/>".repeat(200_000)
        );
        assert_eq!(docx_wordml_prefix(&many_w_bodies), "w:");

        // 2. Single `<w:p>` containing > MAX_DOCX_TOTAL_RUNS empty `<w:t/>` elements fails
        //    closed immediately in both parse (`parse_docx_xml_bounded`) and patch
        //    (`extract_docx_paragraph_text` / `reserialize_document_content_preserving_package`).
        let many_t = "<w:t/>".repeat(MAX_DOCX_TOTAL_RUNS + 10_000);
        let bomb_doc_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r>{many_t}</w:r></w:p></w:body></w:document>"#
        );

        let parse_start = std::time::Instant::now();
        let err_parse = parse_docx_xml_bounded(&bomb_doc_xml, 32 * 1024 * 1024).unwrap_err();
        assert!(
            matches!(
                err_parse,
                DesktopError::SecurityPolicyViolation(ref m) if m.contains("text run count")
            ),
            "expected SecurityPolicyViolation for DOCX <w:t/> overflow, got: {err_parse:?}"
        );
        assert!(
            parse_start.elapsed() < std::time::Duration::from_secs(2),
            "DOCX <w:t/> parse rejection took too long: {:?}",
            parse_start.elapsed()
        );

        let mut total_runs = 0usize;
        let err_extract = extract_docx_paragraph_text(&many_t, "w:", &mut total_runs).unwrap_err();
        assert!(matches!(
            err_extract,
            DesktopError::SecurityPolicyViolation(ref m) if m.contains("text run count")
        ));

        let bomb_docx =
            build_zip_archive(&[("word/document.xml", bomb_doc_xml.as_bytes())]).unwrap();
        let edited_doc = EditableDocumentContent::Docx(DocxDocument {
            paragraphs: vec!["updated".to_owned()],
        });
        let err_patch = reserialize_document_content_preserving_package(
            &bomb_docx,
            &edited_doc,
            None,
            32 * 1024 * 1024,
        )
        .unwrap_err();
        assert!(matches!(
            err_patch,
            DesktopError::SecurityPolicyViolation(ref m) if m.contains("text run count")
        ));
    }
}
