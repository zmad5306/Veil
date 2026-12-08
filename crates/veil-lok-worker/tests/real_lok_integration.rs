//! Real `LibreOfficeKit` end-to-end integration tests against the actual
//! `veil-lok-worker` binary spawned through `veil-sandbox::OsPipeSandboxExecutor`.
//!
//! - When `VEIL_LOK_PROGRAM_PATH` is set (e.g. `/usr/lib/libreoffice/program`),
//!   executes the full real-LOK suite across real Deflate (method 8) `.docx`,
//!   `.xlsx`, and `.pptx` fixtures.
//! - When `VEIL_LOK_REQUIRE_REAL=1` is set (in Linux CI and local verification),
//!   fails HARD if `VEIL_LOK_PROGRAM_PATH` is missing or invalid (zero vacuous passes).
//! - When neither env var is set (e.g. `cargo test --workspace` on macOS/Windows
//!   without `LibreOffice` installed), skips cleanly.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use veil_crypto::PurgeRegistry;
use veil_lok_worker::{
    LokCallbackEvent, LokDocumentFormat, LokDocumentType, LokError, LokKeyEventType,
    LokWorkerClient, RenderTileParams, VEIL_LOK_PROGRAM_PATH_ENV, lok_default_sandbox_policy,
    validate_libreoffice_program_dir, validate_ooxml_archive,
};
use veil_sandbox::{OsPipeSandboxExecutor, SandboxExecutor, SandboxProcess, SandboxSpawnSpec};

const REQUIRE_REAL_ENV: &str = "VEIL_LOK_REQUIRE_REAL";

fn resolve_real_lok_program_dir() -> Option<PathBuf> {
    let require_real =
        std::env::var(REQUIRE_REAL_ENV).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    match std::env::var_os(VEIL_LOK_PROGRAM_PATH_ENV) {
        Some(val) if !val.is_empty() => {
            let dir = PathBuf::from(val);
            assert!(
                validate_libreoffice_program_dir(&dir).is_ok(),
                "VEIL_LOK_PROGRAM_PATH={} does not contain a valid LibreOfficeKit library",
                dir.display()
            );
            Some(dir)
        }
        _ => {
            assert!(
                !require_real,
                "{REQUIRE_REAL_ENV}=1 is set, but {VEIL_LOK_PROGRAM_PATH_ENV} is unset or empty"
            );
            None
        }
    }
}

fn spawn_real_lok_worker(
    program_dir: &Path,
    purge_registry: &PurgeRegistry,
) -> Result<LokWorkerClient<Box<dyn SandboxProcess>>, Box<dyn std::error::Error>> {
    let bin_path = env!("CARGO_BIN_EXE_veil-lok-worker");
    let executor = OsPipeSandboxExecutor::new().with_io_timeout(Duration::from_secs(60));
    let policy = lok_default_sandbox_policy();
    let spec = SandboxSpawnSpec::new(bin_path, "veil-lok-worker-real-test").with_env(
        VEIL_LOK_PROGRAM_PATH_ENV,
        program_dir.to_string_lossy().into_owned(),
    );
    #[cfg(windows)]
    let spec = spec.with_env(
        veil_lok_worker::VEIL_LOK_SCRATCH_DIR_ENV,
        std::env::temp_dir().to_string_lossy().into_owned(),
    );
    let process = executor.spawn(spec, &policy, purge_registry)?;
    Ok(LokWorkerClient::from_process(process))
}

fn assert_non_uniform_rgba(rgba: &[u8], label: &str) {
    assert!(!rgba.is_empty(), "{label}: empty RGBA tile");
    assert_eq!(rgba.len() % 4, 0, "{label}: RGBA length not divisible by 4");
    let unique: HashSet<[u8; 4]> = rgba
        .chunks_exact(4)
        .map(|c| [c[0], c[1], c[2], c[3]])
        .collect();
    assert!(
        unique.len() > 2,
        "{label}: expected non-uniform rendered tile (>2 distinct RGBA colors), got {}",
        unique.len()
    );
}

// --- Pure-Rust Deflate (ZIP Method 8) OOXML Fixture Builder & Reader ---

fn build_deflate_zip(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    build_deflate_zip_with_tail(entries, &[], &[])
}

fn build_deflate_zip_with_tail(
    entries: &[(&str, &[u8])],
    gap_before_eocd: &[u8],
    eocd_comment: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut archive = Vec::new();
    let mut central_dir = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let mut crc_hasher = crc32fast::Hasher::new();
        crc_hasher.update(data);
        let crc = crc_hasher.finalize();

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data)?;
        let compressed = encoder.finish()?;

        let local_offset = u32::try_from(archive.len())?;
        let comp_len = u32::try_from(compressed.len())?;
        let uncomp_len = u32::try_from(data.len())?;
        let name_len = u16::try_from(name_bytes.len())?;

        // Local file header (method 8 = Deflate)
        archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        archive.extend_from_slice(&20u16.to_le_bytes()); // version needed
        archive.extend_from_slice(&0u16.to_le_bytes()); // flags
        archive.extend_from_slice(&8u16.to_le_bytes()); // compression method: Deflate
        archive.extend_from_slice(&0u16.to_le_bytes()); // mod time
        archive.extend_from_slice(&0u16.to_le_bytes()); // mod date
        archive.extend_from_slice(&crc.to_le_bytes());
        archive.extend_from_slice(&comp_len.to_le_bytes());
        archive.extend_from_slice(&uncomp_len.to_le_bytes());
        archive.extend_from_slice(&name_len.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes()); // extra len
        archive.extend_from_slice(name_bytes);
        archive.extend_from_slice(&compressed);

        // Central directory header
        central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&8u16.to_le_bytes());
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
    let entry_count = u16::try_from(entries.len())?;
    let comment_len = u16::try_from(eocd_comment.len())?;
    archive.extend_from_slice(&central_dir);
    archive.extend_from_slice(gap_before_eocd);

    // End of central directory record
    archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&0u16.to_le_bytes());
    archive.extend_from_slice(&entry_count.to_le_bytes());
    archive.extend_from_slice(&entry_count.to_le_bytes());
    archive.extend_from_slice(&cd_size.to_le_bytes());
    archive.extend_from_slice(&cd_offset.to_le_bytes());
    archive.extend_from_slice(&comment_len.to_le_bytes());
    archive.extend_from_slice(eocd_comment);

    Ok(archive)
}

fn read_zip_entry(
    zip_bytes: &[u8],
    target_name: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    // Parse EOCD from end of archive to locate central directory accurately
    // (handles data descriptors / flag bit 3 produced by LibreOffice).
    let mut eocd_pos = None;
    let search_start = zip_bytes.len().saturating_sub(65_557);
    for pos in (search_start..=zip_bytes.len().saturating_sub(22)).rev() {
        if zip_bytes[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd_pos = Some(pos);
            break;
        }
    }
    let eocd = eocd_pos.ok_or("missing ZIP EOCD record")?;
    let cd_size = u32::from_le_bytes([
        zip_bytes[eocd + 12],
        zip_bytes[eocd + 13],
        zip_bytes[eocd + 14],
        zip_bytes[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        zip_bytes[eocd + 16],
        zip_bytes[eocd + 17],
        zip_bytes[eocd + 18],
        zip_bytes[eocd + 19],
    ]) as usize;

    let mut cur = cd_offset;
    let cd_end = cd_offset.saturating_add(cd_size).min(zip_bytes.len());
    while cur + 46 <= cd_end {
        if zip_bytes[cur..cur + 4] != [0x50, 0x4b, 0x01, 0x02] {
            break;
        }
        let method = u16::from_le_bytes([zip_bytes[cur + 10], zip_bytes[cur + 11]]);
        let comp_size = u32::from_le_bytes([
            zip_bytes[cur + 20],
            zip_bytes[cur + 21],
            zip_bytes[cur + 22],
            zip_bytes[cur + 23],
        ]) as usize;
        let name_len = u16::from_le_bytes([zip_bytes[cur + 28], zip_bytes[cur + 29]]) as usize;
        let extra_len = u16::from_le_bytes([zip_bytes[cur + 30], zip_bytes[cur + 31]]) as usize;
        let comment_len = u16::from_le_bytes([zip_bytes[cur + 32], zip_bytes[cur + 33]]) as usize;
        let local_off = u32::from_le_bytes([
            zip_bytes[cur + 42],
            zip_bytes[cur + 43],
            zip_bytes[cur + 44],
            zip_bytes[cur + 45],
        ]) as usize;

        let name = std::str::from_utf8(&zip_bytes[cur + 46..cur + 46 + name_len])?;
        if name == target_name {
            let l_name_len =
                u16::from_le_bytes([zip_bytes[local_off + 26], zip_bytes[local_off + 27]]) as usize;
            let l_extra_len =
                u16::from_le_bytes([zip_bytes[local_off + 28], zip_bytes[local_off + 29]]) as usize;
            let data_start = local_off + 30 + l_name_len + l_extra_len;
            let comp_slice = &zip_bytes[data_start..data_start + comp_size];
            return match method {
                0 => Ok(comp_slice.to_vec()),
                8 => {
                    let mut dec = DeflateDecoder::new(comp_slice);
                    let mut out = Vec::new();
                    dec.read_to_end(&mut out)?;
                    Ok(out)
                }
                other => Err(format!("unsupported ZIP compression method {other}").into()),
            };
        }
        cur += 46 + name_len + extra_len + comment_len;
    }

    Err(format!("ZIP entry `{target_name}` not found").into())
}

fn build_real_docx_fixture(body_text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;
    let doc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r>
        <w:rPr><w:sz w:val="48"/><w:color w:val="1A237E"/></w:rPr>
        <w:t>{body_text}</w:t>
      </w:r>
    </w:p>
    <w:sectPr>
      <w:pgSz w:w="12240" w:h="15840"/>
      <w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440"/>
    </w:sectPr>
  </w:body>
</w:document>"#
    );
    build_deflate_zip(&[
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("word/document.xml", doc_xml.as_bytes()),
    ])
}

fn build_real_xlsx_fixture(canary: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;
    let workbook = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Sheet1" sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>"#;
    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    let sheet1 = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1"><v>10</v></c>
      <c r="B1" t="inlineStr"><is><t>{canary}</t></is></c>
    </row>
    <row r="2">
      <c r="A2"><v>20</v></c>
    </row>
  </sheetData>
</worksheet>"#
    );
    build_deflate_zip(&[
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("xl/workbook.xml", workbook),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
    ])
}

fn build_real_pptx_fixture(canary: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
  <Override PartName="/ppt/slides/slide2.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>
</Types>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>"#;
    let presentation = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:sldIdLst>
    <p:sldId id="256" r:id="rId1"/>
    <p:sldId id="257" r:id="rId2"/>
  </p:sldIdLst>
  <p:sldSz cx="9144000" cy="6858000" type="screen4x3"/>
  <p:notesSz cx="6858000" cy="9144000"/>
</p:presentation>"#;
    let pres_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide2.xml"/>
</Relationships>"#;
    let slide1 = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld>
    <p:bg><p:bgPr><a:solidFill><a:srgbClr val="1565C0"/></a:solidFill><a:effectLst/></p:bgPr></p:bg>
    <p:spTree>
      <p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>
      <p:grpSpPr/>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="2" name="Title 1"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="914400" y="914400"/><a:ext cx="7315200" cy="1828800"/></a:xfrm>
          <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
          <a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill>
        </p:spPr>
        <p:txBody>
          <a:bodyPr/><a:lstStyle/>
          <a:p><a:r><a:rPr sz="4400" b="1"><a:solidFill><a:srgbClr val="000000"/></a:solidFill></a:rPr><a:t>Slide One {canary}</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
</p:sld>"#
    );
    let slide2 = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld>
    <p:bg><p:bgPr><a:solidFill><a:srgbClr val="C62828"/></a:solidFill><a:effectLst/></p:bgPr></p:bg>
    <p:spTree>
      <p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>
      <p:grpSpPr/>
      <p:sp>
        <p:nvSpPr><p:cNvPr id="2" name="Title 2"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>
        <p:spPr>
          <a:xfrm><a:off x="914400" y="2743200"/><a:ext cx="7315200" cy="1828800"/></a:xfrm>
          <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
          <a:solidFill><a:srgbClr val="FFF176"/></a:solidFill>
        </p:spPr>
        <p:txBody>
          <a:bodyPr/><a:lstStyle/>
          <a:p><a:r><a:rPr sz="4400" b="1"><a:solidFill><a:srgbClr val="1B5E20"/></a:solidFill></a:rPr><a:t>Slide Two Distinct Visual</a:t></a:r></a:p>
        </p:txBody>
      </p:sp>
    </p:spTree>
  </p:cSld>
</p:sld>"#;
    build_deflate_zip(&[
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("ppt/presentation.xml", presentation),
        ("ppt/_rels/presentation.xml.rels", pres_rels),
        ("ppt/slides/slide1.xml", slide1.as_bytes()),
        ("ppt/slides/slide2.xml", slide2),
    ])
}

fn snapshot_dir_entries(dir: &Path) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            set.insert(entry.file_name().to_string_lossy().into_owned());
        }
    }
    set
}

fn snapshot_tree_relative_paths(root: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let path = entry.path();
            out.insert(rel.clone());
            if let Ok(meta) = fs::symlink_metadata(&path)
                && !meta.file_type().is_symlink()
                && meta.is_dir()
            {
                stack.push((path, rel));
            }
        }
    }
    out
}

fn is_libreoffice_leak_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    lower.starts_with(".~lock.")
        || (lower.starts_with("lu") && ext.as_deref() == Some("tmp"))
        || lower.starts_with("osl_pipe_")
        || lower.starts_with("vlok-")
        || matches!(ext.as_deref(), Some("bak" | "docx" | "xlsx" | "pptx"))
}

fn is_libreoffice_config_leak_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    lower.contains("libreoffice")
        || lower.contains("soffice")
        || lower.contains("registrymodifications.xcu")
        || is_libreoffice_leak_filename(file_name)
}

#[test]
#[allow(clippy::too_many_lines)]
fn real_lok_end_to_end_docx_xlsx_pptx_uno_guard_and_zero_disk_leakage()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(program_dir) = resolve_real_lok_program_dir() else {
        return Ok(());
    };

    let host_tmp = Path::new("/tmp");
    let host_home = std::env::var_os("HOME").map(PathBuf::from);
    let dev_shm = Path::new("/dev/shm");

    let tmp_before = snapshot_dir_entries(host_tmp);
    let home_before = host_home.as_deref().map(snapshot_dir_entries);
    let home_config_before = host_home
        .as_deref()
        .map(|h| snapshot_tree_relative_paths(&h.join(".config")));
    let shm_vlok_before: BTreeSet<String> = snapshot_dir_entries(dev_shm)
        .into_iter()
        .filter(|n| n.starts_with("vlok-"))
        .collect();

    let purge_registry = PurgeRegistry::new();
    let mut client = spawn_real_lok_worker(&program_dir, &purge_registry)?;

    // === 1. WRITER (.docx): open, non-uniform tile, real keystrokes + .uno:Bold, save ===
    let docx_bytes = build_real_docx_fixture("VEIL_CANARY_DOCX_96 Initial Heading")?;
    let docx_meta = client.open_document(LokDocumentFormat::Docx, docx_bytes)?;
    assert_eq!(docx_meta.doc_type, LokDocumentType::Text);
    assert!(docx_meta.width_twips > 0 && docx_meta.height_twips > 0);

    let docx_tile = client.render_tile(RenderTileParams {
        part: 0,
        canvas_width_px: 512,
        canvas_height_px: 512,
        tile_pos_x_twips: 0,
        tile_pos_y_twips: 0,
        tile_width_twips: 12_240,
        tile_height_twips: 12_240,
    })?;
    assert_eq!(docx_tile.rgba_bytes.len(), 512 * 512 * 4);
    assert_non_uniform_rgba(&docx_tile.rgba_bytes, "real .docx tile");

    client.post_uno_command(".uno:Bold", None)?;
    for ch in "EDITED96 ".chars() {
        let code = i32::from(ch as u8);
        client.post_key_event(LokKeyEventType::KeyInput, code, 0)?;
        client.post_key_event(LokKeyEventType::KeyUp, code, 0)?;
    }

    let docx_events = client.poll_and_drain_events()?;
    assert!(
        docx_events.iter().any(|e| matches!(
            e,
            LokCallbackEvent::InvalidateTiles { .. } | LokCallbackEvent::StateChanged { .. }
        )),
        "expected InvalidateTiles or StateChanged callback after .docx edit, got {docx_events:?}"
    );

    let saved_docx = client.save_document(LokDocumentFormat::Docx)?;
    assert_eq!(&saved_docx[..2], b"PK", "saved .docx must be a ZIP archive");
    validate_ooxml_archive(LokDocumentFormat::Docx, &saved_docx)?;
    let saved_doc_xml = String::from_utf8(read_zip_entry(&saved_docx, "word/document.xml")?)?;
    assert!(
        saved_doc_xml.contains("EDITED96"),
        "saved word/document.xml did not contain newly typed text; xml snippet: {}",
        &saved_doc_xml[..saved_doc_xml.len().min(600)]
    );

    // Direct keystrokes -> immediate SaveDocument (WITHOUT intermediate poll_and_drain_events)
    // exercises RealLokEngine::save_document's VCL queue drain barrier directly.
    for ch in "BARRIER96 ".chars() {
        let code = i32::from(ch as u8);
        client.post_key_event(LokKeyEventType::KeyInput, code, 0)?;
        client.post_key_event(LokKeyEventType::KeyUp, code, 0)?;
    }
    let saved_docx_direct = client.save_document(LokDocumentFormat::Docx)?;
    validate_ooxml_archive(LokDocumentFormat::Docx, &saved_docx_direct)?;
    let saved_doc_xml_direct =
        String::from_utf8(read_zip_entry(&saved_docx_direct, "word/document.xml")?)?;
    assert!(
        saved_doc_xml_direct.contains("BARRIER96"),
        "direct post_key_event -> save_document lost typed text; xml snippet: {}",
        &saved_doc_xml_direct[..saved_doc_xml_direct.len().min(600)]
    );

    // === 2. DANGEROUS UNO GUARD (tested raw against real worker!) ===
    for forbidden in [
        ".uno:SaveAs",
        ".UNO:SAVEAS",
        ".uno:SaveAs?URL=file:///tmp/evil.docx",
        ".uno:Print",
        ".uno:PrintDefault",
        ".uno:RunMacro",
        ".uno:Open",
        ".uno:ExportToPDF",
        ".uno:BasicIDEAppear",
        ".uno:OpenHyperlinkOnCursor",
        ".uno:BogusCmd",
    ] {
        let res = client.post_uno_command_raw(forbidden, None);
        assert!(
            matches!(res, Err(LokError::UnoCommandRejected(_))),
            "real worker must reject `{forbidden}` fail-closed, got {res:?}"
        );
    }

    for forbidden_args in [
        r#"{"URL":{"type":"string","value":"file:/etc/passwd"}}"#,
        r#"{"URL":{"type":"string","value":"fi\tle:///etc/passwd"}}"#,
        r#"{"URL":{"type":"string","value":"vnd.sun.star.expand:$ORIGIN/soffice.bin"}}"#,
        r#"{"URL":{"type":"string","value":"slot:5502"}}"#,
        r#"{"URL":{"type":"string","value":"service:com.sun.star.frame.Desktop"}}"#,
        r#"{"URL":{"type":"string","value":"private:factory/swriter"}}"#,
    ] {
        let res = client.post_uno_command_raw(".uno:StyleApply", Some(forbidden_args));
        assert!(
            matches!(res, Err(LokError::UnoCommandRejected(_))),
            "real worker must reject forbidden UNO args `{forbidden_args}` fail-closed, got {res:?}"
        );
    }

    // === 3. CALC (.xlsx): open, non-uniform tile, =SUM(A1:A2) -> 30, save ===
    let xlsx_bytes = build_real_xlsx_fixture("VEIL_CANARY_XLSX_96")?;
    let xlsx_meta = client.open_document(LokDocumentFormat::Xlsx, xlsx_bytes)?;
    assert_eq!(xlsx_meta.doc_type, LokDocumentType::Spreadsheet);
    assert_ne!(xlsx_meta.parts.len(), 0);

    let xlsx_tile = client.render_tile(RenderTileParams {
        part: 0,
        canvas_width_px: 512,
        canvas_height_px: 512,
        tile_pos_x_twips: 0,
        tile_pos_y_twips: 0,
        tile_width_twips: 8000,
        tile_height_twips: 8000,
    })?;
    assert_non_uniform_rgba(&xlsx_tile.rgba_bytes, "real .xlsx tile");

    client.set_cell_formula(Some("A3"), "=SUM(A1:A2)")?;
    let _calc_events = client.poll_and_drain_events()?;
    let saved_xlsx = client.save_document(LokDocumentFormat::Xlsx)?;
    assert_eq!(&saved_xlsx[..2], b"PK", "saved .xlsx must be a ZIP archive");
    validate_ooxml_archive(LokDocumentFormat::Xlsx, &saved_xlsx)?;
    let sheet_xml = String::from_utf8(read_zip_entry(&saved_xlsx, "xl/worksheets/sheet1.xml")?)?;
    assert!(
        sheet_xml.contains("SUM(A1:A2)"),
        "saved sheet1.xml missing SUM(A1:A2) formula; xml: {sheet_xml}"
    );
    assert!(
        sheet_xml.contains("<v>30</v>"),
        "saved sheet1.xml missing recalculated <v>30</v>; xml: {sheet_xml}"
    );

    // === 4. IMPRESS (.pptx): 2-slide open, part switch, distinct previews, save ===
    let pptx_bytes = build_real_pptx_fixture("VEIL_CANARY_PPTX_96")?;
    let pptx_meta = client.open_document(LokDocumentFormat::Pptx, pptx_bytes)?;
    assert_eq!(pptx_meta.doc_type, LokDocumentType::Presentation);
    assert_eq!(pptx_meta.parts.len(), 2, "expected 2 slides in .pptx");

    let preview0 = client.render_part_preview(0, 320, 240)?;
    let switched = client.set_part(1)?;
    assert_eq!(switched.active_part, 1);
    let preview1 = client.render_part_preview(1, 320, 240)?;

    assert_non_uniform_rgba(&preview0.rgba_bytes, "real .pptx slide 0 preview");
    assert_non_uniform_rgba(&preview1.rgba_bytes, "real .pptx slide 1 preview");
    assert_ne!(
        preview0.rgba_bytes, preview1.rgba_bytes,
        "slide 0 and slide 1 previews must be visually distinct"
    );

    // Verify out-of-range and negative RenderTile part indices fail closed with InvalidArgument.
    for invalid_part in [-1, i32::MIN, 2, 9999, i32::MAX] {
        let res = client.render_tile(RenderTileParams {
            part: invalid_part,
            canvas_width_px: 64,
            canvas_height_px: 64,
            tile_pos_x_twips: 0,
            tile_pos_y_twips: 0,
            tile_width_twips: 1440,
            tile_height_twips: 1440,
        });
        assert!(
            matches!(res, Err(LokError::InvalidArgument(_))),
            "expected InvalidArgument for RenderTile part={invalid_part}, got {res:?}"
        );
    }

    let saved_pptx = client.save_document(LokDocumentFormat::Pptx)?;
    assert_eq!(&saved_pptx[..2], b"PK", "saved .pptx must be a ZIP archive");
    validate_ooxml_archive(LokDocumentFormat::Pptx, &saved_pptx)?;

    // === 4B. CORRUPT / TRUNCATED / MALFORMED-XML / XXE / ZIP-DIFF FAIL-CLOSED RESILIENCE ===
    let valid_docx_for_trunc = build_real_docx_fixture("TRUNCATION_BASE_96")?;
    let pseudo_random: Vec<u8> = (0..4096usize)
        .map(|i| u8::try_from((i.wrapping_mul(73).wrapping_add(19)) & 0xFF).unwrap_or(0))
        .collect();
    let malformed_xml_docx = build_deflate_zip(&[
        ("[Content_Types].xml", b"<x"),
        ("_rels/.rels", b"<z"),
        ("word/document.xml", b"<y"),
    ])?;
    let malformed_xml_xlsx = build_deflate_zip(&[
        ("[Content_Types].xml", b"<x"),
        ("_rels/.rels", b"<z"),
        ("xl/workbook.xml", b"<y"),
    ])?;
    let malformed_xml_pptx = build_deflate_zip(&[
        ("[Content_Types].xml", b"<x"),
        ("_rels/.rels", b"<z"),
        ("ppt/presentation.xml", b"<y"),
    ])?;
    let missing_rels_docx = build_deflate_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#,
        ),
        (
            "word/document.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><w:document/>"#,
        ),
    ])?;
    let doctype_xxe_docx = build_deflate_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?><Relationships/>"#,
        ),
        (
            "word/document.xml",
            br#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><w:document>&xxe;</w:document>"#,
        ),
    ])?;
    let eocd_comment_sig_docx = build_deflate_zip_with_tail(
        &[
            (
                "[Content_Types].xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#,
            ),
            (
                "_rels/.rels",
                br#"<?xml version="1.0" encoding="UTF-8"?><Relationships/>"#,
            ),
            (
                "word/document.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><w:document/>"#,
            ),
        ],
        &[],
        b"noise PK\x05\x06 comment",
    )?;
    let mut smuggled_zip64_gap = Vec::new();
    smuggled_zip64_gap.extend_from_slice(&[0x50, 0x4b, 0x06, 0x06]);
    smuggled_zip64_gap.extend_from_slice(&[0u8; 52]);
    smuggled_zip64_gap.extend_from_slice(&[0x50, 0x4b, 0x06, 0x07]);
    smuggled_zip64_gap.extend_from_slice(&[0u8; 16]);
    let zip64_gap_docx = build_deflate_zip_with_tail(
        &[
            (
                "[Content_Types].xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#,
            ),
            (
                "_rels/.rels",
                br#"<?xml version="1.0" encoding="UTF-8"?><Relationships/>"#,
            ),
            (
                "word/document.xml",
                br#"<?xml version="1.0" encoding="UTF-8"?><w:document/>"#,
            ),
        ],
        &smuggled_zip64_gap,
        &[],
    )?;

    let secondary_rels_xxe_docx = build_deflate_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?><Relationships/>"#,
        ),
        (
            "word/document.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><w:document/>"#,
        ),
        (
            "word/_rels/document.xml.rels",
            br#"<?xml version="1.0"?><!DOCTYPE rels [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Relationships>&xxe;</Relationships>"#,
        ),
    ])?;
    let secondary_styles_malformed_docx = build_deflate_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?><Relationships/>"#,
        ),
        (
            "word/document.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><w:document/>"#,
        ),
        (
            "word/styles.xml",
            b"<?xml version=\"1.0\"?><styles><broken>",
        ),
    ])?;
    let secondary_sheet_xxe_xlsx = build_deflate_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?><Relationships/>"#,
        ),
        (
            "xl/workbook.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><workbook/>"#,
        ),
        (
            "xl/worksheets/sheet1.xml",
            br#"<?xml version="1.0"?><!DOCTYPE ws [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><worksheet>&xxe;</worksheet>"#,
        ),
    ])?;
    let secondary_slide_malformed_pptx = build_deflate_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><Types/>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?><Relationships/>"#,
        ),
        (
            "ppt/presentation.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><presentation/>"#,
        ),
        (
            "ppt/slides/slide1.xml",
            b"<?xml version=\"1.0\"?><sld><unclosed>",
        ),
    ])?;

    let corrupt_cases: [(&str, LokDocumentFormat, Vec<u8>); 18] = [
        (
            "truncated_zip_header_docx",
            LokDocumentFormat::Docx,
            b"PK\x03\x04truncated".to_vec(),
        ),
        (
            "truncated_zip_64_docx",
            LokDocumentFormat::Docx,
            valid_docx_for_trunc[..64].to_vec(),
        ),
        ("random_4096_docx", LokDocumentFormat::Docx, pseudo_random),
        (
            "html_as_docx",
            LokDocumentFormat::Docx,
            b"<html><body><script>alert(1)</script></body></html>".to_vec(),
        ),
        (
            "csv_as_xlsx",
            LokDocumentFormat::Xlsx,
            b"A,B\n10,20\n".to_vec(),
        ),
        (
            "plaintext_as_pptx",
            LokDocumentFormat::Pptx,
            b"Not a PowerPoint archive".to_vec(),
        ),
        (
            "docx_passed_as_xlsx",
            LokDocumentFormat::Xlsx,
            valid_docx_for_trunc.clone(),
        ),
        (
            "malformed_xml_valid_zip_docx",
            LokDocumentFormat::Docx,
            malformed_xml_docx,
        ),
        (
            "malformed_xml_valid_zip_xlsx",
            LokDocumentFormat::Xlsx,
            malformed_xml_xlsx,
        ),
        (
            "malformed_xml_valid_zip_pptx",
            LokDocumentFormat::Pptx,
            malformed_xml_pptx,
        ),
        (
            "missing_rels_valid_zip_docx",
            LokDocumentFormat::Docx,
            missing_rels_docx,
        ),
        (
            "doctype_xxe_valid_zip_docx",
            LokDocumentFormat::Docx,
            doctype_xxe_docx,
        ),
        (
            "eocd_comment_pk0506_docx",
            LokDocumentFormat::Docx,
            eocd_comment_sig_docx,
        ),
        (
            "zip64_gap_before_eocd_docx",
            LokDocumentFormat::Docx,
            zip64_gap_docx,
        ),
        (
            "secondary_rels_xxe_docx",
            LokDocumentFormat::Docx,
            secondary_rels_xxe_docx,
        ),
        (
            "secondary_styles_malformed_docx",
            LokDocumentFormat::Docx,
            secondary_styles_malformed_docx,
        ),
        (
            "secondary_sheet_xxe_xlsx",
            LokDocumentFormat::Xlsx,
            secondary_sheet_xxe_xlsx,
        ),
        (
            "secondary_slide_malformed_pptx",
            LokDocumentFormat::Pptx,
            secondary_slide_malformed_pptx,
        ),
    ];

    for (label, fmt, payload) in corrupt_cases {
        let start = Instant::now();
        let res = client.open_document(fmt, payload);
        let elapsed = start.elapsed();
        assert!(
            matches!(res, Err(LokError::InvalidArgument(_))),
            "{label}: expected fail-closed InvalidArgument, got {res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "{label}: expected fast fail-closed rejection without LOK hang, took {elapsed:?}"
        );
    }

    // === 4C. ROUND-TRIP RE-OPEN OF LIBREOFFICE-SAVED .docx / .xlsx / .pptx ===
    // Verifies LibreOffice-saved archives (data-descriptor bit-3 entries) pass the
    // hardened quick-xml validator and re-open cleanly under `Batch=true`.
    let reopened_docx = client.open_document(LokDocumentFormat::Docx, saved_docx.to_vec())?;
    assert_eq!(reopened_docx.doc_type, LokDocumentType::Text);
    let reopened_docx_tile = client.render_tile(RenderTileParams {
        part: 0,
        canvas_width_px: 256,
        canvas_height_px: 256,
        tile_pos_x_twips: 0,
        tile_pos_y_twips: 0,
        tile_width_twips: 12_240,
        tile_height_twips: 12_240,
    })?;
    assert_non_uniform_rgba(&reopened_docx_tile.rgba_bytes, "reopened saved .docx tile");

    let reopened_xlsx = client.open_document(LokDocumentFormat::Xlsx, saved_xlsx.to_vec())?;
    assert_eq!(reopened_xlsx.doc_type, LokDocumentType::Spreadsheet);
    let reopened_xlsx_tile = client.render_tile(RenderTileParams {
        part: 0,
        canvas_width_px: 256,
        canvas_height_px: 256,
        tile_pos_x_twips: 0,
        tile_pos_y_twips: 0,
        tile_width_twips: 8000,
        tile_height_twips: 8000,
    })?;
    assert_non_uniform_rgba(&reopened_xlsx_tile.rgba_bytes, "reopened saved .xlsx tile");

    let reopened_pptx = client.open_document(LokDocumentFormat::Pptx, saved_pptx.to_vec())?;
    assert_eq!(reopened_pptx.doc_type, LokDocumentType::Presentation);
    assert_eq!(reopened_pptx.parts.len(), 2);
    let reopened_pptx_preview = client.render_part_preview(0, 320, 240)?;
    assert_non_uniform_rgba(
        &reopened_pptx_preview.rgba_bytes,
        "reopened saved .pptx preview",
    );

    // Confirm worker stayed healthy after all corrupt-input rejections and round-trip reopens.
    let recovered = client.open_document(LokDocumentFormat::Docx, valid_docx_for_trunc)?;
    assert_eq!(recovered.doc_type, LokDocumentType::Text);

    // === 5. CLEAN CLOSE, SHUTDOWN & ZERO HOST DISK LEAKAGE AUDIT ===
    client.close_document()?;
    let exit = client.shutdown_and_reap()?;
    assert!(
        exit.reaped,
        "real veil-lok-worker must be cleanly reaped: {exit:?}"
    );

    let tmp_after = snapshot_dir_entries(host_tmp);
    let tmp_leaks: Vec<String> = tmp_after
        .difference(&tmp_before)
        .filter(|name| is_libreoffice_leak_filename(name))
        .cloned()
        .collect();
    assert!(
        tmp_leaks.is_empty(),
        "unexpected LibreOffice temp/lock/backup files leaked in host /tmp: {tmp_leaks:?}"
    );

    if let (Some(home_path), Some(before)) = (host_home.as_deref(), home_before.as_ref()) {
        let home_after = snapshot_dir_entries(home_path);
        let home_leaks: Vec<String> = home_after
            .difference(before)
            .filter(|name| is_libreoffice_leak_filename(name))
            .cloned()
            .collect();
        assert!(
            home_leaks.is_empty(),
            "unexpected LibreOffice files leaked in host HOME: {home_leaks:?}"
        );
    }

    if let (Some(home_path), Some(config_before)) =
        (host_home.as_deref(), home_config_before.as_ref())
    {
        let home_config_after = snapshot_tree_relative_paths(&home_path.join(".config"));
        let config_leaks: Vec<String> = home_config_after
            .difference(config_before)
            .filter(|rel| is_libreoffice_config_leak_path(rel))
            .cloned()
            .collect();
        assert!(
            config_leaks.is_empty(),
            "unexpected LibreOffice files leaked recursively under host $HOME/.config: {config_leaks:?}"
        );
    }

    let shm_vlok_after: BTreeSet<String> = snapshot_dir_entries(dev_shm)
        .into_iter()
        .filter(|n| n.starts_with("vlok-"))
        .collect();
    let leftover_vlok: Vec<String> = shm_vlok_after
        .difference(&shm_vlok_before)
        .cloned()
        .collect();
    assert!(
        leftover_vlok.is_empty(),
        "leftover ephemeral vlok-* directories in /dev/shm after worker shutdown: {leftover_vlok:?}"
    );

    Ok(())
}

#[cfg(windows)]
#[test]
fn real_lok_worker_executes_inside_windows_appcontainer_with_isolated_desktop()
-> Result<(), Box<dyn std::error::Error>> {
    use veil_sandbox::windows::AppContainerSandboxExecutor;

    let Some(program_dir) = resolve_real_lok_program_dir() else {
        eprintln!(
            "skipping Windows AppContainer real-LOK test ({VEIL_LOK_PROGRAM_PATH_ENV} unset and {REQUIRE_REAL_ENV}!=1)"
        );
        return Ok(());
    };

    let scratch_temp = tempfile::tempdir()?;
    let canon_scratch = fs::canonicalize(scratch_temp.path())?;
    let canon_str = canon_scratch.to_string_lossy();
    let scratch_dir = PathBuf::from(canon_str.strip_prefix(r"\\?\").unwrap_or(&canon_str));

    let bin_path = env!("CARGO_BIN_EXE_veil-lok-worker");
    let executor = AppContainerSandboxExecutor::new()
        .with_io_timeout(Duration::from_secs(60))
        .with_isolated_desktop(true)
        .with_writable_scratch_dir(&scratch_dir);

    let mut policy = lok_default_sandbox_policy();
    policy.mitigations.disable_dynamic_code = false;

    let spec = SandboxSpawnSpec::new(bin_path, "veil-lok-worker-ac-real")
        .with_env(
            VEIL_LOK_PROGRAM_PATH_ENV,
            program_dir.to_string_lossy().into_owned(),
        )
        .with_env(
            veil_lok_worker::VEIL_LOK_SCRATCH_DIR_ENV,
            scratch_dir.to_string_lossy().into_owned(),
        );

    let purge_registry = PurgeRegistry::new();
    let process = executor.spawn(spec, &policy, &purge_registry)?;
    let mut client = LokWorkerClient::from_process(process);

    // Open, render, edit via UNO + keyboard input, save, validate, and re-open real `.docx`
    // strictly inside a zero-capability Windows `AppContainer` with an isolated desktop and
    // per-session SID scratch ACL.
    let docx_bytes = build_real_docx_fixture("AppContainer Writer")?;
    let docx_meta = client.open_document(LokDocumentFormat::Docx, docx_bytes)?;
    assert_eq!(docx_meta.doc_type, LokDocumentType::Text);
    assert!(docx_meta.width_twips > 0 && docx_meta.height_twips > 0);

    let docx_tile = client.render_tile(RenderTileParams {
        part: 0,
        canvas_width_px: 256,
        canvas_height_px: 256,
        tile_pos_x_twips: 0,
        tile_pos_y_twips: 0,
        tile_width_twips: 12_240,
        tile_height_twips: 12_240,
    })?;
    assert_non_uniform_rgba(&docx_tile.rgba_bytes, "AppContainer .docx tile");

    client.post_uno_command(".uno:Bold", None)?;
    for ch in "ACWIN ".chars() {
        let code = i32::from(ch as u8);
        client.post_key_event(LokKeyEventType::KeyInput, code, 0)?;
        client.post_key_event(LokKeyEventType::KeyUp, code, 0)?;
    }
    let saved_docx = client.save_document(LokDocumentFormat::Docx)?;
    validate_ooxml_archive(LokDocumentFormat::Docx, &saved_docx)?;
    let saved_xml = String::from_utf8(read_zip_entry(&saved_docx, "word/document.xml")?)?;
    assert!(
        saved_xml.contains("ACWIN"),
        "AppContainer-saved word/document.xml did not contain typed text"
    );

    let reopened = client.open_document(LokDocumentFormat::Docx, saved_docx.to_vec())?;
    assert_eq!(reopened.doc_type, LokDocumentType::Text);

    client.close_document()?;
    let exit = client.shutdown_and_reap()?;
    assert!(
        exit.reaped,
        "AppContainer LOK worker must be cleanly reaped: {exit:?}"
    );
    Ok(())
}
