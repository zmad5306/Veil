//! Deterministic pure-safe [`MockLokEngine`] for cross-platform unit tests
//! (Linux, macOS, Windows) and PR F (`#97`) desktop bridge testing when
//! `LibreOffice` binaries are absent.

use core::fmt;
use std::collections::{BTreeMap, VecDeque};

use zeroize::Zeroizing;

use crate::engine::{LokEngine, MouseEventParams, RenderTileParams, compute_preview_dimensions};
use crate::error::{LokError, LokResult};
use crate::protocol::{
    DocumentMetadata, LokCallbackEvent, LokDocumentFormat, LokDocumentType, LokKeyEventType,
    LokTextSelectionType, MAX_DOCUMENT_BYTES, MAX_PREVIEW_DIMENSION_PX, MAX_TILE_DIMENSION_PX,
    PartInfo, TileRgba, TwipRect, validate_tile_dimensions,
};
use crate::uno_guard::{
    validate_cell_address, validate_command_values_query, validate_uno_command,
};

struct MockDocState {
    format: LokDocumentFormat,
    doc_type: LokDocumentType,
    original_bytes: Zeroizing<Vec<u8>>,
    typed_text: Zeroizing<String>,
    bold: bool,
    italic: bool,
    underline: bool,
    parts: Vec<PartInfo>,
    active_part: i32,
    width_twips: i64,
    height_twips: i64,
    cursor: TwipRect,
    selection: Vec<TwipRect>,
    active_cell: String,
    cells: BTreeMap<String, Zeroizing<String>>,
    revision: u64,
}

/// Deterministic in-memory [`LokEngine`] implementation requiring zero external
/// `LibreOffice` binaries.
///
/// Enforces the exact same fail-closed UNO command guard (`uno_guard`) and
/// protocol bounds as [`crate::engine::RealLokEngine`], renders deterministic
/// non-uniform RGBA tiles incorporating active part/text/formatting/cell state,
/// evaluates simple `=SUM(A1:A2)` formulas, and emits real [`LokCallbackEvent`]s.
pub struct MockLokEngine {
    doc: Option<MockDocState>,
    events: VecDeque<LokCallbackEvent>,
}

impl Default for MockLokEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MockLokEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockLokEngine")
            .field("has_open_doc", &self.doc.is_some())
            .field("queued_events", &self.events.len())
            .finish()
    }
}

impl MockLokEngine {
    /// Creates a new idle [`MockLokEngine`] with no document open.
    #[must_use]
    pub fn new() -> Self {
        Self {
            doc: None,
            events: VecDeque::new(),
        }
    }

    fn push_event(&mut self, event: LokCallbackEvent) {
        self.events.push_back(event);
    }

    fn current_metadata(doc: &MockDocState) -> DocumentMetadata {
        DocumentMetadata {
            doc_type: doc.doc_type,
            width_twips: doc.width_twips,
            height_twips: doc.height_twips,
            parts: doc.parts.clone(),
            active_part: doc.active_part,
        }
    }

    fn evaluate_mock_formula(cells: &BTreeMap<String, Zeroizing<String>>, formula: &str) -> String {
        let trimmed = formula.trim();
        if let Some(inner) = trimmed
            .strip_prefix("=SUM(")
            .and_then(|s| s.strip_suffix(')'))
        {
            if let Some((start, end)) = inner.split_once(':') {
                let s_val = cells
                    .get(start.trim())
                    .and_then(|v| v.trim().parse::<i64>().ok())
                    .unwrap_or(0);
                let e_val = cells
                    .get(end.trim())
                    .and_then(|v| v.trim().parse::<i64>().ok())
                    .unwrap_or(0);
                return (s_val.saturating_add(e_val)).to_string();
            }
        }
        trimmed.to_owned()
    }
}

impl LokEngine for MockLokEngine {
    #[allow(clippy::too_many_lines)]
    fn open_document(
        &mut self,
        format: LokDocumentFormat,
        bytes: &[u8],
    ) -> LokResult<DocumentMetadata> {
        if bytes.is_empty() || bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(LokError::InvalidArgument(format!(
                "document size {} out of bounds (1..={MAX_DOCUMENT_BYTES})",
                bytes.len()
            )));
        }

        let (doc_type, parts, width_twips, height_twips, mut cells) = match format {
            LokDocumentFormat::Docx => (
                LokDocumentType::Text,
                vec![PartInfo {
                    index: 0,
                    name: "Document".to_owned(),
                    hash: Some("mock-docx-0".to_owned()),
                }],
                12_240,
                15_840,
                BTreeMap::new(),
            ),
            LokDocumentFormat::Xlsx => {
                let mut map = BTreeMap::new();
                map.insert("A1".to_owned(), Zeroizing::new("10".to_owned()));
                map.insert("A2".to_owned(), Zeroizing::new("20".to_owned()));
                (
                    LokDocumentType::Spreadsheet,
                    vec![
                        PartInfo {
                            index: 0,
                            name: "Sheet1".to_owned(),
                            hash: Some("mock-sheet-0".to_owned()),
                        },
                        PartInfo {
                            index: 1,
                            name: "Sheet2".to_owned(),
                            hash: Some("mock-sheet-1".to_owned()),
                        },
                    ],
                    14_400,
                    10_800,
                    map,
                )
            }
            LokDocumentFormat::Pptx => (
                LokDocumentType::Presentation,
                vec![
                    PartInfo {
                        index: 0,
                        name: "Slide 1".to_owned(),
                        hash: Some("mock-slide-0".to_owned()),
                    },
                    PartInfo {
                        index: 1,
                        name: "Slide 2".to_owned(),
                        hash: Some("mock-slide-1".to_owned()),
                    },
                ],
                14_400,
                10_800,
                BTreeMap::new(),
            ),
        };

        // Preserve any initial seed bytes checksum into revision so distinct
        // inputs yield distinct deterministic tile patterns.
        let mut seed_hash: u64 = 1;
        for &b in bytes.iter().take(4096) {
            seed_hash = seed_hash.wrapping_mul(31).wrapping_add(u64::from(b));
        }

        let state = MockDocState {
            format,
            doc_type,
            original_bytes: Zeroizing::new(bytes.to_vec()),
            typed_text: Zeroizing::new(String::new()),
            bold: false,
            italic: false,
            underline: false,
            parts: parts.clone(),
            active_part: 0,
            width_twips,
            height_twips,
            cursor: TwipRect {
                x: 1440,
                y: 1440,
                width: 15,
                height: 240,
            },
            selection: Vec::new(),
            active_cell: "A1".to_owned(),
            cells: {
                let _ = &mut cells;
                cells
            },
            revision: seed_hash,
        };

        let meta = Self::current_metadata(&state);
        self.doc = Some(state);
        self.events.clear();
        self.push_event(LokCallbackEvent::DocumentSizeChanged {
            width_twips,
            height_twips,
        });
        self.push_event(LokCallbackEvent::InvalidateTiles {
            part: Some(0),
            rect_twips: None,
        });
        self.push_event(LokCallbackEvent::InvalidateVisibleCursor {
            rect_twips: Some(TwipRect {
                x: 1440,
                y: 1440,
                width: 15,
                height: 240,
            }),
        });
        if format == LokDocumentFormat::Xlsx {
            self.push_event(LokCallbackEvent::CellAddress {
                address: "A1".to_owned(),
            });
            self.push_event(LokCallbackEvent::CellFormula {
                formula: Zeroizing::new("10".to_owned()),
            });
        }
        Ok(meta)
    }

    fn render_tile(&mut self, params: RenderTileParams) -> LokResult<TileRgba> {
        let byte_len = validate_tile_dimensions(
            params.canvas_width_px,
            params.canvas_height_px,
            MAX_TILE_DIMENSION_PX,
        )?;
        if params.tile_width_twips <= 0 || params.tile_height_twips <= 0 {
            return Err(LokError::InvalidArgument(
                "tile twip width and height must be positive".to_owned(),
            ));
        }

        let doc = self.doc.as_ref().ok_or(LokError::NoDocumentOpen)?;
        let part_count = i32::try_from(doc.parts.len()).unwrap_or(1);
        if params.part < 0 || params.part >= part_count {
            return Err(LokError::InvalidArgument(format!(
                "part index {} out of range (0..{part_count})",
                params.part
            )));
        }

        let rgba = paint_deterministic_rgba(
            params.canvas_width_px,
            params.canvas_height_px,
            byte_len,
            params.part,
            doc.revision,
            doc.bold,
            params.tile_pos_x_twips,
            params.tile_pos_y_twips,
        );
        Ok(TileRgba {
            width: params.canvas_width_px,
            height: params.canvas_height_px,
            rgba_bytes: rgba,
        })
    }

    fn render_part_preview(
        &mut self,
        part: i32,
        max_width_px: u32,
        max_height_px: u32,
    ) -> LokResult<TileRgba> {
        let _ = validate_tile_dimensions(max_width_px, max_height_px, MAX_PREVIEW_DIMENSION_PX)?;
        let doc = self.doc.as_ref().ok_or(LokError::NoDocumentOpen)?;
        let part_count = i32::try_from(doc.parts.len()).unwrap_or(1);
        if part < 0 || part >= part_count {
            return Err(LokError::InvalidArgument(format!(
                "part index {part} out of range (0..{part_count})"
            )));
        }

        let (w, h) = compute_preview_dimensions(
            doc.width_twips,
            doc.height_twips,
            max_width_px,
            max_height_px,
        );
        let byte_len = validate_tile_dimensions(w, h, MAX_PREVIEW_DIMENSION_PX)?;
        let rgba = paint_deterministic_rgba(w, h, byte_len, part, doc.revision, doc.bold, 0, 0);
        Ok(TileRgba {
            width: w,
            height: h,
            rgba_bytes: rgba,
        })
    }

    fn post_key_event(
        &mut self,
        event_type: LokKeyEventType,
        char_code: i32,
        _key_code: i32,
    ) -> LokResult<()> {
        let doc = self.doc.as_mut().ok_or(LokError::NoDocumentOpen)?;
        if event_type == LokKeyEventType::KeyInput
            && let Ok(code_u32) = u32::try_from(char_code)
            && let Some(ch) = char::from_u32(code_u32)
            && !ch.is_control()
        {
            doc.typed_text.push(ch);
            doc.cursor.x = doc.cursor.x.saturating_add(120);
            doc.revision = doc.revision.wrapping_add(1);
            let cursor = doc.cursor;
            let part = doc.active_part;
            self.push_event(LokCallbackEvent::InvalidateTiles {
                part: Some(part),
                rect_twips: Some(TwipRect {
                    x: 0,
                    y: cursor.y,
                    width: 4000,
                    height: 400,
                }),
            });
            self.push_event(LokCallbackEvent::InvalidateVisibleCursor {
                rect_twips: Some(cursor),
            });
        }
        Ok(())
    }

    fn post_mouse_event(&mut self, params: MouseEventParams) -> LokResult<()> {
        let doc = self.doc.as_mut().ok_or(LokError::NoDocumentOpen)?;
        doc.cursor.x = i64::from(params.x_twips.max(0));
        doc.cursor.y = i64::from(params.y_twips.max(0));
        let cursor = doc.cursor;
        self.push_event(LokCallbackEvent::InvalidateVisibleCursor {
            rect_twips: Some(cursor),
        });
        Ok(())
    }

    fn post_uno_command(&mut self, command: &str, arguments_json: Option<&str>) -> LokResult<()> {
        validate_uno_command(command, arguments_json)
            .map_err(|err| LokError::UnoCommandRejected(err.to_string()))?;
        let doc = self.doc.as_mut().ok_or(LokError::NoDocumentOpen)?;
        doc.revision = doc.revision.wrapping_add(1);
        let active_part = doc.active_part;

        match command {
            ".uno:Bold" => {
                doc.bold = !doc.bold;
                let value = if doc.bold { "true" } else { "false" }.to_owned();
                self.push_event(LokCallbackEvent::StateChanged {
                    command: ".uno:Bold".to_owned(),
                    value,
                });
            }
            ".uno:Italic" => {
                doc.italic = !doc.italic;
                let value = if doc.italic { "true" } else { "false" }.to_owned();
                self.push_event(LokCallbackEvent::StateChanged {
                    command: ".uno:Italic".to_owned(),
                    value,
                });
            }
            ".uno:Underline" => {
                doc.underline = !doc.underline;
                let value = if doc.underline { "true" } else { "false" }.to_owned();
                self.push_event(LokCallbackEvent::StateChanged {
                    command: ".uno:Underline".to_owned(),
                    value,
                });
            }
            ".uno:InsertPage" => {
                let next_idx = i32::try_from(doc.parts.len()).unwrap_or(0);
                doc.parts.push(PartInfo {
                    index: next_idx,
                    name: format!("Slide {}", next_idx + 1),
                    hash: Some(format!("mock-slide-{next_idx}")),
                });
                doc.active_part = next_idx;
                let parts = doc.parts.clone();
                self.push_event(LokCallbackEvent::PartsChanged {
                    parts,
                    active_part: next_idx,
                });
            }
            _ => {
                self.push_event(LokCallbackEvent::StateChanged {
                    command: command.to_owned(),
                    value: "applied".to_owned(),
                });
            }
        }

        self.push_event(LokCallbackEvent::InvalidateTiles {
            part: Some(active_part),
            rect_twips: None,
        });
        Ok(())
    }

    fn get_command_values(&mut self, command: &str) -> LokResult<Zeroizing<String>> {
        validate_command_values_query(command)
            .map_err(|err| LokError::UnoCommandRejected(err.to_string()))?;
        let doc = self.doc.as_ref().ok_or(LokError::NoDocumentOpen)?;
        let json = match command {
            ".uno:CellFormula" => {
                let formula = doc.cells.get(&doc.active_cell).map_or("", |s| s.as_str());
                serde_json::json!({
                    "cell": doc.active_cell,
                    "formula": formula
                })
                .to_string()
            }
            _ => serde_json::json!({ "command": command, "values": [] }).to_string(),
        };
        Ok(Zeroizing::new(json))
    }

    fn set_part(&mut self, part: i32) -> LokResult<DocumentMetadata> {
        let doc = self.doc.as_mut().ok_or(LokError::NoDocumentOpen)?;
        let part_count = i32::try_from(doc.parts.len()).unwrap_or(1);
        if part < 0 || part >= part_count {
            return Err(LokError::InvalidArgument(format!(
                "part index {part} out of range (0..{part_count})"
            )));
        }
        doc.active_part = part;
        let parts = doc.parts.clone();
        let meta = Self::current_metadata(doc);
        self.push_event(LokCallbackEvent::PartsChanged {
            parts,
            active_part: part,
        });
        self.push_event(LokCallbackEvent::InvalidateTiles {
            part: Some(part),
            rect_twips: None,
        });
        Ok(meta)
    }

    fn get_parts(&mut self) -> LokResult<(Vec<PartInfo>, i32)> {
        let doc = self.doc.as_ref().ok_or(LokError::NoDocumentOpen)?;
        Ok((doc.parts.clone(), doc.active_part))
    }

    fn set_client_zoom(
        &mut self,
        tile_pixel_width: i32,
        tile_pixel_height: i32,
        tile_twip_width: i32,
        tile_twip_height: i32,
    ) -> LokResult<()> {
        if tile_pixel_width <= 0
            || tile_pixel_height <= 0
            || tile_twip_width <= 0
            || tile_twip_height <= 0
        {
            return Err(LokError::InvalidArgument(
                "client zoom parameters must be positive".to_owned(),
            ));
        }
        let _ = self.doc.as_ref().ok_or(LokError::NoDocumentOpen)?;
        Ok(())
    }

    fn select_text(
        &mut self,
        selection_type: LokTextSelectionType,
        x_twips: i32,
        y_twips: i32,
    ) -> LokResult<()> {
        let doc = self.doc.as_mut().ok_or(LokError::NoDocumentOpen)?;
        match selection_type {
            LokTextSelectionType::Reset => doc.selection.clear(),
            LokTextSelectionType::Start | LokTextSelectionType::End => {
                doc.selection = vec![TwipRect {
                    x: i64::from(x_twips.max(0)),
                    y: i64::from(y_twips.max(0)),
                    width: 1200,
                    height: 240,
                }];
            }
        }
        let rects = doc.selection.clone();
        self.push_event(LokCallbackEvent::TextSelection { rects_twips: rects });
        Ok(())
    }

    fn reset_selection(&mut self) -> LokResult<()> {
        let doc = self.doc.as_mut().ok_or(LokError::NoDocumentOpen)?;
        doc.selection.clear();
        self.push_event(LokCallbackEvent::TextSelection {
            rects_twips: Vec::new(),
        });
        Ok(())
    }

    fn set_cell_formula(&mut self, cell_address: Option<&str>, formula: &str) -> LokResult<()> {
        if formula.len() > 8192 || formula.contains('\0') {
            return Err(LokError::InvalidArgument(
                "cell formula length out of bounds or contains NUL".to_owned(),
            ));
        }
        if let Some(addr) = cell_address {
            validate_cell_address(addr)
                .map_err(|err| LokError::UnoCommandRejected(err.to_string()))?;
        }
        let enter_args = Zeroizing::new(
            serde_json::json!({
                "StringName": { "type": "string", "value": formula },
                "DontCommit": { "type": "boolean", "value": false }
            })
            .to_string(),
        );
        validate_uno_command(".uno:EnterString", Some(enter_args.as_str()))
            .map_err(|err| LokError::UnoCommandRejected(err.to_string()))?;
        let doc = self.doc.as_mut().ok_or(LokError::NoDocumentOpen)?;
        if let Some(addr) = cell_address {
            addr.clone_into(&mut doc.active_cell);
        }
        let evaluated = Self::evaluate_mock_formula(&doc.cells, formula);
        let cell_key = doc.active_cell.clone();
        doc.cells
            .insert(cell_key.clone(), Zeroizing::new(evaluated));
        doc.revision = doc.revision.wrapping_add(1);
        let active_part = doc.active_part;

        self.push_event(LokCallbackEvent::CellAddress { address: cell_key });
        self.push_event(LokCallbackEvent::CellFormula {
            formula: Zeroizing::new(formula.to_owned()),
        });
        self.push_event(LokCallbackEvent::InvalidateTiles {
            part: Some(active_part),
            rect_twips: None,
        });
        Ok(())
    }

    fn save_document(&mut self, target_format: LokDocumentFormat) -> LokResult<Zeroizing<Vec<u8>>> {
        let doc = self.doc.as_ref().ok_or(LokError::NoDocumentOpen)?;
        let _ = (doc.format, target_format);
        let mut out = Zeroizing::new(doc.original_bytes.to_vec());
        if !doc.typed_text.is_empty() {
            out.extend_from_slice(b"\n<!--MOCK_EDITED:");
            out.extend_from_slice(doc.typed_text.as_bytes());
            out.extend_from_slice(b"-->");
        }
        for (cell, val) in &doc.cells {
            out.extend_from_slice(b"\n<!--MOCK_CELL:");
            out.extend_from_slice(cell.as_bytes());
            out.push(b'=');
            out.extend_from_slice(val.as_bytes());
            out.extend_from_slice(b"-->");
        }
        Ok(out)
    }

    fn close_document(&mut self) -> LokResult<()> {
        self.doc = None;
        self.events.clear();
        Ok(())
    }

    fn drain_events(&mut self) -> Vec<LokCallbackEvent> {
        self.events.drain(..).collect()
    }
}

#[allow(clippy::too_many_arguments)]
fn paint_deterministic_rgba(
    width: u32,
    height: u32,
    byte_len: usize,
    part: i32,
    revision: u64,
    bold: bool,
    origin_x: i32,
    origin_y: i32,
) -> Zeroizing<Vec<u8>> {
    let mut pixels = Zeroizing::new(vec![0u8; byte_len]);
    let part_salt = u32::try_from(part.max(0)).unwrap_or(0).wrapping_mul(53);
    let rev_salt = u8::try_from(revision & 0xFF).unwrap_or(0);
    let bold_accent: u8 = if bold { 64 } else { 0 };
    let ox = u32::from_ne_bytes(origin_x.to_ne_bytes()) & 0xFF;
    let oy = u32::from_ne_bytes(origin_y.to_ne_bytes()) & 0xFF;

    for y in 0..height {
        for x in 0..width {
            let idx = (usize::try_from(y).unwrap_or(0) * usize::try_from(width).unwrap_or(0)
                + usize::try_from(x).unwrap_or(0))
                * 4;
            if idx + 3 < pixels.len() {
                let r = u8::try_from((x.wrapping_add(part_salt).wrapping_add(ox)) & 0xFF)
                    .unwrap_or(0)
                    .wrapping_add(bold_accent);
                let g = u8::try_from(
                    (y.wrapping_add(part_salt.wrapping_mul(2)).wrapping_add(oy)) & 0xFF,
                )
                .unwrap_or(0);
                let b = rev_salt.wrapping_add(u8::try_from((x ^ y) & 0x7F).unwrap_or(0));
                pixels[idx] = r;
                pixels[idx + 1] = g;
                pixels[idx + 2] = b;
                pixels[idx + 3] = 255;
            }
        }
    }
    pixels
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_engine_handles_writer_calc_impress_and_rejects_dangerous_uno()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut engine = MockLokEngine::new();
        let meta = engine.open_document(LokDocumentFormat::Docx, b"PK\x03\x04mock-docx")?;
        assert_eq!(meta.doc_type, LokDocumentType::Text);

        let tile = engine.render_tile(RenderTileParams {
            part: 0,
            canvas_width_px: 32,
            canvas_height_px: 32,
            tile_pos_x_twips: 0,
            tile_pos_y_twips: 0,
            tile_width_twips: 1440,
            tile_height_twips: 1440,
        })?;
        assert_eq!(tile.rgba_bytes.len(), 32 * 32 * 4);

        engine.post_key_event(LokKeyEventType::KeyInput, i32::from(b'H'), 0)?;
        engine.post_uno_command(".uno:Bold", None)?;
        assert!(engine.post_uno_command(".uno:SaveAs", None).is_err());

        let events = engine.drain_events();
        assert!(events.iter().any(|e| matches!(
            e,
            LokCallbackEvent::StateChanged { command, value }
            if command == ".uno:Bold" && value == "true"
        )));

        // Calc formula evaluation
        let calc_meta = engine.open_document(LokDocumentFormat::Xlsx, b"PK\x03\x04mock-xlsx")?;
        assert_eq!(calc_meta.doc_type, LokDocumentType::Spreadsheet);
        engine.set_cell_formula(Some("A3"), "=SUM(A1:A2)")?;
        let saved = engine.save_document(LokDocumentFormat::Xlsx)?;
        let saved_str = String::from_utf8_lossy(&saved);
        assert!(saved_str.contains("A3=30"));

        // Impress distinct slide previews
        let ppt_meta = engine.open_document(LokDocumentFormat::Pptx, b"PK\x03\x04mock-pptx")?;
        assert_eq!(ppt_meta.parts.len(), 2);
        let p0 = engine.render_part_preview(0, 160, 120)?;
        let p1 = engine.render_part_preview(1, 160, 120)?;
        assert_ne!(p0.rgba_bytes, p1.rgba_bytes);
        engine.close_document()?;
        Ok(())
    }

    #[test]
    fn mock_set_cell_formula_rejects_forbidden_uri_schemes()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut engine = MockLokEngine::new();
        let _ = engine.open_document(LokDocumentFormat::Xlsx, b"PK\x03\x04mock-xlsx")?;
        for payload in [
            "file:///etc/passwd",
            "file:/etc/passwd",
            "fi\tle:///etc/passwd",
            "https://evil.example/exfil",
        ] {
            let res = engine.set_cell_formula(Some("A1"), payload);
            assert!(
                matches!(res, Err(LokError::UnoCommandRejected(_))),
                "expected UnoCommandRejected for formula `{payload}`, got {res:?}"
            );
        }
        Ok(())
    }
}
