//! Cross-platform integration tests (Linux, macOS, Windows) exercising
//! `WorkerLoop<MockLokEngine>`, `LokWorkerClient`, `MemoryPipePair`, and the
//! real `veil-lok-worker --mock` binary spawned via `OsPipeSandboxExecutor`.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::thread;
use std::time::Duration;

use veil_crypto::PurgeRegistry;
use veil_lok_worker::{
    LOK_IPC_MAX_FRAME_BYTES, LokCallbackEvent, LokDocumentFormat, LokDocumentType, LokError,
    LokKeyEventType, LokMouseEventType, LokTextSelectionType, LokWorkerClient,
    MAX_TILE_DIMENSION_PX, MockLokEngine, MouseEventParams, RenderTileParams, WorkerLoop,
    lok_default_sandbox_policy,
};
use veil_sandbox::{
    MemoryPipeConfig, MemoryPipePair, OsPipeSandboxExecutor, SandboxExecutor, SandboxSpawnSpec,
};

fn assert_non_uniform_rgba(rgba: &[u8]) {
    assert_ne!(rgba.len(), 0);
    assert_eq!(rgba.len() % 4, 0);
    let unique: HashSet<[u8; 4]> = rgba
        .chunks_exact(4)
        .map(|c| [c[0], c[1], c[2], c[3]])
        .collect();
    assert!(
        unique.len() > 2,
        "expected non-uniform RGBA tile with >2 colors, got {}",
        unique.len()
    );
}

#[test]
fn in_process_os_memory_pipe_pair_full_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
    let config = MemoryPipeConfig {
        max_frame_bytes: LOK_IPC_MAX_FRAME_BYTES,
        queue_depth: 32,
        io_timeout: Duration::from_secs(15),
    };
    let pair = MemoryPipePair::new_os_pair(config)?;
    let parent_chan = pair.parent;
    let mut worker_chan = pair.child;

    let worker_thread = thread::spawn(move || {
        let mut loop_runner = WorkerLoop::new(MockLokEngine::new(), LOK_IPC_MAX_FRAME_BYTES);
        loop_runner.run_channel(&mut worker_chan)
    });

    let mut client = LokWorkerClient::new(parent_chan);

    // 1. Open Writer document & render non-uniform tile
    let meta = client.open_document(LokDocumentFormat::Docx, b"PK\x03\x04test-docx".to_vec())?;
    assert_eq!(meta.doc_type, LokDocumentType::Text);
    assert_eq!(meta.parts.len(), 1);
    assert_eq!(meta.active_part, 0);

    let tile_before = client.render_tile(RenderTileParams {
        part: 0,
        canvas_width_px: 64,
        canvas_height_px: 64,
        tile_pos_x_twips: 0,
        tile_pos_y_twips: 0,
        tile_width_twips: 3840,
        tile_height_twips: 3840,
    })?;
    assert_eq!(tile_before.width, 64);
    assert_eq!(tile_before.height, 64);
    assert_non_uniform_rgba(&tile_before.rgba_bytes);

    // 2. Key/mouse/selection/zoom/UNO commands + callbacks
    client.set_client_zoom(256, 256, 3840, 3840)?;
    client.post_mouse_event(MouseEventParams {
        event_type: LokMouseEventType::MouseButtonDown,
        x_twips: 1600,
        y_twips: 1600,
        count: 1,
        buttons: 1,
        modifier: 0,
    })?;
    for ch in "Hello Veil".chars() {
        client.post_key_event(LokKeyEventType::KeyInput, i32::from(ch as u8), 0)?;
        client.post_key_event(LokKeyEventType::KeyUp, i32::from(ch as u8), 0)?;
    }
    client.post_uno_command(".uno:Bold", None)?;
    client.select_text(LokTextSelectionType::Start, 1440, 1440)?;
    client.reset_selection()?;

    let events = client.poll_and_drain_events()?;
    assert!(
        events
            .iter()
            .any(|e| matches!(e, LokCallbackEvent::InvalidateTiles { .. }))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, LokCallbackEvent::InvalidateVisibleCursor { .. }))
    );
    assert!(events.iter().any(|e| matches!(
        e,
        LokCallbackEvent::StateChanged { command, value }
        if command == ".uno:Bold" && value == "true"
    )));

    // 3. Save document and confirm typed edit persisted
    let saved = client.save_document(LokDocumentFormat::Docx)?;
    assert!(String::from_utf8_lossy(&saved).contains("Hello Veil"));

    // 4. Oversized tile rejected fail-closed
    let oversized = client.render_tile(RenderTileParams {
        part: 0,
        canvas_width_px: MAX_TILE_DIMENSION_PX + 1,
        canvas_height_px: 64,
        tile_pos_x_twips: 0,
        tile_pos_y_twips: 0,
        tile_width_twips: 3840,
        tile_height_twips: 3840,
    });
    assert!(oversized.is_err());

    // 5. Close & clean shutdown
    client.close_document()?;
    assert!(matches!(
        client.save_document(LokDocumentFormat::Docx),
        Err(LokError::NoDocumentOpen)
    ));
    client.shutdown()?;

    let worker_res = worker_thread.join().map_err(|_| "worker thread panicked")?;
    worker_res?;
    Ok(())
}

#[test]
fn sandboxed_mock_binary_enforces_uno_guard_calc_and_impress()
-> Result<(), Box<dyn std::error::Error>> {
    let bin_path = env!("CARGO_BIN_EXE_veil-lok-worker");
    let executor = OsPipeSandboxExecutor::new().with_io_timeout(Duration::from_secs(30));
    let policy = lok_default_sandbox_policy();
    let purge_registry = PurgeRegistry::new();
    let spec = SandboxSpawnSpec::new(bin_path, "veil-lok-worker-mock-test").with_args(["--mock"]);

    let process = executor.spawn(spec, &policy, &purge_registry)?;
    let mut client = LokWorkerClient::from_process(process);

    // Calc workflow
    let xlsx_meta =
        client.open_document(LokDocumentFormat::Xlsx, b"PK\x03\x04mock-xlsx".to_vec())?;
    assert_eq!(xlsx_meta.doc_type, LokDocumentType::Spreadsheet);
    assert_eq!(xlsx_meta.parts.len(), 2);

    client.set_cell_formula(Some("A3"), "=SUM(A1:A2)")?;
    let calc_events = client.poll_and_drain_events()?;
    assert!(calc_events.iter().any(|e| matches!(
        e,
        LokCallbackEvent::CellAddress { address } if address == "A3"
    )));
    assert!(calc_events.iter().any(|e| matches!(
        e,
        LokCallbackEvent::CellFormula { formula } if formula.as_str() == "=SUM(A1:A2)"
    )));
    let saved_xlsx = client.save_document(LokDocumentFormat::Xlsx)?;
    assert!(String::from_utf8_lossy(&saved_xlsx).contains("A3=30"));

    // Prove worker itself rejects dangerous UNO commands even when bypassing client pre-check
    for forbidden in [
        ".uno:SaveAs",
        ".UNO:SAVEAS",
        ".uno:SaveAs?URL=file:///tmp/exfil.xlsx",
        ".uno:Print",
        ".uno:PrintDefault",
        ".uno:RunMacro",
        ".uno:Open",
        ".uno:ExportToPDF",
        ".uno:BasicIDEAppear",
        ".uno:OpenHyperlinkOnCursor",
        ".uno:UnknownHostEscape",
    ] {
        let res = client.post_uno_command_raw(forbidden, None);
        assert!(
            matches!(res, Err(LokError::UnoCommandRejected(_))),
            "expected worker UnoCommandRejected for `{forbidden}`, got {res:?}"
        );
    }

    // Impress workflow: switch slides & render distinct previews
    let pptx_meta =
        client.open_document(LokDocumentFormat::Pptx, b"PK\x03\x04mock-pptx".to_vec())?;
    assert_eq!(pptx_meta.doc_type, LokDocumentType::Presentation);
    assert_eq!(pptx_meta.parts.len(), 2);

    let preview0 = client.render_part_preview(0, 240, 180)?;
    let switched = client.set_part(1)?;
    assert_eq!(switched.active_part, 1);
    let (parts, active_part) = client.get_parts()?;
    assert_eq!(parts.len(), 2);
    assert_eq!(active_part, 1);
    let preview1 = client.render_part_preview(1, 240, 180)?;

    assert_non_uniform_rgba(&preview0.rgba_bytes);
    assert_non_uniform_rgba(&preview1.rgba_bytes);
    assert_ne!(preview0.rgba_bytes, preview1.rgba_bytes);

    let exit = client.shutdown_and_reap()?;
    assert!(
        exit.reaped,
        "worker process must be cleanly reaped: {exit:?}"
    );
    Ok(())
}
