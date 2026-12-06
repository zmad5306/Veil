//! Tauri v2 build script for `veil-desktop`.
//!
//! Ensures `ui/dist` exists even during Rust-only workspace checks (`cargo clippy`,
//! `cargo test`) on a fresh checkout before `npm run build` has executed, then
//! invokes `tauri_build::build()` to embed Tauri configuration, capabilities,
//! and platform resources.

use std::fs;
use std::path::Path;

fn emit_rerun_for_dir(dir: &Path) {
    println!("cargo:rerun-if-changed={}", dir.display());
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                emit_rerun_for_dir(&path);
            } else {
                println!("cargo:rerun-if-changed={}", path.display());
            }
        }
    }
}

fn main() {
    let dist_dir = Path::new("ui/dist");
    let index_path = dist_dir.join("index.html");
    if !index_path.exists() {
        println!(
            "cargo:warning=crates/veil-desktop/ui/dist/index.html not found; creating minimal \
             placeholder so Rust workspace checks succeed. Run \
             `npm --prefix crates/veil-desktop/ui ci && npm --prefix crates/veil-desktop/ui run build` \
             (or `make desktop-ui-build`) to bundle the full TypeScript/Vite frontend."
        );
        if fs::create_dir_all(dist_dir).is_ok() {
            let _ = fs::write(
                &index_path,
                "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
                 <title>Veil — Frontend Not Built</title></head><body><main>\
                 <h1>Veil desktop UI is not built yet</h1>\
                 <p>Build the frontend bundle and relaunch:</p>\
                 <pre>npm --prefix crates/veil-desktop/ui ci &amp;&amp; npm --prefix crates/veil-desktop/ui run build\ncargo run -p veil-desktop</pre>\
                 </main></body></html>\n",
            );
        }
    }

    println!("cargo:rerun-if-changed=tauri.conf.json");
    println!("cargo:rerun-if-changed=capabilities");
    println!("cargo:rerun-if-changed=icons");
    emit_rerun_for_dir(dist_dir);

    tauri_build::build();
}
