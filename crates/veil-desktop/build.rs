//! Tauri v2 build script for `veil-desktop`.
//!
//! Ensures `ui/dist` exists even during Rust-only workspace checks (`cargo clippy`,
//! `cargo test`) on a fresh checkout before `npm run build` has executed, then
//! invokes `tauri_build::build()` to embed Tauri configuration, capabilities,
//! and platform resources.

use std::fs;
use std::path::Path;

fn main() {
    let dist_dir = Path::new("ui/dist");
    if !dist_dir.exists() {
        println!(
            "cargo:warning=crates/veil-desktop/ui/dist not found; creating minimal placeholder \
             so Rust workspace checks succeed. Run `npm --prefix crates/veil-desktop/ui run build` \
             to bundle the full TypeScript/Vite frontend."
        );
        if fs::create_dir_all(dist_dir).is_ok() {
            let index_path = dist_dir.join("index.html");
            if !index_path.exists() {
                let _ = fs::write(
                    index_path,
                    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
                     <title>Veil</title></head><body><main>Veil frontend not built yet.</main>\
                     </body></html>\n",
                );
            }
        }
    }

    println!("cargo:rerun-if-changed=tauri.conf.json");
    println!("cargo:rerun-if-changed=capabilities");
    println!("cargo:rerun-if-changed=icons");
    println!("cargo:rerun-if-changed=ui/dist");

    tauri_build::build();
}
