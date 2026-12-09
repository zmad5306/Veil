# Supply-Chain Security, Verifiable Releases & Signing Policy

> **Traceability:** Issues `#127` (*Rust, npm & GitHub Actions Supply-Chain Hardening*) and `#128` (*Verifiable Release Pipeline, CycloneDX SBOMs, SLSA Build Provenance & Signing Policy*); complements [ADR-003 (Post-Quantum Hybrid KEM)](../adr/ADR-003-post-quantum-hybrid-kem.md), [macOS App Sandbox & Secure Enclave](../sandbox/macos-sandbox-and-secure-enclave.md), [Windows AppContainer & VBS](../sandbox/windows-sandbox-and-vbs.md), and [Linux Sandbox & MAC](../sandbox/linux-sandbox-and-mac.md).

This document defines Veil's end-to-end software supply-chain controls, isolated verifiable release pipeline (`.github/workflows/release.yml`), platform code-signing procedures (macOS, Windows, Linux), offline auto-updater key custody policy, end-user/enterprise verification runbook, and `cargo-vet` adoption roadmap.

For a zero-knowledge client, a compromised dependency, build script, CI cache, or release pipeline can exfiltrate plaintext or cryptographic keys before client-side encryption ever occurs. Every control below is designed to **fail closed** with zero silent downgrade or unverified fallback.

---

## 1. Supply-Chain Threat Model & Defense-in-Depth Controls

Veil layers independent controls across dependency resolution, build execution, CI/CD governance, and release distribution:

| Threat Vector | Concrete Risk to Veil | Repository Control | Enforcement Mechanism |
| --- | --- | --- | --- |
| **Compromised / Vulnerable Rust Crate** | Known CVE, yanked release, or unmaintained/unsound crate compiled into `veil-cli`, `veil-desktop`, `veil-lok-worker`, or `veil-server`. | `deny.toml` (`[advisories]`), `.cargo/audit.toml` | `cargo deny --locked check` (`yanked = "deny"`, `unmaintained = "all"`, `unsound = "all"`) and `cargo audit --deny warnings` enforced uniformly in `.github/workflows/ci.yml` (`supply-chain-audit`), `.github/workflows/release.yml` (`security-gates`), and `Makefile` (`make audit-deps`). Any temporary transitive ignore requires an explicit justification and expiration date. |
| **Cryptographic Crate Confusion / Duplication** | Silent duplicate versions of critical cryptographic crates causing inconsistent verification or missed security fixes. | `deny.toml` (`[bans]`) | `wildcards = "deny"`, `allow-wildcard-paths = true` (with `publish = false` across workspace crates), and per-crate `deny-multiple-versions = true` for `fips203`, `aes-gcm`, `chacha20poly1305`, `x25519-dalek`, `ed25519-dalek`, `argon2`, `hkdf`, `sha2` (with compile-time proc-macro `sha2@0.11.0` restricted via `wrappers = ["tauri-codegen"]` and `skip-tree` so all runtime crates share a single `sha2` version), `aes`, `ghash`, `zeroize`, `rustls`, and `ring`. |
| **Rogue Registry / Git Override / License Drift** | Dependency hijacked via third-party registry, mutable git URL, or incompatible license. | `deny.toml` (`[sources]`, `[licenses]`) | `unknown-registry = "deny"`, `unknown-git = "deny"`, `allow-registry = ["https://github.com/rust-lang/crates.io-index"]`, minimal verified SPDX allow-list (`MIT`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib`, `CDLA-Permissive-2.0`) plus crate-scoped `MPL-2.0` exceptions for existing Tauri transitive crates only. |
| **Compiler / Lockfile Drift** | Silent `Cargo.lock` mutation or floating Rust toolchain introducing unreviewed code or behavior changes. | `rust-toolchain.toml`, `Cargo.lock` | Exact toolchain pin (`channel = "1.100.1"` with `rustfmt` and `clippy`) read directly from `rust-toolchain.toml` across CI and release workflows, mandatory `--locked` on every Cargo command in `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `Makefile` (`audit-deps`), and `scripts/verify-memory-scrubbing.sh`, plus `git diff --exit-code -- Cargo.lock` verification immediately after `cargo cyclonedx`. |
| **Malicious npm Lifecycle Scripts / Range Drift** | `postinstall` script exfiltrating credentials or tampering with bundled desktop UI assets. | `crates/veil-desktop/ui/package.json`, `package-lock.json`, `Makefile` | Exact pinned versions (zero `^`/`~` ranges), mandatory `npm --prefix crates/veil-desktop/ui ci --ignore-scripts`, `npm audit --audit-level=high`, and fail-closed verification in `release.yml` that `ui/dist/index.html` is a real Vite bundle (never the `build.rs` placeholder). |
| **GitHub Actions Tag Hijacking / Token Over-Privilege** | Mutable action tags (`@v4`) or over-privileged `GITHUB_TOKEN` compromising builds or releases. | `.github/workflows/ci.yml`, `.github/workflows/release.yml` | Every `uses:` pinned to an immutable 40-character commit SHA verified via `gh api` with inline `# <version>` comments; `persist-credentials: false` on every `actions/checkout`; deny-by-default `permissions: {}` in `release.yml` (`contents: read` in `ci.yml`); zero `${{ ... }}` direct interpolation inside `run:` shell blocks. |
| **Freshly Hijacked Upstream Package (Day-0 Supply-Chain Attack)** | Automated dependency bump pulling a newly compromised release within hours of publication. | `.github/dependabot.yml` | Dependabot v2 covering `cargo`, `npm` (`/crates/veil-desktop/ui`), and `github-actions` configured for security-alerts-only (`open-pull-requests-limit: 0` disables routine version-update PRs while keeping CVE security PRs active), ignoring `version-update:semver-major`, and grouping `minor`/`patch` updates per ecosystem with `cooldown: { default-days: 7 }` if routine updates are ever re-enabled. |
| **Unreviewed Dependency or CI Policy Tampering** | Subtle edits to `Cargo.lock`, `deny.toml`, `scripts/`, or workflows bypassing security review. | `.github/CODEOWNERS` | Mandatory review ownership (`@zmad5306`) covering `Cargo.toml`, `Cargo.lock`, `crates/*/Cargo.toml`, `deny.toml`, `.cargo/audit.toml`, `rust-toolchain.toml`, `crates/veil-desktop/ui/package*.json`, `scripts/`, and `.github/`. |
| **PR Cache Poisoning Reaching Release Binaries** | Untrusted pull request poisoning a shared Cargo or npm cache that is later consumed by a tagged release build. | `.github/workflows/release.yml` | Complete isolation from PR caches: `Swatinem/rust-cache` is **forbidden** in `release.yml`, `actions/setup-node` omits `cache:` and explicitly sets `package-manager-cache: false`, and `CARGO_INCREMENTAL=0` ensures clean builds. |
| **Unaudited `unsafe` Blocks / Over-Privileged macOS Entitlements** | Memory-safety boundary bypass or sandbox escape embedded into release binaries. | `scripts/audit-unsafe.sh`, `scripts/verify-macos-entitlements.sh` | Mandatory pre-release gates in `release.yml`, plus binary-level `codesign` entitlement verification on macOS release builds. |
| **Opaque Release Artifacts / Tampered Mirrors** | End users unable to prove a downloaded binary came from a reviewed commit or inspect its compiled dependencies. | `.github/workflows/release.yml` | `cargo auditable build --release --locked` embeds dependency trees in binaries; CycloneDX 1.5 SBOMs emitted for Rust + Desktop UI; `SHA256SUMS` generated & verified; GitHub SLSA Build Provenance attestations minted via `actions/attest-build-provenance`. |

### 1.1 Isolated Release Pipeline Architecture (`.github/workflows/release.yml`)

The release workflow runs on version tags (`v*`) and supports safe manual `workflow_dispatch` dry-runs (`dry_run: true`, default) without publishing a GitHub Release or requiring Apple/Windows commercial signing secrets:

1. **`security-gates` (`permissions: { contents: read }`):** Sanitizes the version label (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`), then runs `cargo deny --locked check`, `cargo audit --deny warnings`, `npm ci --ignore-scripts`, `npm audit --audit-level=high`, `npm test`, `bash scripts/audit-unsafe.sh`, and `bash scripts/verify-macos-entitlements.sh --manifest-only`.
2. **`build-artifacts` (`permissions: { contents: read }`, matrix: `linux-x86_64`, `macos-aarch64`, `windows-x86_64`):** Builds the Vite UI with `--ignore-scripts`, asserts `ui/dist/index.html` is not the placeholder and `ui/dist/assets` is non-empty, compiles `veil-cli`, `veil-desktop`, `veil-lok-worker`, and `veil-server` via `cargo auditable build --release --locked` with zero PR cache reuse, verifies macOS binary entitlements, and packages platform archives alongside `crates/veil-sandbox/profiles/` (using deterministic GNU `tar` with `SOURCE_DATE_EPOCH` + `gzip -n` on Linux, BSD `tar` on macOS, and `.zip` on Windows).
3. **`sbom` (`permissions: { contents: read }`):** Generates deterministic CycloneDX 1.5 JSON SBOMs for both the Rust workspace (`veil-rust-workspace.cdx.json` via pinned `cargo-cyclonedx@0.5.10` with `SOURCE_DATE_EPOCH` and post-run `git diff --exit-code -- Cargo.lock`) and Desktop UI (`veil-desktop-ui.cdx.json` via `npm sbom --sbom-format=cyclonedx --omit=dev`), validating both schemas with `jq`.
4. **`checksums-and-attest` (`permissions: { contents: read, id-token: write, attestations: write }`):** Asserts all 5 expected release assets are present, produces and verifies deterministic `LC_ALL=C`-sorted `SHA256SUMS`, mints GitHub SLSA Build Provenance attestations (`actions/attest-build-provenance`) covering all archives, SBOMs, and `SHA256SUMS` unconditionally on `v*` tag releases (and only when `attest_dry_run=true` is explicitly requested on `workflow_dispatch` dry-runs so routine dry-runs do not pollute the repository's public Attestations tab), and uploads the consolidated `veil-release-bundle` workflow artifact.
5. **`publish-release` (`permissions: { contents: write }`, strictly gated `github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')`):** Re-verifies `sha256sum -c SHA256SUMS` and publishes the GitHub Release via built-in `gh release create --verify-tag`. This job is **never** executed during `workflow_dispatch` dry-runs.

---

## 2. macOS Release Signing & Notarization

Production macOS releases **MUST** be signed with an Apple **Developer ID Application** certificate, enable Hardened Runtime (`--options runtime`), embed Veil's minimal App Sandbox entitlements, pass `scripts/verify-macos-entitlements.sh`, and be notarized and stapled via Apple's notary service before public distribution.

> **Dry-Run & Unsigned CI Behavior:** In `.github/workflows/release.yml`, macOS builds without commercial Apple signing secrets apply ad-hoc signatures (`codesign --force --sign - --entitlements ...`) strictly so `scripts/verify-macos-entitlements.sh --binary` verifies the exact embedded XML entitlement plists on every run. Ad-hoc signatures are **never** sufficient for Gatekeeper-trusted public distribution.

### 2.1 Entitlement Manifests & Seatbelt Policy

Every macOS binary MUST use only its role-specific manifest (see [macOS App Sandbox & Secure Enclave](../sandbox/macos-sandbox-and-secure-enclave.md)):

| Binary / Bundle | Entitlements File | Permitted Keys | Seatbelt Companion |
| --- | --- | --- | --- |
| `veil-desktop` (or `Veil.app`) | `crates/veil-sandbox/profiles/macos/veil-desktop.entitlements` | `com.apple.security.app-sandbox = true`, `com.apple.security.network.client = true` | N/A |
| `veil-lok-worker` (helper) | `crates/veil-sandbox/profiles/macos/veil-helper.entitlements` | `com.apple.security.app-sandbox = true`, `com.apple.security.inherit = true` | `crates/veil-sandbox/profiles/macos/veil-helper.sb` |

Hardened Runtime exceptions (`com.apple.security.cs.allow-jit`, `allow-unsigned-executable-memory`, `disable-library-validation`, `get-task-allow`, `files.*`, `temporary-exception.*`) are **strictly forbidden** and fail closed in `scripts/verify-macos-entitlements.sh`.

### 2.2 Signing, Verification, Notarization & Stapling Commands

```bash
# 0. Audit entitlement manifests and Seatbelt profile prior to signing
bash scripts/verify-macos-entitlements.sh --manifest-only

# 1. Sign binaries with Developer ID Application, Hardened Runtime, and RFC 3161 secure timestamp
export MACOS_SIGNING_IDENTITY="Developer ID Application: <Org Name> (<TEAM_ID>)"

codesign --force --options runtime --timestamp \
  --sign "${MACOS_SIGNING_IDENTITY}" \
  --entitlements crates/veil-sandbox/profiles/macos/veil-helper.entitlements \
  target/release/veil-lok-worker

codesign --force --options runtime --timestamp \
  --sign "${MACOS_SIGNING_IDENTITY}" \
  --entitlements crates/veil-sandbox/profiles/macos/veil-desktop.entitlements \
  target/release/veil-desktop

codesign --force --options runtime --timestamp \
  --sign "${MACOS_SIGNING_IDENTITY}" \
  target/release/veil-cli

codesign --force --options runtime --timestamp \
  --sign "${MACOS_SIGNING_IDENTITY}" \
  target/release/veil-server

# 2. Fail-closed verification of embedded entitlements and signature chains
bash scripts/verify-macos-entitlements.sh --binary target/release/veil-desktop --role desktop
bash scripts/verify-macos-entitlements.sh --binary target/release/veil-lok-worker --role helper
codesign --verify --deep --strict --verbose=2 target/release/veil-desktop
codesign --verify --deep --strict --verbose=2 target/release/veil-lok-worker

# 3. Package for Apple Notarization (use .app/.dmg or ditto zip for app bundles)
ditto -c -k --keepParent Veil.app Veil-macos-aarch64-notarize.zip

# 4. Submit to Apple Notary Service (using an App Store Connect API key profile stored in Keychain)
xcrun notarytool submit Veil-macos-aarch64-notarize.zip \
  --keychain-profile "veil-notarytool-profile" \
  --wait

# 5. Staple the notarization ticket to the .app / .dmg and verify Gatekeeper assessment
xcrun stapler staple Veil.app
xcrun stapler validate Veil.app
spctl --assess --type exec --verbose=4 Veil.app
```

> **Credential Custody:** Developer ID `.p12` certificates and App Store Connect API keys MUST be scoped exclusively to a protected GitHub Environment (`release-signing`) with mandatory manual reviewer approval — NEVER exposed to pull request workflows or unprotected branches.

---

## 3. Windows Authenticode & Azure Trusted Signing

Production Windows binaries (`veil-cli.exe`, `veil-desktop.exe`, `veil-lok-worker.exe`, `veil-server.exe`, and any future MSI/NSIS installer) **MUST** be signed with **Authenticode** using **Microsoft Azure Trusted Signing** (recommended) or an HSM-backed Extended Validation (EV) code-signing certificate, with SHA-256 file digests and RFC 3161 timestamping.

### 3.1 Azure Trusted Signing Procedure

Azure Trusted Signing eliminates local `.pfx` private key files by executing signing operations inside Microsoft-managed FIPS 140-2 Level 3 HSMs via short-lived OIDC / Entra ID credentials scoped to a protected release environment.

```powershell
# Example using Windows SDK signtool.exe with Azure Trusted Signing dlib
# (metadata.json specifies Endpoint, CodeSigningAccountName, CertificateProfileName)
$binaries = @(
  "target\release\veil-cli.exe",
  "target\release\veil-desktop.exe",
  "target\release\veil-lok-worker.exe",
  "target\release\veil-server.exe"
)

foreach ($bin in $binaries) {
  & signtool.exe sign /v /debug `
    /fd SHA256 `
    /tr "http://timestamp.acs.microsoft.com" `
    /td SHA256 `
    /dlib "$env:TRUSTED_SIGNING_DLIB_PATH\Azure.CodeSigning.Dlib.dll" `
    /dmdf "signing\azure-trusted-signing-metadata.json" `
    $bin
  if ($LASTEXITCODE -ne 0) { throw "Authenticode signing failed for $bin" }

  # Verify signature chain and RFC 3161 timestamp immediately
  & signtool.exe verify /pa /v $bin
  if ($LASTEXITCODE -ne 0) { throw "Authenticode verification failed for $bin" }
}
```

PowerShell verification on end-user or enterprise hosts:

```powershell
Get-AuthenticodeSignature .\veil-desktop.exe |
  Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate
```

### 3.2 Microsoft Defender SmartScreen Reputation Notes

- **Azure Trusted Signing / EV Certificates:** Azure Trusted Signing and EV Authenticode certificates provide immediate or accelerated SmartScreen reputation compared to standard OV certificates, which otherwise trigger "Windows protected your PC" warnings on every new binary hash until download volume accumulates.
- **Timestamping Is Mandatory:** Without `/tr <RFC3161-TSA> /td SHA256`, Authenticode signatures become invalid once the short-lived signing certificate expires (Azure Trusted Signing leaf certificates rotate every 3 days).
- **GUI Subsystem Note:** Release builds of `veil-desktop.exe` set `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` (`crates/veil-desktop/src/main.rs:4`), suppressing console flash windows during launch.

### 3.3 Windows `AppContainer` NTFS ACL Requirement

When deploying or installing Veil on Windows, `veil-lok-worker.exe` runs inside a zero-capability Windows `AppContainer` (see [Windows AppContainer & VBS](../sandbox/windows-sandbox-and-vbs.md)):

- The installation/runtime directory containing `veil-lok-worker.exe` and any read-only runtime assets **MUST** grant `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) **Read & Execute** (`(OI)(CI)(RX)`) — and **NEVER** Write permissions:
  ```powershell
  icacls "C:\Program Files\Veil" /grant "*S-1-15-2-1:(OI)(CI)(RX)"
  ```
- Standard `C:\Program Files\Veil` installs inherit `ALL APPLICATION PACKAGES:(RX)` automatically; portable archive extractions outside `Program Files` must apply the ACL above (or let Veil invoke `veil_sandbox::windows::grant_all_app_packages_read_execute`).

---

## 4. Linux GPG Release Signing

Linux release archives (`veil-<version>-linux-x86_64.tar.gz`), CycloneDX SBOMs, and the unified `SHA256SUMS` manifest are attested via GitHub SLSA Build Provenance in `.github/workflows/release.yml`, and official releases SHOULD additionally ship a detached ASCII-armored GPG signature (`SHA256SUMS.asc`) produced with a hardware-backed maintainer signing subkey.

### 4.1 Key Architecture & Custody

- **Offline Primary Certify Key (`[C]`):** Generated on an air-gapped machine (Ed25519 / cv25519 or RSA-4096), stored strictly on encrypted offline media in physical custody, never imported onto networked hosts or CI runners.
- **Hardware-Backed Signing Subkey (`[S]`):** Bound to a physical OpenPGP smartcard (YubiKey 5 / Nitrokey 3) requiring physical touch (`touch-policy = fixed`) and PIN entry for every release signature, with a 1–2 year expiration renewed via the offline primary key.
- **Public Key Distribution:** Publish the armored public key (`veil-release-signing-key.asc`) and full 40-hex-character fingerprint on the repository releases page, WKD (`openpgpkey.<domain>`), and `keys.openpgp.org`.

### 4.2 Maintainer Signing & User Verification Commands

```bash
# Maintainer: after independently verifying SLSA provenance & SHA256SUMS locally
sha256sum -c SHA256SUMS
gpg --local-user "<VEIL_SIGNING_SUBKEY_FPR>" \
    --digest-algo SHA256 \
    --armor \
    --detach-sign \
    --output SHA256SUMS.asc \
    SHA256SUMS

# Verify detached signature before uploading SHA256SUMS.asc to the GitHub Release
gpg --verify SHA256SUMS.asc SHA256SUMS
```

```bash
# End user / enterprise verifier:
gpg --import veil-release-signing-key.asc
gpg --fingerprint "<EXPECTED_40_CHAR_FINGERPRINT>"
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS
```

---

## 5. Offline / Hardware-Backed Ed25519 Auto-Updater Key Custody Policy

### 5.1 Current Auto-Updater Posture

As of this release, **Veil ships zero auto-updater functionality**:

- `crates/veil-desktop/tauri.conf.json` sets `"bundle": { "active": false }` and defines zero `plugins.updater` configuration.
- `crates/veil-desktop/Cargo.toml` and `crates/veil-desktop/ui/package.json` include **no** `tauri-plugin-updater` or `@tauri-apps/plugin-updater` dependencies.
- Upgrades are performed explicitly by downloading and cryptographically verifying signed release artifacts (Section 6).

### 5.2 Mandatory Policy Before Any Future Auto-Updater Adoption

Because a compromised auto-updater signing key enables silent remote code execution across every desktop client (defeating zero-knowledge encryption at the endpoint), **all** of the following invariants are **mandatory** before `tauri-plugin-updater` or any equivalent updater may be merged into Veil:

1. **Zero CI Storage of Updater Private Keys:** The Ed25519 updater signing private key **MUST NEVER** be stored in GitHub Actions secrets, CI environment variables, cloud KMS endpoints reachable by routine CI jobs, or developer workstations.
2. **Offline / Hardware-Backed Key Custody:** The Ed25519 private key **MUST** be generated on an air-gapped signing host or inside a hardware security module (FIPS 140-3 HSM / YubiHSM / offline hardware token) with encrypted Shamir secret-shared or physical dual-custody backup.
3. **Two-Stage Air-Gapped Signing Ceremony (Dual Control):**
   - **Stage 1 (Automated CI):** `.github/workflows/release.yml` produces deterministic binaries, CycloneDX SBOMs, `SHA256SUMS`, and GitHub SLSA Build Provenance attestations on a clean isolated runner.
   - **Stage 2 (Offline Human Sign-Off):** Two designated release maintainers independently verify `gh attestation verify` against the exact signed Git tag and commit SHA on `main`, confirm `SHA256SUMS` and `scripts/verify-macos-entitlements.sh`, transfer the manifest digest to the offline signing station, and produce the Ed25519 updater signature (`*.sig` / `latest.json`) only after dual-control sign-off.
4. **Pinned Public Key & CODEOWNERS Protection:** The Ed25519 public key embedded in `crates/veil-desktop/tauri.conf.json` MUST be guarded by `.github/CODEOWNERS` and signed commit requirements on `main`.
5. **Key Rotation & Emergency Revocation:**
   - **Planned rotation:** Support a dual-public-key transition release shipping both the current and successor Ed25519 public keys before retiring the predecessor key.
   - **Compromise / revocation:** Immediately revoke the compromised key via an out-of-band security advisory, invalidate the update manifest endpoint, issue a manually verified bootstrap release containing a freshly generated offline Ed25519 root key, and audit all releases signed since the last verified ceremony.

---

## 6. End-User & Enterprise Verification Runbook

Enterprise security teams and end users can independently verify every Veil release artifact across five independent trust layers before executing a single binary.

### 6.1 Verify GitHub SLSA Build Provenance Attestations (`gh attestation verify`)

Requires GitHub CLI (`gh` >= 2.49). Replace `<TAG>` (e.g., `v0.1.0`) and `<ARCHIVE>` with the downloaded release file:

```bash
export TAG="v0.1.0"
export ARCHIVE="veil-${TAG}-linux-x86_64.tar.gz"

# Verify SLSA Build Provenance against repository, exact release workflow, and exact Git tag
gh attestation verify "${ARCHIVE}" \
  --repo zmad5306/Veil \
  --signer-workflow "zmad5306/Veil/.github/workflows/release.yml" \
  --source-ref "refs/tags/${TAG}"

# Verify provenance of SHA256SUMS and both CycloneDX SBOMs as well
for asset in SHA256SUMS veil-rust-workspace.cdx.json veil-desktop-ui.cdx.json; do
  gh attestation verify "${asset}" \
    --repo zmad5306/Veil \
    --signer-workflow "zmad5306/Veil/.github/workflows/release.yml" \
    --source-ref "refs/tags/${TAG}"
done
```

For air-gapped enterprise environments, export the attestation bundle on an internet-connected staging host (`gh attestation download "${ARCHIVE}" --repo zmad5306/Veil`) and verify offline with `gh attestation verify "${ARCHIVE}" --bundle <bundle.jsonl> --repo zmad5306/Veil --custom-trusted-root <trusted_root.jsonl>`.

### 6.2 Verify `SHA256SUMS` (and Optional GPG Signature)

```bash
# Linux (GNU coreutils) / macOS
gpg --verify SHA256SUMS.asc SHA256SUMS   # if detached GPG signature is attached
sha256sum -c --ignore-missing SHA256SUMS
# On stock macOS without GNU coreutils, use:
# shasum -a 256 -c --ignore-missing SHA256SUMS
```

```powershell
# Windows (PowerShell)
Get-Content .\SHA256SUMS | ForEach-Object {
  $expected, $file = $_ -split '\s+', 2
  if (Test-Path $file) {
    $actual = (Get-FileHash -Algorithm SHA256 -Path $file).Hash.ToLower()
    if ($actual -ne $expected.ToLower()) { throw "HASH MISMATCH for $file" }
    Write-Output "OK: $file"
  }
}
```

### 6.3 Inspect Embedded `cargo auditable` Binary Metadata

Every Rust release binary (`veil-cli`, `veil-desktop`, `veil-lok-worker`, `veil-server`) is compiled with `cargo auditable build --release --locked`, embedding a compressed JSON dependency manifest inside the executable (`.dep-v0` section):

```bash
# Install rust-audit-info (or use cargo audit bin)
cargo install --locked rust-audit-info

# Extract and inspect the exact crate tree compiled into a release binary
rust-audit-info ./veil-desktop | jq '{
  format: .format,
  package_count: (.packages | length),
  crypto_crates: [.packages[] | select(.name | IN("fips203","aes-gcm","x25519-dalek","argon2","zeroize","rustls","ring")) | {name, version}]
}'

# Audit a compiled binary directly against the RustSec Advisory DB (no Cargo.lock needed)
cargo audit bin ./veil-desktop ./veil-cli ./veil-lok-worker ./veil-server
```

### 6.4 Inspect & Scan CycloneDX SBOMs

```bash
# Inspect Rust workspace SBOM summary
jq '{
  bomFormat,
  specVersion,
  timestamp: .metadata.timestamp,
  root: .metadata.component.name,
  component_count: (.components | length)
}' veil-rust-workspace.cdx.json

# Inspect Desktop UI runtime SBOM summary (devDependencies omitted)
jq '{
  bomFormat,
  specVersion,
  root: .metadata.component.name,
  components: [.components[] | {name, version, purl}]
}' veil-desktop-ui.cdx.json

# Scan SBOMs for vulnerabilities with OSV-Scanner or Grype
osv-scanner scan --sbom=veil-rust-workspace.cdx.json
osv-scanner scan --sbom=veil-desktop-ui.cdx.json
```

### 6.5 Reproducible-Build Independent Verification Steps

> **Binary-Level vs. Archive-Level Reproducibility:**
> - **Archive-level determinism:** Linux `.tar.gz` archives are packaged with GNU `tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 --numeric-owner` piped through `gzip -n` (derived from `git log -1 --format=%ct`), making archive entry order, timestamps, ownership metadata, and gzip headers deterministic for identical input files. macOS uses BSD `tar` (`tar -czf`) and Windows uses PowerShell `Compress-Archive`, which do not normalize all archive timestamps/metadata across hosts.
> - **Binary-level determinism:** Release builds disable incremental compilation (`CARGO_INCREMENTAL=0`) and lock all Cargo/npm inputs (`--locked`, `npm ci --ignore-scripts`), but bit-for-bit identical native executables across independent machines still require matching the exact OS/linker/SDK image, build directory path (or `--remap-path-prefix`), and signing step (macOS ad-hoc/Developer ID signatures and Windows Authenticode signatures intentionally mutate the signed binary). For cross-host verification, compare the canonical embedded `rust-audit-info` dependency tree, CycloneDX SBOMs, and GitHub SLSA Build Provenance attestations alongside binary hashes when rebuilding in a matching environment.

Auditors wishing to independently rebuild from source and compare against a published release:

```bash
# 1. Clone and check out the exact verified release tag
git clone https://github.com/zmad5306/Veil.git
cd Veil
git checkout --detach "refs/tags/${TAG}"
git rev-parse HEAD   # Compare with commit SHA recorded in SLSA provenance attestation

# 2. Verify pinned toolchain versions match CI/release exactly
rustc --version      # Expected: rustc 1.100.1 (from rust-toolchain.toml)
node --version       # Expected: v22.23.5

# 3. Rebuild frontend with zero lifecycle scripts & verify non-placeholder bundle
npm --prefix crates/veil-desktop/ui ci --ignore-scripts
npm --prefix crates/veil-desktop/ui run build
! grep -q "Veil — Frontend Not Built" crates/veil-desktop/ui/dist/index.html

# 4. Rebuild Rust release binaries with identical flags
CARGO_INCREMENTAL=0 cargo auditable build --release --locked \
  --bin veil-cli --bin veil-desktop --bin veil-lok-worker --bin veil-server

# 5. Compare embedded dependency graphs and binary hashes
diff -u <(rust-audit-info ./downloaded/veil-cli | jq -S .) \
        <(rust-audit-info ./target/release/veil-cli | jq -S .)
```

---

## 7. `cargo-vet` Adoption Roadmap

While `cargo-deny` and `cargo-audit` block known CVEs, yanked crates, disallowed licenses, and duplicate crypto versions, **`cargo-vet`** adds human cryptographic-trust verification — ensuring every third-party crate version in `Cargo.lock` has been audited either by Veil maintainers or by trusted upstream organizations.

### 7.1 Phased Migration Plan

| Phase | Milestone | Scope & Exit Criteria |
| --- | --- | --- |
| **Phase 1: Bootstrap & Trusted Imports** | Initialize `supply-chain/` | Run `cargo vet init`, configure `supply-chain/config.toml` importing Mozilla, Google, and Bytecode Alliance audit sets, and record baseline unaudited exemptions in `supply-chain/config.toml` (guarded by `.github/CODEOWNERS`). |
| **Phase 2: Tier-1 Critical Crate Audits** | Eliminate exemptions on high-risk crates | Prioritize human audits (`safe-to-run` / `safe-to-deploy` / `crypto-safe`) for: (a) **all `build.rs` build scripts and `proc-macro` crates** (which execute arbitrary code during compilation), (b) **`veil-crypto` dependencies** (`fips203`, `aes-gcm`, `chacha20poly1305`, `x25519-dalek`, `ed25519-dalek`, `argon2`, `hkdf`, `sha2`, `zeroize`), and (c) **`veil-sandbox` FFI crates** (`libc`, `windows-sys`, `windows`, `core-foundation`, `objc2`, `objc2-app-kit`, `objc2-foundation`). |
| **Phase 3: CI & Release Gate Enforcement** | Ratchet — zero new unaudited crates | Add `cargo vet --locked` to `.github/workflows/ci.yml` (`supply-chain-audit`) and `.github/workflows/release.yml` (`security-gates`). Every Dependabot or manual `Cargo.lock` bump MUST be covered by an imported audit or an explicit `cargo vet diff <crate> <old> <new>` review commit. |
| **Phase 4: Full Workspace Burn-Down** | Zero exemptions on shipped client crates | Retire remaining baseline exemptions across networking, Tauri runtime, and storage crates; publish Veil's own `supply-chain/audits.toml` for ecosystem reuse. |

### 7.2 Target `supply-chain/config.toml` Configuration

```toml
# supply-chain/config.toml (generated via `cargo vet init`, guarded by .github/CODEOWNERS)

[cargo-vet]
version = "0.10"

[imports.mozilla]
url = "https://raw.githubusercontent.com/mozilla/supply-chain/main/audits.toml"

[imports.google]
url = "https://raw.githubusercontent.com/google/supply-chain/main/audits.toml"

[imports.bytecode-alliance]
url = "https://raw.githubusercontent.com/bytecodealliance/wasmtime/main/supply-chain/audits.toml"

# Enforce strict `crypto-safe` criteria on Veil's cryptographic core
[policy.veil-crypto]
criteria = ["safe-to-deploy", "crypto-safe"]

# Enforce `safe-to-deploy` on sandbox and client binaries
[policy.veil-sandbox]
criteria = ["safe-to-deploy"]

[policy.veil-desktop]
criteria = ["safe-to-deploy"]

[policy.veil-cli]
criteria = ["safe-to-deploy"]
```

### 7.3 Day-to-Day Maintainer Workflow (Post-Phase 3)

```bash
# Verify entire workspace against trusted audit sets (CI gate)
cargo vet --locked

# Inspect an incoming dependency upgrade diff before certifying it
cargo vet diff <crate-name> <old-version> <new-version>

# Record a signed delta audit in supply-chain/audits.toml
cargo vet certify <crate-name> <old-version> <new-version> --criteria safe-to-deploy
```
