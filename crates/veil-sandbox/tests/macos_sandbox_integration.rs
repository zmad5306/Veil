//! Integration test suite for Phase 3 Wave 2 Stories `#56` & `#57`:
//! - `#56`: macOS App Sandbox entitlements manifests, pure-Rust XML plist auditor,
//!   `codesign -d --entitlements :-` verification script & parser, hardened Seatbelt
//!   (SBPL) profile builder/validator, and [`MacOsAppSandboxExecutor`].
//! - `#57`: Apple Secure Enclave hardware capability detection, honest software/mock
//!   cryptographic provider (`SoftwareOnly`), P-256 ↔ X25519 envelope sealing/unwrapping,
//!   ephemeral key-exchange signing & verification, private-key non-exportability, and
//!   `veil-server` ABAC posture payload serialization.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::path::Path;

use veil_crypto::{
    ClientKeyPair, MemoryLockPolicy, PurgeRegistry, generate_symmetric_key, unwrap_key, wrap_key,
};
use veil_sandbox::macos::{
    AppleSecureEnclaveProvider, DEFAULT_DESKTOP_ENTITLEMENTS, DEFAULT_HELPER_ENTITLEMENTS,
    DEFAULT_HELPER_SEATBELT_PROFILE, EntitlementViolationKind, EntitlementsRole,
    MacOsAppSandboxExecutor, MacOsSandboxMode, P256_UNCOMPRESSED_POINT_PREFIX,
    P256_UNCOMPRESSED_PUBLIC_KEY_LEN, SECURE_ENCLAVE_KEY_ALGORITHM, SOFTWARE_MOCK_KEY_ALGORITHM,
    SeatbeltProfileBuilder, SecureEnclaveAttestationPayload, SecureEnclaveKeyConfig,
    audit_entitlements_xml, build_attestation_reference, is_inside_app_sandbox,
    parse_entitlements_plist, probe_hardware_secure_enclave, validate_attestation_reference,
    validate_entitlements, validate_p256_uncompressed_public_key, validate_sbpl_path,
    validate_seatbelt_profile, validate_seatbelt_target_executable,
    verify_binary_entitlements_via_codesign,
};
use veil_sandbox::{
    HardwareAttestationReport, HardwareIsolationPosture, HardwareKeyProvider, SandboxError,
    SandboxExecutor, SandboxPlatform, SandboxPolicy, SandboxSpawnSpec,
};

// ============================================================================
// Story #56: macOS App Sandbox Entitlements & Seatbelt Container Boundaries
// ============================================================================

#[test]
fn shipped_desktop_and_helper_entitlements_pass_strict_audit() {
    let desktop = audit_entitlements_xml(DEFAULT_DESKTOP_ENTITLEMENTS, EntitlementsRole::Desktop)
        .expect("shipped veil-desktop.entitlements must pass strict audit");
    assert!(desktop.is_enabled("com.apple.security.app-sandbox"));
    assert!(desktop.is_enabled("com.apple.security.network.client"));
    assert_eq!(
        desktop.len(),
        2,
        "desktop manifest must contain strictly minimal capabilities"
    );

    let helper = audit_entitlements_xml(DEFAULT_HELPER_ENTITLEMENTS, EntitlementsRole::Helper)
        .expect("shipped veil-helper.entitlements must pass strict audit");
    assert!(helper.is_enabled("com.apple.security.app-sandbox"));
    assert!(helper.is_enabled("com.apple.security.inherit"));
    assert!(!helper.is_enabled("com.apple.security.network.client"));
    assert_eq!(
        helper.len(),
        2,
        "helper manifest must contain ONLY app-sandbox + inherit"
    );
}

#[test]
fn entitlements_auditor_rejects_forbidden_and_unallowlisted_capabilities() {
    let forbidden_cases = [
        (
            "helper with outbound network",
            EntitlementsRole::Helper,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.inherit</key><true/>
  <key>com.apple.security.network.client</key><true/>
</dict></plist>"#,
            EntitlementViolationKind::ForbiddenEntitlement,
        ),
        (
            "desktop with user-selected filesystem read-write",
            EntitlementsRole::Desktop,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.files.user-selected.read-write</key><true/>
</dict></plist>"#,
            EntitlementViolationKind::ForbiddenEntitlement,
        ),
        (
            "desktop with downloads read-write",
            EntitlementsRole::Desktop,
            r#"<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.files.downloads.read-write</key><true/>
</dict></plist>"#,
            EntitlementViolationKind::ForbiddenEntitlement,
        ),
        (
            "desktop with network.server",
            EntitlementsRole::Desktop,
            r#"<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.network.server</key><true/>
</dict></plist>"#,
            EntitlementViolationKind::ForbiddenEntitlement,
        ),
        (
            "desktop with disable-library-validation",
            EntitlementsRole::Desktop,
            r#"<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.cs.disable-library-validation</key><true/>
</dict></plist>"#,
            EntitlementViolationKind::ForbiddenEntitlement,
        ),
        (
            "desktop with allow-jit",
            EntitlementsRole::Desktop,
            r#"<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.cs.allow-jit</key><true/>
</dict></plist>"#,
            EntitlementViolationKind::ForbiddenEntitlement,
        ),
        (
            "desktop with get-task-allow",
            EntitlementsRole::Desktop,
            r#"<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.get-task-allow</key><true/>
</dict></plist>"#,
            EntitlementViolationKind::ForbiddenEntitlement,
        ),
        (
            "desktop with automation.apple-events",
            EntitlementsRole::Desktop,
            r#"<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.automation.apple-events</key><true/>
</dict></plist>"#,
            EntitlementViolationKind::ForbiddenEntitlement,
        ),
        (
            "desktop with temporary-exception",
            EntitlementsRole::Desktop,
            r#"<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.temporary-exception.files.absolute-path.read-write</key>
  <array><string>/tmp</string></array>
</dict></plist>"#,
            EntitlementViolationKind::ForbiddenEntitlement,
        ),
        (
            "desktop with device.camera",
            EntitlementsRole::Desktop,
            r#"<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.device.camera</key><true/>
</dict></plist>"#,
            EntitlementViolationKind::ForbiddenEntitlement,
        ),
        (
            "desktop with unknown unallowlisted key",
            EntitlementsRole::Desktop,
            r#"<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.example.custom-entitlement</key><true/>
</dict></plist>"#,
            EntitlementViolationKind::UnallowlistedEntitlement,
        ),
        (
            "desktop missing app-sandbox",
            EntitlementsRole::Desktop,
            r#"<plist version="1.0"><dict>
  <key>com.apple.security.network.client</key><true/>
</dict></plist>"#,
            EntitlementViolationKind::MissingRequired,
        ),
        (
            "helper missing inherit",
            EntitlementsRole::Helper,
            r#"<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
</dict></plist>"#,
            EntitlementViolationKind::MissingRequired,
        ),
        (
            "desktop with app-sandbox false",
            EntitlementsRole::Desktop,
            r#"<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><false/>
</dict></plist>"#,
            EntitlementViolationKind::InvalidValue,
        ),
    ];

    for (label, role, xml, expected_kind) in forbidden_cases {
        let parsed = parse_entitlements_plist(xml)
            .unwrap_or_else(|e| panic!("case `{label}` should parse XML cleanly: {e}"));
        let violations = validate_entitlements(&parsed, role)
            .expect_err(&format!("case `{label}` must fail validation"));
        assert!(
            violations.iter().any(|v| v.kind == expected_kind),
            "case `{label}` expected violation kind {expected_kind:?}, got {violations:?}"
        );
        assert!(matches!(
            audit_entitlements_xml(xml, role),
            Err(SandboxError::InvalidPolicy(_))
        ));
    }
}

#[test]
fn entitlements_parser_handles_codesign_preamble_and_rejects_malformed_xml() {
    let codesign_sample = format!(
        "Executable=/Applications/Veil.app/Contents/MacOS/veil-desktop\n{DEFAULT_DESKTOP_ENTITLEMENTS}"
    );
    let parsed = audit_entitlements_xml(&codesign_sample, EntitlementsRole::Desktop)
        .expect("codesign preamble before <?xml must parse cleanly");
    assert!(parsed.is_enabled("com.apple.security.app-sandbox"));
    assert!(parsed.is_enabled("com.apple.security.network.client"));

    let malformed_cases = [
        ("empty", ""),
        ("missing plist", "<dict><key>a</key><true/></dict>"),
        (
            "duplicate keys",
            r#"<plist version="1.0"><dict>
                <key>com.apple.security.app-sandbox</key><true/>
                <key>com.apple.security.app-sandbox</key><true/>
            </dict></plist>"#,
        ),
        (
            "unclosed dict",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></plist>"#,
        ),
        (
            "unbalanced key without value",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key></dict></plist>"#,
        ),
        (
            "internal DTD subset",
            r#"<!DOCTYPE plist [<!ENTITY x "boom">]><plist version="1.0"><dict/></plist>"#,
        ),
        (
            "NUL byte injection",
            "<plist version=\"1.0\"><dict>\0</dict></plist>",
        ),
        (
            "trailing garbage",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>JUNK"#,
        ),
        (
            "space-padded key",
            r#"<plist version="1.0"><dict><key> com.apple.security.app-sandbox </key><true/></dict></plist>"#,
        ),
        (
            "newline-padded key",
            "<plist version=\"1.0\"><dict><key>\n  com.apple.security.app-sandbox\n</key><true/></dict></plist>",
        ),
        (
            "child element inside key",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox<x/>.evil</key><true/></dict></plist>"#,
        ),
        (
            "comment inside key",
            r#"<plist version="1.0"><dict><key>com.apple.<!-- x -->security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "space between slash and gt on true",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/ ></dict></plist>"#,
        ),
        (
            "whitespace inside true element",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true>   </true></dict></plist>"#,
        ),
        (
            "whitespace inside false element",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><false>   </false></dict></plist>"#,
        ),
        (
            "malformed plist tag without whitespace before attr",
            "<plist!garbage><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>",
        ),
        (
            "xml markup in preamble",
            "<evil>ignored</evil>\n<plist version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>",
        ),
        (
            "attribute on dict",
            r#"<plist version="1.0"><dict evil="1"><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "attribute on true",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true evil="1"/></dict></plist>"#,
        ),
        (
            "comment-masked internal DTD subset",
            r#"<?xml version="1.0"?><!-- <!DOCTYPE fake> --><!DOCTYPE plist [<!ELEMENT plist ANY>]><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "quoted gt hiding internal DTD subset",
            r#"<?xml version="1.0"?><!DOCTYPE plist PUBLIC "a>b" [<!ENTITY x "boom">]><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "processing instruction inside key",
            r#"<plist version="1.0"><dict><key>com.apple.security.<?foo?>app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "processing instruction inside true",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true><?foo?></true></dict></plist>"#,
        ),
        (
            "stray text inside plist and dict",
            r#"<plist version="1.0">GARBAGE<dict>MORE<key>com.apple.security.app-sandbox</key>STUFF<true/>TAIL</dict></plist>"#,
        ),
        (
            "plist version 2.0",
            r#"<plist version="2.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "plist with extra attribute",
            r#"<plist version="1.0" evil="1"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "plist with malformed attribute",
            "<plist garbage===broken><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>",
        ),
        (
            "whitespace after closing tag slash",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</ key><true/></dict></plist>"#,
        ),
        (
            "malformed xml prolog without whitespace",
            r#"<?xmlgarbage?><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "double hyphen inside xml comment",
            r#"<?xml version="1.0"?><!-- a -- b --><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "comment ending with trailing hyphen",
            r#"<?xml version="1.0"?><!-- foo ---><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "quoted comment-start hiding internal DTD subset",
            r#"<?xml version="1.0"?><!DOCTYPE plist SYSTEM "<!--" [<!ENTITY a "com.apple.security.app-sandbox"><!ENTITY close "-->">]><plist version="1.0"><dict><key>&a;</key><true/></dict></plist>"#,
        ),
        (
            "quoted comment-start hiding ATTLIST and nested entities",
            r#"<?xml version="1.0"?><!DOCTYPE plist SYSTEM "<!--" [<!ENTITY a "com.apple.security."><!ENTITY b "app-sandbox"><!ENTITY c "&a;&b;"><!ATTLIST plist version CDATA "1.0"><!ENTITY close "-->">]><plist><dict><key>&c;</key><true/></dict></plist>"#,
        ),
        (
            "cdata inside true element",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true><![CDATA[]]></true></dict></plist>"#,
        ),
        (
            "cdata inside key element",
            r#"<plist version="1.0"><dict><key><![CDATA[com.apple.security.app-sandbox]]></key><true/></dict></plist>"#,
        ),
        (
            "numeric character reference inside key",
            r#"<plist version="1.0"><dict><key>&#99;om.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "empty xml declaration",
            r#"<?xml?><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "garbage xml declaration",
            r#"<?xml garbage?><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "xml declaration version 1.1",
            r#"<?xml version="1.1"?><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "nbsp before plist attribute",
            "<?xml version=\"1.0\"?><plist\u{00a0}version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>",
        ),
        (
            "nbsp inside plist element",
            "<?xml version=\"1.0\"?><plist version=\"1.0\">\u{00a0}<dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>",
        ),
        (
            "nbsp inside dict element",
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>\u{00a0}<key>com.apple.security.app-sandbox</key><true/></dict></plist>",
        ),
    ];

    for (label, bad_xml) in malformed_cases {
        assert!(
            matches!(
                parse_entitlements_plist(bad_xml),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "malformed XML case `{label}` must fail closed"
        );
    }
}

#[cfg(unix)]
#[test]
fn verify_macos_entitlements_script_passes_valid_and_rejects_forbidden_fixtures() {
    use std::path::PathBuf;
    use std::process::Command;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf();
    let script = repo_root.join("scripts/verify-macos-entitlements.sh");
    assert!(script.is_file(), "verification script must exist");

    // 1. Shipped manifests pass `--manifest-only`.
    let out = Command::new("bash")
        .arg(&script)
        .arg("--manifest-only")
        .output()
        .expect("run verify-macos-entitlements.sh --manifest-only");
    assert!(
        out.status.success(),
        "manifest-only check failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let temp_dir = tempfile::tempdir().expect("tempdir for codesign fixtures");

    // 2. Valid captured codesign output (with preamble) passes for desktop & helper.
    let valid_desktop = temp_dir.path().join("desktop.codesign.txt");
    std::fs::write(
        &valid_desktop,
        format!("Executable=/Applications/Veil.app/Contents/MacOS/veil-desktop\n{DEFAULT_DESKTOP_ENTITLEMENTS}"),
    )
    .expect("write valid desktop fixture");
    let out = Command::new("bash")
        .args([
            script.to_str().expect("utf8 script"),
            "--codesign-output",
            valid_desktop.to_str().expect("utf8 fixture"),
            "--role",
            "desktop",
        ])
        .output()
        .expect("run desktop fixture check");
    assert!(
        out.status.success(),
        "valid desktop codesign fixture failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let valid_helper = temp_dir.path().join("helper.codesign.txt");
    std::fs::write(
        &valid_helper,
        format!("Executable=/Applications/Veil.app/Contents/Helpers/veil-helper\n{DEFAULT_HELPER_ENTITLEMENTS}"),
    )
    .expect("write valid helper fixture");
    let out = Command::new("bash")
        .args([
            script.to_str().expect("utf8 script"),
            "--codesign-output",
            valid_helper.to_str().expect("utf8 fixture"),
            "--role",
            "helper",
        ])
        .output()
        .expect("run helper fixture check");
    assert!(
        out.status.success(),
        "valid helper codesign fixture failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. Helper with network.client MUST fail.
    let bad_helper = temp_dir.path().join("bad-helper.codesign.txt");
    std::fs::write(
        &bad_helper,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.inherit</key><true/>
  <key>com.apple.security.network.client</key><true/>
</dict></plist>"#,
    )
    .expect("write bad helper fixture");
    let out = Command::new("bash")
        .args([
            script.to_str().expect("utf8 script"),
            "--codesign-output",
            bad_helper.to_str().expect("utf8 fixture"),
            "--role",
            "helper",
        ])
        .output()
        .expect("run bad helper fixture check");
    assert!(
        !out.status.success(),
        "helper with network.client MUST be rejected by verify-macos-entitlements.sh"
    );

    // 4. Desktop with arbitrary filesystem read-write MUST fail.
    let bad_desktop = temp_dir.path().join("bad-desktop.codesign.txt");
    std::fs::write(
        &bad_desktop,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.files.user-selected.read-write</key><true/>
</dict></plist>"#,
    )
    .expect("write bad desktop fixture");
    let out = Command::new("bash")
        .args([
            script.to_str().expect("utf8 script"),
            "--codesign-output",
            bad_desktop.to_str().expect("utf8 fixture"),
            "--role",
            "desktop",
        ])
        .output()
        .expect("run bad desktop fixture check");
    assert!(
        !out.status.success(),
        "desktop with user-selected filesystem entitlement MUST be rejected"
    );

    // 5. Strict XML parity fixtures (whitespace-padded <key>, child elements, comments in <key>,
    //    DTD entity expansion, preamble XML markup, unexpected attributes, whitespace in <true>)
    //    MUST all be rejected by verify-macos-entitlements.sh.
    let xml_attack_fixtures = [
        (
            "space-padded-key.plist",
            "helper",
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key> com.apple.security.app-sandbox </key><true/>
  <key> com.apple.security.inherit </key><true/>
</dict></plist>"#,
        ),
        (
            "child-in-key.plist",
            "helper",
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.security.app-sandbox<x/>.evil</key><true/>
  <key>com.apple.security.inherit</key><true/>
</dict></plist>"#,
        ),
        (
            "comment-in-key.plist",
            "desktop",
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.<!-- x -->security.app-sandbox</key><true/>
</dict></plist>"#,
        ),
        (
            "dtd-entity.plist",
            "desktop",
            r#"<!DOCTYPE plist [<!ENTITY sb "com.apple.security.app-sandbox">]>
<plist version="1.0"><dict><key>&sb;</key><true/></dict></plist>"#,
        ),
        (
            "preamble-xml.plist",
            "desktop",
            "<evil>ignored</evil>\n<plist version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>",
        ),
        (
            "attr-on-true.plist",
            "desktop",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true foo="bar"/></dict></plist>"#,
        ),
        (
            "attr-on-dict.plist",
            "desktop",
            r#"<plist version="1.0"><dict foo="bar"><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "whitespace-in-true.plist",
            "desktop",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true>   </true></dict></plist>"#,
        ),
        (
            "comment-masked-dtd.plist",
            "desktop",
            r#"<?xml version="1.0"?><!-- <!DOCTYPE fake> --><!DOCTYPE plist [<!ELEMENT plist ANY>]><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "quoted-gt-dtd.plist",
            "desktop",
            r#"<?xml version="1.0"?><!DOCTYPE plist PUBLIC "a>b" [<!ENTITY x "boom">]><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "pi-in-key.plist",
            "desktop",
            r#"<plist version="1.0"><dict><key>com.apple.security.<?foo?>app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "pi-in-true.plist",
            "desktop",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true><?foo?></true></dict></plist>"#,
        ),
        (
            "stray-text-in-dict.plist",
            "desktop",
            r#"<plist version="1.0">GARBAGE<dict>MORE<key>com.apple.security.app-sandbox</key>STUFF<true/>TAIL</dict></plist>"#,
        ),
        (
            "plist-version-2.plist",
            "desktop",
            r#"<plist version="2.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "plist-extra-attr.plist",
            "desktop",
            r#"<plist version="1.0" evil="1"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "plist-garbage-attr.plist",
            "desktop",
            "<plist garbage===broken><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>",
        ),
        (
            "closing-tag-space.plist",
            "desktop",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</ key><true/></dict></plist>"#,
        ),
        (
            "xmlgarbage-pi.plist",
            "desktop",
            r#"<?xmlgarbage?><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "quoted-comment-dtd-bypass.plist",
            "desktop",
            r#"<?xml version="1.0"?><!DOCTYPE plist SYSTEM "<!--" [<!ENTITY a "com.apple.security.app-sandbox"><!ENTITY close "-->">]><plist version="1.0"><dict><key>&a;</key><true/></dict></plist>"#,
        ),
        (
            "quoted-comment-attlist-bypass.plist",
            "desktop",
            r#"<?xml version="1.0"?><!DOCTYPE plist SYSTEM "<!--" [<!ENTITY a "com.apple.security."><!ENTITY b "app-sandbox"><!ENTITY c "&a;&b;"><!ATTLIST plist version CDATA "1.0"><!ENTITY close "-->">]><plist><dict><key>&c;</key><true/></dict></plist>"#,
        ),
        (
            "cdata-in-true.plist",
            "desktop",
            r#"<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true><![CDATA[]]></true></dict></plist>"#,
        ),
        (
            "cdata-in-key.plist",
            "desktop",
            r#"<plist version="1.0"><dict><key><![CDATA[com.apple.security.app-sandbox]]></key><true/></dict></plist>"#,
        ),
        (
            "numeric-entity-in-key.plist",
            "desktop",
            r#"<plist version="1.0"><dict><key>&#99;om.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "empty-xml-decl.plist",
            "desktop",
            r#"<?xml?><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "garbage-xml-decl.plist",
            "desktop",
            r#"<?xml garbage?><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "xml-decl-version-1-1.plist",
            "desktop",
            r#"<?xml version="1.1"?><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "comment-trailing-hyphen.plist",
            "desktop",
            r#"<?xml version="1.0"?><!-- foo ---><plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"#,
        ),
        (
            "nbsp-plist-attr.plist",
            "desktop",
            "<?xml version=\"1.0\"?><plist\u{00a0}version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>",
        ),
        (
            "nbsp-inside-plist.plist",
            "desktop",
            "<?xml version=\"1.0\"?><plist version=\"1.0\">\u{00a0}<dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>",
        ),
        (
            "nbsp-inside-dict.plist",
            "desktop",
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>\u{00a0}<key>com.apple.security.app-sandbox</key><true/></dict></plist>",
        ),
    ];

    for (filename, role, content) in xml_attack_fixtures {
        let path = temp_dir.path().join(filename);
        std::fs::write(&path, content).expect("write xml attack fixture");
        let out = Command::new("bash")
            .args([
                script.to_str().expect("utf8 script"),
                "--codesign-output",
                path.to_str().expect("utf8 path"),
                "--role",
                role,
            ])
            .output()
            .expect("run xml attack fixture");
        assert!(
            !out.status.success(),
            "verify-macos-entitlements.sh MUST reject XML attack fixture `{filename}`"
        );
    }

    // 6. Seatbelt profile auditor in verify-macos-entitlements.sh MUST reject every SBPL bypass.
    let sbpl_attack_fixtures = [
        (
            "commented-denies.sb",
            "; (version 1)\n; (deny default)\n; (deny network*)\n; (deny file-write*)\n; (deny ipc-posix-shm*)\n; (deny mach-lookup)\n; (deny sysctl-write)\n; (deny process-fork)\n; (deny process-exec*)\n",
        ),
        (
            "multiline-allow-network.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow\n  network*)\n"),
        ),
        (
            "spaced-allow-network.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n( allow network* )\n"),
        ),
        (
            "pasteboard-lookup.sb",
            &format!(
                "{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow mach-lookup (global-name \"com.apple.pasteboard.1\"))\n"
            ),
        ),
        (
            "multi-op-network.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read* network*)\n"),
        ),
        (
            "allow-process-wildcard.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow process*)\n"),
        ),
        (
            "allow-mach-wildcard.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow mach*)\n"),
        ),
        (
            "allow-file-wildcard.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file*)\n"),
        ),
        (
            "import-bsd.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(import \"bsd.sb\")\n"),
        ),
        (
            "define-alias.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(define a allow)\n(a network*)\n"),
        ),
        (
            "process-exec-or-subpath.sb",
            &format!(
                "{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow process-exec (literal \"/bin/cat\") (subpath \"/\"))\n"
            ),
        ),
        (
            "filtered-denies.sb",
            "(version 1)\n(deny default (literal \"/none\"))\n(deny network* (remote ip \"127.0.0.1:1\"))\n(deny file-write* (literal \"/none\"))\n(deny ipc-posix-shm* (ipc-posix-name \"none\"))\n(deny mach-lookup (global-name \"none\"))\n(deny sysctl-write (sysctl-name \"none\"))\n(deny process-fork)\n(deny process-exec* (literal \"/none\"))\n",
        ),
        (
            "deny-begin-allow-default.sb",
            &format!(
                "{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny file-read* (begin (allow default) (literal \"/nonexistent\")))\n"
            ),
        ),
        (
            "deny-nested-allow-network.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny file-read* (allow network*))\n"),
        ),
        (
            "deny-nested-import.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny file-write* (import \"bsd.sb\"))\n"),
        ),
        (
            "string-escape-newline.sb",
            &format!(
                "{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read* (literal \"/tmp/a\\nb\"))\n"
            ),
        ),
        (
            "unicode-nbsp-whitespace.sb",
            "(version 1)\n(deny\u{00a0}default)\n(deny network*)\n(deny file-write*)\n(deny ipc-posix-shm*)\n(deny mach-lookup)\n(deny sysctl-write)\n(deny process-fork)\n(deny process-exec*)\n",
        ),
        (
            "file-read-star-root-literal.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read* (literal \"/\"))\n"),
        ),
        (
            "file-map-exec-root-literal.sb",
            &format!(
                "{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-map-executable (literal \"/\"))\n"
            ),
        ),
        (
            "process-exec-root-literal.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow process-exec (literal \"/\"))\n"),
        ),
        (
            "file-read-data-root-subpath.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read-data (subpath \"/\"))\n"),
        ),
        (
            "file-read-metadata-root-subpath.sb",
            &format!(
                "{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read-metadata (subpath \"/\"))\n"
            ),
        ),
        (
            "cr-comment-allow-default.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n; comment\r(allow default)\n"),
        ),
        (
            "cr-comment-allow-network.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n; comment\r(allow network*)\n"),
        ),
        (
            "scheme-char-literal-comment-desync.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny #\\; ) (allow default) (begin\n)\n"),
        ),
        (
            "deny-quoted-atom.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny 'default)\n"),
        ),
        (
            "deny-bool-atom.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny #t)\n"),
        ),
        (
            "deny-numeric-atom.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny 123)\n"),
        ),
        (
            "deny-non-ascii-atom.sb",
            &format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny foo\u{200b}bar)\n"),
        ),
    ];

    for (filename, content) in sbpl_attack_fixtures {
        let path = temp_dir.path().join(filename);
        std::fs::write(&path, content).expect("write sbpl attack fixture");
        let out = Command::new("bash")
            .args([
                script.to_str().expect("utf8 script"),
                "--seatbelt-profile",
                path.to_str().expect("utf8 path"),
            ])
            .output()
            .expect("run sbpl attack fixture");
        assert!(
            !out.status.success(),
            "verify-macos-entitlements.sh MUST reject SBPL attack fixture `{filename}`"
        );
    }

    // 6b. Explicitly verify `(allow file-read-data (literal "/"))` and
    //     `(allow file-read-metadata (literal "/"))` are accepted by the shell auditor.
    let valid_root_literal_sb = temp_dir.path().join("valid-root-literal.sb");
    std::fs::write(
        &valid_root_literal_sb,
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read-metadata (literal \"/\"))\n"),
    )
    .expect("write valid root-literal fixture");
    let out = Command::new("bash")
        .args([
            script.to_str().expect("utf8 script"),
            "--seatbelt-profile",
            valid_root_literal_sb.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run valid root-literal fixture");
    assert!(
        out.status.success(),
        "verify-macos-entitlements.sh MUST accept (allow file-read-data/file-read-metadata (literal \"/\")): {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 7. Script MUST fail closed (no weak bash fallback, no external dirname dependency)
    //    when python3 is unavailable under both an empty temp PATH and PATH="".
    let empty_bin = temp_dir.path().join("no-python-bin");
    std::fs::create_dir(&empty_bin).expect("create empty bin dir");
    for path_env in [empty_bin.as_os_str(), std::ffi::OsStr::new("")] {
        let out = Command::new("/bin/bash")
            .env("PATH", path_env)
            .arg(&script)
            .arg("--codesign-output")
            .arg(&valid_desktop)
            .arg("--role")
            .arg("desktop")
            .output()
            .expect("run script without python3");
        assert!(
            !out.status.success(),
            "verify-macos-entitlements.sh MUST fail closed when python3 is unavailable (PATH={path_env:?})"
        );
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr_str.contains("python3"),
            "expected actionable python3 error message for PATH={path_env:?}, got: {stderr_str}"
        );
        assert!(
            !stderr_str.contains("dirname"),
            "script must not invoke external dirname before require_python3, got: {stderr_str}"
        );
    }
}

#[test]
fn seatbelt_profile_builder_and_validator_block_injection_and_tampering() {
    validate_seatbelt_profile(DEFAULT_HELPER_SEATBELT_PROFILE)
        .expect("shipped veil-helper.sb must pass validator");

    let policy = SandboxPolicy::hardened_default();
    let generated = SeatbeltProfileBuilder::build_for_posix_paths(
        "/usr/libexec/veil-helper",
        &["/opt/veil/fonts", "/opt/veil/resources"],
        &policy,
    )
    .expect("valid POSIX paths must generate hardened Seatbelt profile");
    assert!(generated.contains("(allow file-read* (literal \"/usr/libexec/veil-helper\"))"));
    assert!(
        generated.contains("(allow file-map-executable (literal \"/usr/libexec/veil-helper\"))")
    );
    assert!(generated.contains("(allow process-exec (literal \"/usr/libexec/veil-helper\"))"));
    assert!(generated.contains("(allow file-read* (subpath \"/opt/veil/fonts\"))"));
    validate_seatbelt_profile(&generated).expect("generated profile must validate");

    // SBPL injection, root, trailing-slash, and traversal payloads MUST fail closed.
    let injection_paths = [
        "/",
        "/opt/veil/",
        "/opt/./veil",
        "/opt//veil",
        "/opt/veil/\")(allow network*)(\"",
        "/opt/veil/bad\\path",
        "/opt/veil/bad(paren)",
        "/opt/veil/bad;comment",
        "/opt/veil/line\nbreak",
        "/opt/veil/carriage\rreturn",
        "/opt/veil/nul\0byte",
        "/opt/veil/../etc/passwd",
        "relative/path/helper",
        "C:\\Windows\\System32\\cmd.exe",
    ];
    for bad_path in injection_paths {
        assert!(
            matches!(
                validate_sbpl_path(Path::new(bad_path)),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "SBPL injection path `{bad_path:?}` must be rejected"
        );
        assert!(
            matches!(
                SeatbeltProfileBuilder::build_for_posix_paths(bad_path, &[], &policy),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "builder must reject program path `{bad_path:?}`"
        );
        assert!(
            matches!(
                SeatbeltProfileBuilder::build_for_posix_paths(
                    "/usr/libexec/veil-helper",
                    &[bad_path],
                    &policy
                ),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "builder must reject readonly mount `{bad_path:?}`"
        );
    }

    // Tampered profiles allowing forbidden operations, wildcards, imports, aliases, filtered
    // denies, multi-filter OR smuggling, or excessive nesting MUST fail closed.
    let deeply_nested = format!(
        "{DEFAULT_HELPER_SEATBELT_PROFILE}\n{}{}",
        "(".repeat(40),
        ")".repeat(40)
    );
    let tampered_profiles = [
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow network*)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-write* (subpath \"/tmp\"))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow default)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow process-fork)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow mach-lookup)"),
        format!(
            "{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow mach-lookup (global-name \"com.apple.pasteboard.1\"))"
        ),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow process-exec)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow process*)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow process-exec-interpreter)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow mach*)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow mach-per-user-lookup)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow ipc*)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow ipc-posix*)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow sysctl*)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow system*)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow system-socket)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow iokit*)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file*)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-clone)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-link)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-ioctl)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-mount)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-chroot)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read*)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read* (subpath \"/\"))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read* file-map-executable (subpath \"/usr/lib\"))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow process-exec (literal \"/bin/cat\") (subpath \"/\"))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow process-exec (literal \"/bin/cat\") (regex \".*\"))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow signal)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow signal (target others))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow process-info*)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(import \"bsd.sb\")"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(define myallow allow)\n(myallow network*)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(eval '(allow network*))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(with-filter (subpath \"/usr/lib\") (allow file-read*))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\nbare-atom"),
        deeply_nested,
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(unbalanced"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\0"),
        "(deny default)\n(deny network*)".to_owned(),
        "(version 1)\n(allow sysctl-read)\n(deny default)\n(deny network*)\n(deny file-write*)\n(deny ipc-posix-shm*)\n(deny mach-lookup)\n(deny sysctl-write)\n(deny process-fork)\n(deny process-exec*)\n".to_owned(),
        "(version 1)\n(deny default (literal \"/none\"))\n(deny network* (remote ip \"127.0.0.1:1\"))\n(deny file-write* (literal \"/none\"))\n(deny ipc-posix-shm* (ipc-posix-name \"none\"))\n(deny mach-lookup (global-name \"none\"))\n(deny sysctl-write (sysctl-name \"none\"))\n(deny process-fork)\n(deny process-exec* (literal \"/none\"))\n".to_owned(),
        format!(
            "{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny file-read* (begin (allow default) (literal \"/nonexistent\")))"
        ),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny file-read* (allow network*))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny file-write* (import \"bsd.sb\"))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read* (literal \"/tmp/a\\nb\"))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read* (literal \"\\/usr\\/lib\"))"),
        "(version 1)\n(deny\u{00a0}default)\n(deny network*)\n(deny file-write*)\n(deny ipc-posix-shm*)\n(deny mach-lookup)\n(deny sysctl-write)\n(deny process-fork)\n(deny process-exec*)\n".to_owned(),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow\u{00a0}sysctl-read)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read* (literal \"/\"))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-map-executable (literal \"/\"))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow process-exec (literal \"/\"))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read-data (subpath \"/\"))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read-metadata (subpath \"/\"))"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n; comment\r(allow default)\n"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n; comment\r(allow network*)\n"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny #\\; ) (allow default) (begin\n)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny 'default)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny #t)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny 123)"),
        format!("{DEFAULT_HELPER_SEATBELT_PROFILE}\n(deny foo\u{200b}bar)"),
    ];
    for tampered in tampered_profiles {
        assert!(
            matches!(
                validate_seatbelt_profile(&tampered),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "tampered Seatbelt profile must be rejected: {tampered}"
        );
    }

    // Explicitly verify `(allow file-read-data (literal "/"))` (shipped in `veil-helper.sb`)
    // and `(allow file-read-metadata (literal "/"))` are accepted by the Rust validator.
    assert!(
        DEFAULT_HELPER_SEATBELT_PROFILE.contains("(allow file-read-data (literal \"/\"))"),
        "shipped veil-helper.sb must include non-recursive root directory handle for macOS 26 dyld"
    );
    validate_seatbelt_profile(&format!(
        "{DEFAULT_HELPER_SEATBELT_PROFILE}\n(allow file-read-metadata (literal \"/\"))\n"
    ))
    .expect("(allow file-read-metadata (literal \"/\")) must be accepted");
}

#[test]
fn macos_app_sandbox_executor_enforces_hardened_policy_cross_platform() {
    let executor = MacOsAppSandboxExecutor::new()
        .with_shared_memory_bytes(4096)
        .with_verify_helper_codesign(false);
    assert_eq!(executor.name(), "macos-app-sandbox");
    assert_eq!(executor.platform(), SandboxPlatform::Macos);
    assert_eq!(executor.mode(), MacOsSandboxMode::Auto);
    assert!(!executor.verify_helper_codesign());
    assert_eq!(
        MacOsAppSandboxExecutor::with_mode(MacOsSandboxMode::SeatbeltProfile)
            .resolve_effective_mode(),
        MacOsSandboxMode::SeatbeltProfile
    );
    assert!(
        !MacOsAppSandboxExecutor::with_mode(MacOsSandboxMode::SeatbeltProfile)
            .verify_helper_codesign()
    );
    let auto_exec = MacOsAppSandboxExecutor::new();
    assert!(
        auto_exec.effective_verify_helper_codesign(MacOsSandboxMode::AppSandboxInherit),
        "Auto mode resolving to AppSandboxInherit MUST default verify_helper_codesign to true"
    );
    assert!(
        !auto_exec.effective_verify_helper_codesign(MacOsSandboxMode::SeatbeltProfile),
        "Auto mode resolving to SeatbeltProfile MUST default verify_helper_codesign to false"
    );
    assert!(
        !auto_exec
            .clone()
            .with_verify_helper_codesign(false)
            .effective_verify_helper_codesign(MacOsSandboxMode::AppSandboxInherit),
        "explicit with_verify_helper_codesign(false) MUST override AppSandboxInherit default"
    );
    assert!(
        auto_exec
            .with_verify_helper_codesign(true)
            .effective_verify_helper_codesign(MacOsSandboxMode::SeatbeltProfile),
        "explicit with_verify_helper_codesign(true) MUST override SeatbeltProfile default"
    );

    let inherit_exec = MacOsAppSandboxExecutor::with_mode(MacOsSandboxMode::AppSandboxInherit);
    assert_eq!(
        inherit_exec.resolve_effective_mode(),
        MacOsSandboxMode::AppSandboxInherit
    );
    assert!(
        inherit_exec.verify_helper_codesign(),
        "AppSandboxInherit mode MUST enable verify_helper_codesign by default"
    );
    assert!(!is_inside_app_sandbox());
    assert_eq!(
        executor.resolve_effective_mode(),
        MacOsSandboxMode::SeatbeltProfile
    );
    let caps = executor.capabilities();
    assert!(caps.network_isolation);
    assert!(caps.filesystem_isolation);
    assert!(caps.syscall_filtering);
    assert!(caps.anonymous_memory_pipe);

    // Empty binary path MUST fail closed before invoking codesign on every OS.
    assert!(matches!(
        verify_binary_entitlements_via_codesign(Path::new(""), EntitlementsRole::Helper),
        Err(SandboxError::InvalidPolicy(_))
    ));

    let registry = PurgeRegistry::new();
    let valid_spec = SandboxSpawnSpec::new("/bin/cat", "macos-policy-check");

    // AppSandboxInherit MUST fail closed outside an active App Sandbox container on every OS.
    assert!(matches!(
        inherit_exec.spawn(
            valid_spec.clone(),
            &SandboxPolicy::hardened_default(),
            &registry
        ),
        Err(SandboxError::SpawnFailed(_))
    ));

    // Network enabled MUST fail closed on every OS.
    let mut bad_net = SandboxPolicy::hardened_default();
    bad_net.allow_network = true;
    assert!(matches!(
        executor.spawn(valid_spec.clone(), &bad_net, &registry),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // Clipboard enabled MUST fail closed on every OS.
    let mut bad_clip = SandboxPolicy::hardened_default();
    bad_clip.allow_clipboard = true;
    assert!(matches!(
        executor.spawn(valid_spec.clone(), &bad_clip, &registry),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // Insufficient inherited FDs MUST fail closed on every OS.
    let mut bad_fds = SandboxPolicy::hardened_default();
    bad_fds.allowed_inherited_fds = 1;
    assert!(matches!(
        executor.spawn(valid_spec.clone(), &bad_fds, &registry),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // SBPL injection in program path MUST fail closed on every OS.
    let bad_spec = SandboxSpawnSpec::new("/bin/cat\")(allow network*)(\"", "sbpl-inject");
    assert!(matches!(
        executor.spawn(bad_spec, &SandboxPolicy::hardened_default(), &registry),
        Err(SandboxError::InvalidPolicy(_))
    ));

    #[cfg(not(target_os = "macos"))]
    {
        assert!(matches!(
            executor.spawn(valid_spec, &SandboxPolicy::hardened_default(), &registry),
            Err(SandboxError::UnsupportedPlatform(_))
        ));
        assert!(matches!(
            verify_binary_entitlements_via_codesign(
                Path::new("/bin/cat"),
                EntitlementsRole::Helper
            ),
            Err(SandboxError::UnsupportedPlatform(_))
        ));
    }
}

#[test]
fn macos_app_sandbox_executor_auto_mode_reports_honest_posture_and_fails_closed_on_network_inheritance()
 {
    use veil_sandbox::macos::MacOsSandboxEnvironment;

    let registry = PurgeRegistry::new();
    let spec = SandboxSpawnSpec::new("/bin/cat", "macos-auto-honesty");
    let hardened_policy = SandboxPolicy::hardened_default();

    // 1. Auto mode inside an App Sandbox where the parent holds `com.apple.security.network.client`
    //    (`parent_denies_outbound_network == false`, i.e., veil-desktop.app):
    //    MUST NOT claim `network_isolation: true` or `syscall_filtering: true`, and MUST fail
    //    closed in `spawn()` rather than silently inheriting outbound network access.
    let desktop_inherited =
        MacOsAppSandboxExecutor::new().with_environment_override(MacOsSandboxEnvironment {
            inside_app_sandbox: true,
            parent_denies_outbound_network: false,
        });
    assert_eq!(
        desktop_inherited.resolve_effective_mode(),
        MacOsSandboxMode::AppSandboxInherit
    );
    let inherited_caps = desktop_inherited.capabilities();
    assert!(!inherited_caps.network_isolation);
    assert!(inherited_caps.filesystem_isolation);
    assert!(!inherited_caps.syscall_filtering);
    assert!(inherited_caps.anonymous_memory_pipe);

    let spawn_err = desktop_inherited
        .spawn(spec.clone(), &hardened_policy, &registry)
        .expect_err("Auto inheriting network.client MUST fail closed for zero-network policy");
    match spawn_err {
        SandboxError::SpawnFailed(msg) => {
            assert!(
                msg.contains("network.client") || msg.contains("outbound networking"),
                "unexpected fail-closed message: {msg}"
            );
        }
        other => panic!("expected SandboxError::SpawnFailed, got {other:?}"),
    }

    // 2. Auto mode inside a zero-network App Sandbox (`parent_denies_outbound_network == true`):
    //    reports `network_isolation: true`, `filesystem_isolation: true`, and honestly reports
    //    `syscall_filtering: false` (no Seatbelt SBPL profile attached).
    let zero_net_inherited =
        MacOsAppSandboxExecutor::new().with_environment_override(MacOsSandboxEnvironment {
            inside_app_sandbox: true,
            parent_denies_outbound_network: true,
        });
    assert_eq!(
        zero_net_inherited.resolve_effective_mode(),
        MacOsSandboxMode::AppSandboxInherit
    );
    let zero_net_caps = zero_net_inherited.capabilities();
    assert!(zero_net_caps.network_isolation);
    assert!(zero_net_caps.filesystem_isolation);
    assert!(!zero_net_caps.syscall_filtering);
    assert!(zero_net_caps.anonymous_memory_pipe);

    // 3. Auto mode outside an App Sandbox container: resolves to SeatbeltProfile with all
    //    Seatbelt-enforced capabilities active.
    let seatbelt_auto =
        MacOsAppSandboxExecutor::new().with_environment_override(MacOsSandboxEnvironment {
            inside_app_sandbox: false,
            parent_denies_outbound_network: false,
        });
    assert_eq!(
        seatbelt_auto.resolve_effective_mode(),
        MacOsSandboxMode::SeatbeltProfile
    );
    let seatbelt_caps = seatbelt_auto.capabilities();
    assert!(seatbelt_caps.network_isolation);
    assert!(seatbelt_caps.filesystem_isolation);
    assert!(seatbelt_caps.syscall_filtering);
    assert!(seatbelt_caps.anonymous_memory_pipe);

    // 4. Explicit AppSandboxInherit outside a container honestly reports no filesystem/network/
    //    syscall isolation and fails closed on spawn.
    let explicit_outside = MacOsAppSandboxExecutor::with_mode(MacOsSandboxMode::AppSandboxInherit)
        .with_environment_override(MacOsSandboxEnvironment {
            inside_app_sandbox: false,
            parent_denies_outbound_network: false,
        });
    let outside_caps = explicit_outside.capabilities();
    assert!(!outside_caps.network_isolation);
    assert!(!outside_caps.filesystem_isolation);
    assert!(!outside_caps.syscall_filtering);
    assert!(outside_caps.anonymous_memory_pipe);
    assert!(matches!(
        explicit_outside.spawn(spec, &hardened_policy, &registry),
        Err(SandboxError::SpawnFailed(_))
    ));
}

#[test]
fn parent_entitlements_deny_outbound_network_fails_closed_on_filtered_network_and_errors() {
    use veil_sandbox::macos::{ParentEntitlementState, parent_entitlements_deny_outbound_network};

    // 1. Real `veil-desktop.app` entitlements (`app-sandbox = true`, `network.client = true`):
    //    Even when unfiltered `sandbox_check(pid, "network-outbound", 0)` returns `true` (denied)
    //    due to Apple's filtered `(allow network-outbound (remote ip))` rule, MUST return `false`!
    assert!(
        !parent_entitlements_deny_outbound_network(
            Some(true),
            ParentEntitlementState::Absent,
            ParentEntitlementState::BoolTrue,
            ParentEntitlementState::Absent,
            ParentEntitlementState::Absent,
            true,
        ),
        "veil-desktop.app with network.client=true MUST NOT claim parent denies outbound network"
    );

    // 1b. Inherited helper signed with `veil-helper.entitlements` (`app-sandbox = true`,
    //     `inherit = true`, no `network.client` in its own signature): MUST fail closed to `false`
    //     because its own SecTask cannot prove its ancestor lacked `com.apple.security.network.client`.
    assert!(
        !parent_entitlements_deny_outbound_network(
            Some(true),
            ParentEntitlementState::BoolTrue,
            ParentEntitlementState::Absent,
            ParentEntitlementState::Absent,
            ParentEntitlementState::Absent,
            true,
        ),
        "inherited helper with com.apple.security.inherit=true MUST NOT claim parent denies outbound network"
    );

    // 2. Non-false `inherit`, `network.client`, `network.server`, or `temporary-exception.sbpl` MUST fail closed.
    for bad_state in [
        ParentEntitlementState::BoolTrue,
        ParentEntitlementState::PresentNonFalse,
        ParentEntitlementState::Error,
    ] {
        assert!(!parent_entitlements_deny_outbound_network(
            Some(true),
            bad_state,
            ParentEntitlementState::Absent,
            ParentEntitlementState::Absent,
            ParentEntitlementState::Absent,
            true,
        ));
        assert!(!parent_entitlements_deny_outbound_network(
            Some(true),
            ParentEntitlementState::Absent,
            bad_state,
            ParentEntitlementState::Absent,
            ParentEntitlementState::Absent,
            true,
        ));
        assert!(!parent_entitlements_deny_outbound_network(
            Some(true),
            ParentEntitlementState::Absent,
            ParentEntitlementState::Absent,
            bad_state,
            ParentEntitlementState::Absent,
            true,
        ));
        assert!(!parent_entitlements_deny_outbound_network(
            Some(true),
            ParentEntitlementState::Absent,
            ParentEntitlementState::Absent,
            ParentEntitlementState::Absent,
            bad_state,
            true,
        ));
    }

    // 3. Missing or `false` `com.apple.security.app-sandbox` (e.g., raw `sandbox-exec` without
    //    App Sandbox entitlements) MUST fail closed to `false`.
    assert!(!parent_entitlements_deny_outbound_network(
        None,
        ParentEntitlementState::Absent,
        ParentEntitlementState::Absent,
        ParentEntitlementState::Absent,
        ParentEntitlementState::Absent,
        true,
    ));
    assert!(!parent_entitlements_deny_outbound_network(
        Some(false),
        ParentEntitlementState::Absent,
        ParentEntitlementState::Absent,
        ParentEntitlementState::Absent,
        ParentEntitlementState::Absent,
        true,
    ));

    // 4. `sandbox_check_denied == false` MUST fail closed even with zero network entitlements.
    assert!(!parent_entitlements_deny_outbound_network(
        Some(true),
        ParentEntitlementState::Absent,
        ParentEntitlementState::Absent,
        ParentEntitlementState::Absent,
        ParentEntitlementState::Absent,
        false,
    ));

    // 5. Verified zero-network App Sandbox (`app-sandbox = true`, inherit/network/sbpl absent or
    //    explicit `false`, and `sandbox_check_denied == true`) returns `true`.
    assert!(parent_entitlements_deny_outbound_network(
        Some(true),
        ParentEntitlementState::Absent,
        ParentEntitlementState::Absent,
        ParentEntitlementState::Absent,
        ParentEntitlementState::Absent,
        true,
    ));
    assert!(parent_entitlements_deny_outbound_network(
        Some(true),
        ParentEntitlementState::BoolFalse,
        ParentEntitlementState::BoolFalse,
        ParentEntitlementState::BoolFalse,
        ParentEntitlementState::BoolFalse,
        true,
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_filtered_network_outbound_sandbox_exec_child_probe() {
    use veil_sandbox::macos::MacOsSandboxEnvironment;

    if std::env::var_os("VEIL_MACOS_FILTERED_NET_CHILD").is_none() {
        return;
    }

    assert!(
        is_inside_app_sandbox(),
        "sandbox-exec child with APP_SANDBOX_CONTAINER_ID must report inside_app_sandbox == true"
    );
    let env = MacOsSandboxEnvironment::detect();
    assert!(env.inside_app_sandbox);
    assert!(
        !env.parent_denies_outbound_network,
        "filtered (allow network-outbound (remote ip)) without zero-network App Sandbox entitlements MUST NOT false-positive"
    );
    let caps = MacOsAppSandboxExecutor::new().capabilities();
    assert!(
        !caps.network_isolation,
        "Auto mode must NOT claim network_isolation == true under filtered network-outbound profile"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_live_parent_denies_outbound_network_never_false_positives_on_unentitled_or_filtered_seatbelt()
 {
    use std::process::Command;
    use veil_sandbox::macos::MacOsSandboxEnvironment;

    // 1. Unsigned / unentitled test runner MUST NOT report `parent_denies_outbound_network == true`.
    let host_env = MacOsSandboxEnvironment::detect();
    assert!(
        !host_env.parent_denies_outbound_network,
        "unentitled test runner must report parent_denies_outbound_network == false"
    );

    // 2. Spawn this test binary under `/usr/bin/sandbox-exec` with a filtered outbound-network
    //    rule `(allow network-outbound (remote ip))` (mirroring Apple's `application.sb` for
    //    `com.apple.security.network.client`) and `APP_SANDBOX_CONTAINER_ID` set. Even though
    //    unfiltered `sandbox_check(pid, "network-outbound", 0)` returns `> 0`, `detect()` MUST
    //    return `parent_denies_outbound_network == false`.
    let current_exe = std::env::current_exe().expect("resolve current test binary");
    let filtered_profile = "(version 1) (deny default) (allow process*) (allow file-read*) (allow file-map-executable) (allow sysctl-read) (allow mach-lookup) (allow signal (target self)) (allow network-outbound (remote ip))";
    let output = Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(filtered_profile)
        .arg(&current_exe)
        .arg("--exact")
        .arg("macos_filtered_network_outbound_sandbox_exec_child_probe")
        .arg("--nocapture")
        .env("VEIL_MACOS_FILTERED_NET_CHILD", "1")
        .env("APP_SANDBOX_CONTAINER_ID", "com.veil.test.filtered.net")
        .output()
        .expect("launch filtered-network sandbox-exec regression child");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "filtered-network sandbox-exec child probe failed (status={}):\nstdout={stdout}\nstderr={stderr}",
        output.status,
    );
    assert!(
        stdout.contains("1 passed"),
        "expected filtered-network sandbox-exec child probe to execute and report `1 passed`, got:\nstdout={stdout}\nstderr={stderr}",
    );
}

#[cfg(target_os = "macos")]
fn collect_seatbelt_failure_diagnostics() -> String {
    use std::process::Command;

    let mut diag = String::new();

    let log_section = match Command::new("/usr/bin/log")
        .args([
            "show",
            "--last",
            "30s",
            "--style",
            "compact",
            "--predicate",
            "eventMessage CONTAINS \"Sandbox\"",
        ])
        .output()
    {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            let lines: Vec<&str> = text.lines().collect();
            let start = lines.len().saturating_sub(20);
            format!("log_status={}\n{}", out.status, lines[start..].join("\n"))
        }
        Err(err) => format!("failed to execute /usr/bin/log: {err}"),
    };
    diag.push_str("\n--- macOS Sandbox Unified Log (last 20 lines) ---\n");
    diag.push_str(&log_section);

    let probe_profile = "(version 1) (deny default) (allow process-exec (literal \"/bin/echo\")) (allow file-read*) (allow file-map-executable) (allow sysctl-read) (allow signal (target self)) (allow process-info* (target self))";
    let probe_section = match Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(probe_profile)
        .arg("/bin/echo")
        .arg("probe-ok")
        .output()
    {
        Ok(out) => format!(
            "probe_status={}\nprobe_stdout={:?}\nprobe_stderr={:?}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        ),
        Err(err) => format!("failed to execute comparison probe: {err}"),
    };
    diag.push_str("\n--- Broad file-read* Comparison Probe ---\n");
    diag.push_str(&probe_section);
    diag
}

#[cfg(target_os = "macos")]
#[test]
fn macos_seatbelt_sandbox_exec_diagnostic_smoke() {
    use std::process::Command;

    let policy = SandboxPolicy::hardened_default();
    let spec = SandboxSpawnSpec::new("/bin/echo", "macos-seatbelt-echo-smoke")
        .with_args(["veil-seatbelt-ok"]);
    let profile = SeatbeltProfileBuilder::build_for_spec(&spec, &policy)
        .expect("build Seatbelt profile for /bin/echo");

    let output = Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(&profile)
        .arg("/bin/echo")
        .arg("veil-seatbelt-ok")
        .output()
        .expect("invoke /usr/bin/sandbox-exec diagnostic smoke test");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        let diagnostics = collect_seatbelt_failure_diagnostics();
        panic!(
            "sandbox-exec diagnostic smoke failed (status={}): stderr={stderr}\nstdout={stdout}\nprofile:\n{profile}{diagnostics}",
            output.status
        );
    }
    assert!(
        stdout.contains("veil-seatbelt-ok"),
        "expected stdout marker `veil-seatbelt-ok`, got stdout={stdout:?}, stderr={stderr:?}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_seatbelt_executor_spawns_isolated_child_with_memory_pipe_and_denies_writes() {
    use std::process::Command;
    use veil_sandbox::IpcFrame;

    let registry = PurgeRegistry::new();
    let executor = MacOsAppSandboxExecutor::with_mode(MacOsSandboxMode::SeatbeltProfile)
        .with_shared_memory_bytes(4096);
    let policy = SandboxPolicy::hardened_default();

    // 1. Bidirectional zero-disk framed IPC round-trip with `/bin/cat` under Seatbelt.
    let spec = SandboxSpawnSpec::new("/bin/cat", "macos-seatbelt-cat");
    let mut process = executor
        .spawn(spec, &policy, &registry)
        .expect("spawn /bin/cat under macOS Seatbelt");
    assert!(process.pid().is_some());

    let payload = b"veil-macos-seatbelt-zero-disk-ipc-56";
    if let Err(err) = process
        .channel()
        .send_frame(&IpcFrame::sensitive_data(payload.to_vec()))
    {
        let diagnostics = collect_seatbelt_failure_diagnostics();
        panic!("send frame to Seatbelt child failed: {err}{diagnostics}");
    }
    let reply = match process.channel().recv_frame() {
        Ok(frame) => frame,
        Err(err) => {
            let diagnostics = collect_seatbelt_failure_diagnostics();
            panic!("recv echoed frame from Seatbelt child failed: {err}{diagnostics}");
        }
    };
    assert_eq!(reply.payload(), payload);

    let shm = process
        .shared_memory()
        .expect("shared memory allocated")
        .clone();
    shm.with_lock(|region| region.write_at(0, b"sensitive-shm-bytes"))
        .expect("write shared memory");

    let exit = process
        .terminate_and_reap()
        .expect("terminate and reap Seatbelt child");
    assert!(exit.reaped);
    assert!(shm.with_lock(|region| region.is_all_zero()));

    // 2. Seatbelt `(deny file-write*)` MUST block filesystem writes AFTER proving `/bin/bash`
    //    actually started and ran inside the compiled Seatbelt profile (using `/bin/bash`
    //    directly with `--noprofile --norc` avoids macOS's `/bin/sh` wrapper re-execing
    //    under `(deny process-exec*)`).
    let temp_dir = tempfile::tempdir().expect("tempdir");
    let forbidden_target = temp_dir.path().join("seatbelt_denied_write.txt");
    let target_str = forbidden_target.to_str().expect("utf8 path");
    let sh_script = format!("printf 'veil-seatbelt-bash-started\\n'; echo leaked > '{target_str}'");
    let write_spec = SandboxSpawnSpec::new("/bin/bash", "macos-seatbelt-write-deny").with_args([
        "--noprofile",
        "--norc",
        "-c",
        &sh_script,
    ]);

    let write_profile = SeatbeltProfileBuilder::build_for_spec(&write_spec, &policy)
        .expect("build Seatbelt profile for /bin/bash");
    let diag = Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(&write_profile)
        .arg("/bin/bash")
        .args(["--noprofile", "--norc", "-c", &sh_script])
        .output()
        .expect("run /bin/bash under sandbox-exec for write-denial verification");
    let diag_stdout = String::from_utf8_lossy(&diag.stdout);
    let diag_stderr = String::from_utf8_lossy(&diag.stderr);
    if !diag_stdout.contains("veil-seatbelt-bash-started") {
        let diagnostics = collect_seatbelt_failure_diagnostics();
        panic!(
            "/bin/bash MUST actually execute inside Seatbelt before testing write denial; status={}, stdout={diag_stdout:?}, stderr={diag_stderr:?}{diagnostics}",
            diag.status
        );
    }
    assert!(
        !diag.status.success(),
        "file write redirection inside Seatbelt MUST fail with non-zero exit status"
    );
    assert!(
        !forbidden_target.exists(),
        "Seatbelt (deny file-write*) MUST prevent child from creating files"
    );

    // Also exercise the full MacOsAppSandboxExecutor spawn + deterministic reap path.
    let mut write_proc = executor
        .spawn(write_spec, &policy, &registry)
        .expect("spawn /bin/bash write-denial test under Seatbelt executor");
    std::thread::sleep(std::time::Duration::from_millis(200));
    let status = write_proc
        .terminate_and_reap()
        .expect("reap write-denial child");
    assert!(status.reaped);
    assert!(
        !forbidden_target.exists(),
        "Seatbelt (deny file-write*) MUST prevent executor child from creating files"
    );
}

#[test]
fn validate_seatbelt_target_executable_fails_closed_for_missing_dir_and_non_exec() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let missing = tmp.path().join("veil-seatbelt-missing-binary");
    assert!(
        matches!(
            validate_seatbelt_target_executable(&missing),
            Err(SandboxError::SpawnFailed(_))
        ),
        "missing binary must fail closed with SpawnFailed"
    );

    assert!(
        matches!(
            validate_seatbelt_target_executable(tmp.path()),
            Err(SandboxError::SpawnFailed(_))
        ),
        "directory path must fail closed with SpawnFailed"
    );

    let file_path = tmp.path().join("helper_target");
    std::fs::write(&file_path, b"#!/bin/sh\nexit 0\n").expect("write helper file");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        assert!(
            matches!(
                validate_seatbelt_target_executable(&file_path),
                Err(SandboxError::SpawnFailed(_))
            ),
            "regular file without execute bit must fail closed with SpawnFailed"
        );

        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");
        validate_seatbelt_target_executable(&file_path)
            .expect("executable regular file must be accepted");

        let valid_link = tmp.path().join("helper_link");
        symlink(&file_path, &valid_link).expect("create symlink to executable");
        validate_seatbelt_target_executable(&valid_link)
            .expect("symlink resolving to executable regular file must be accepted");

        let dangling_link = tmp.path().join("dangling_link");
        symlink(&missing, &dangling_link).expect("create dangling symlink");
        assert!(
            matches!(
                validate_seatbelt_target_executable(&dangling_link),
                Err(SandboxError::SpawnFailed(_))
            ),
            "dangling symlink must fail closed with SpawnFailed"
        );
    }

    #[cfg(not(unix))]
    {
        validate_seatbelt_target_executable(&file_path)
            .expect("existing regular file must be accepted on non-Unix");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_seatbelt_executor_fails_closed_synchronously_for_missing_dir_and_non_exec() {
    use std::os::unix::fs::PermissionsExt as _;

    let registry = PurgeRegistry::new();
    let executor = MacOsAppSandboxExecutor::with_mode(MacOsSandboxMode::SeatbeltProfile)
        .with_shared_memory_bytes(4096);
    let policy = SandboxPolicy::hardened_default();

    let missing_spec = SandboxSpawnSpec::new(
        "/nonexistent/veil-seatbelt-missing-binary",
        "seatbelt-missing",
    );
    assert!(
        matches!(
            executor.spawn(missing_spec, &policy, &registry),
            Err(SandboxError::SpawnFailed(_))
        ),
        "MacOsAppSandboxExecutor::spawn must fail closed synchronously for missing binaries"
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let dir_spec = SandboxSpawnSpec::new(tmp.path(), "seatbelt-dir");
    assert!(
        matches!(
            executor.spawn(dir_spec, &policy, &registry),
            Err(SandboxError::SpawnFailed(_))
        ),
        "MacOsAppSandboxExecutor::spawn must fail closed synchronously for directories"
    );

    let non_exec = tmp.path().join("non_exec_helper");
    std::fs::write(&non_exec, b"#!/bin/sh\nexit 0\n").expect("write non-exec file");
    std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644))
        .expect("chmod 0644");
    let non_exec_spec = SandboxSpawnSpec::new(non_exec, "seatbelt-non-exec");
    assert!(
        matches!(
            executor.spawn(non_exec_spec, &policy, &registry),
            Err(SandboxError::SpawnFailed(_))
        ),
        "MacOsAppSandboxExecutor::spawn must fail closed synchronously for non-executable files"
    );
}

// ============================================================================
// Story #57: Apple Secure Enclave Hardware Key Binding & ABAC Posture
// ============================================================================

#[test]
fn software_mock_provider_honestly_reports_software_only_and_runs_full_crypto_lifecycle() {
    let provider = AppleSecureEnclaveProvider::software_mock();

    // CRITICAL INTEGRITY CHECK: software mock MUST NEVER claim hardware backing!
    assert_eq!(
        provider.detect_capability(),
        HardwareIsolationPosture::SoftwareOnly
    );
    assert!(!provider.is_hardware_backed());
    let report = provider.posture_report();
    assert_eq!(report.posture, HardwareIsolationPosture::SoftwareOnly);
    assert!(!report.verified);
    assert_eq!(report.platform, "macos");
    assert_eq!(report.key_algorithm, SOFTWARE_MOCK_KEY_ALGORITHM);
    assert!(
        report.details.contains("non-hardware-backed"),
        "software mock details must explicitly state non-hardware-backed status"
    );

    // Key generation & ANSI X9.63 public key validation.
    let key_a = provider
        .generate_device_key("device-key-a")
        .expect("generate software mock key A");
    assert!(!key_a.hardware_backed);
    assert_eq!(key_a.algorithm, SOFTWARE_MOCK_KEY_ALGORITHM);
    assert_eq!(
        key_a.public_key_bytes.len(),
        P256_UNCOMPRESSED_PUBLIC_KEY_LEN
    );
    assert_eq!(key_a.public_key_bytes[0], P256_UNCOMPRESSED_POINT_PREFIX);
    validate_p256_uncompressed_public_key(&key_a.public_key_bytes)
        .expect("generated public key must satisfy ANSI X9.63 P-256 framing");

    let key_b = provider
        .generate_device_key("device-key-b")
        .expect("generate software mock key B");
    assert_ne!(key_a.public_key_bytes, key_b.public_key_bytes);

    // Non-exportability enforcement.
    assert!(matches!(
        provider.attempt_export_private_key("device-key-a"),
        Err(SandboxError::HardwareKeyOperationFailed(_))
    ));
    assert!(
        provider
            .verify_non_exportable("device-key-a")
            .expect("verify_non_exportable")
    );

    // ECDH shared secret derivation into swap-pinned SecretBuffer + invalid peer rejection.
    let shared = provider
        .derive_shared_secret("device-key-a", &key_b.public_key_bytes)
        .expect("derive shared secret");
    assert_eq!(shared.len(), 32);
    assert!(matches!(
        provider.derive_shared_secret("device-key-a", &[0x04; 64]),
        Err(SandboxError::HardwareKeyOperationFailed(_))
    ));
    assert!(matches!(
        provider.derive_shared_secret("device-key-a", &[0x02; 65]),
        Err(SandboxError::HardwareKeyOperationFailed(_))
    ));
    let mut zero_y = vec![0x04u8; 65];
    zero_y[33..65].fill(0);
    assert!(matches!(
        provider.derive_shared_secret("device-key-a", &zero_y),
        Err(SandboxError::HardwareKeyOperationFailed(_))
    ));

    // Challenge signing & verification + tamper detection.
    let challenge = b"veil-abac-device-attestation-challenge-v1";
    let signature = provider
        .sign_challenge("device-key-a", challenge)
        .expect("sign challenge");
    assert!(
        provider
            .verify_challenge_signature(
                "device-key-a",
                &key_a.public_key_bytes,
                challenge,
                &signature
            )
            .expect("verify valid signature")
    );
    assert!(
        !provider
            .verify_challenge_signature(
                "device-key-a",
                &key_a.public_key_bytes,
                b"tampered-challenge",
                &signature,
            )
            .expect("verify tampered challenge")
    );
    let mut tampered_sig = signature.clone();
    tampered_sig[0] ^= 0xff;
    assert!(
        !provider
            .verify_challenge_signature(
                "device-key-a",
                &key_a.public_key_bytes,
                challenge,
                &tampered_sig,
            )
            .expect("verify tampered signature")
    );
    assert!(
        !provider
            .verify_challenge_signature(
                "device-key-a",
                &key_b.public_key_bytes,
                challenge,
                &signature,
            )
            .expect("wrong public key must not verify")
    );

    // Document DEK seal & unwrap round-trip + AAD tamper rejection.
    let dek = generate_symmetric_key(MemoryLockPolicy::NoLock).expect("generate DEK");
    let seal_aad = b"workspace=ws-01;doc=doc-99";
    let sealed_dek = provider
        .seal_key_material("device-key-a", &dek, seal_aad)
        .expect("seal DEK");
    let unwrapped_dek = provider
        .unwrap_key_material(&sealed_dek, seal_aad)
        .expect("unwrap DEK");
    assert_eq!(unwrapped_dek.as_slice(), dek.as_slice());

    // Wrong AAD or tampered ciphertext MUST fail closed.
    assert!(
        provider
            .unwrap_key_material(&sealed_dek, b"wrong-aad")
            .is_err()
    );
    let mut tampered_sealed = sealed_dek.clone();
    if let Some(last) = tampered_sealed.ciphertext.last_mut() {
        *last ^= 0x55;
    }
    assert!(
        provider
            .unwrap_key_material(&tampered_sealed, seal_aad)
            .is_err()
    );

    // End-to-end P-256 ↔ X25519 binding: seal device X25519 secret scalar under Secure Enclave
    // key, unwrap it back into an X25519SecretKey, and unwrap a real `veil_crypto::WrappedKeyEnvelope`!
    let x25519_scalar =
        generate_symmetric_key(MemoryLockPolicy::NoLock).expect("generate X25519 scalar");
    let device_keypair = ClientKeyPair::from_secret_key(
        veil_crypto::X25519SecretKey::from_secret_buffer(
            x25519_scalar.try_clone().expect("clone scalar"),
        )
        .expect("construct X25519SecretKey"),
    )
    .expect("construct ClientKeyPair");
    let file_dek = generate_symmetric_key(MemoryLockPolicy::NoLock).expect("generate file DEK");
    let server_envelope = wrap_key(&file_dek, device_keypair.public_key(), b"file-envelope-aad")
        .expect("wrap file DEK to device X25519 public key");

    let sealed_x25519 = provider
        .seal_x25519_secret_key("device-key-a", &x25519_scalar, b"device-dev-42")
        .expect("seal X25519 secret scalar");
    let recovered_x25519 = provider
        .unwrap_x25519_secret_key(&sealed_x25519, b"device-dev-42")
        .expect("unwrap X25519SecretKey");
    let recovered_file_dek = unwrap_key(&server_envelope, &recovered_x25519, b"file-envelope-aad")
        .expect("unwrap server WrappedKeyEnvelope using hardware-unwrapped X25519SecretKey");
    assert_eq!(recovered_file_dek.as_slice(), file_dek.as_slice());

    // Ephemeral X25519 key-exchange authentication & tamper detection.
    let eph_pair = ClientKeyPair::generate(MemoryLockPolicy::NoLock).expect("ephemeral X25519");
    let exchange = provider
        .authenticate_ephemeral_x25519_exchange(
            "device-key-a",
            "device-macos-01",
            *eph_pair.public_key(),
            b"fresh-nonce-16-bytes-minimum",
        )
        .expect("authenticate ephemeral X25519 exchange");
    assert!(
        provider
            .verify_ephemeral_x25519_exchange(&exchange)
            .expect("verify ephemeral exchange")
    );
    let mut tampered_exchange = exchange.clone();
    tampered_exchange.device_id = "attacker-device".to_owned();
    assert!(
        !provider
            .verify_ephemeral_x25519_exchange(&tampered_exchange)
            .expect("tampered device_id must fail exchange verification")
    );

    // Substituted signer public key MUST be rejected.
    let mut substituted_signer = exchange.clone();
    substituted_signer.signer_public_key = key_b.public_key_bytes.clone();
    assert!(
        !provider
            .verify_ephemeral_x25519_exchange(&substituted_signer)
            .expect("substituted signer_public_key must fail verification")
    );

    // Curve25519 low-order points MUST be rejected in both authenticate and verify.
    let mut high_bit_zero = [0u8; 32];
    high_bit_zero[31] = 0x80;
    let mut low_order_one = [0u8; 32];
    low_order_one[0] = 1;
    for low_point in [[0u8; 32], high_bit_zero, low_order_one] {
        assert!(matches!(
            provider.authenticate_ephemeral_x25519_exchange(
                "device-key-a",
                "device-macos-01",
                veil_crypto::X25519PublicKey::from_bytes(low_point),
                b"fresh-nonce-16-bytes-minimum",
            ),
            Err(SandboxError::HardwareKeyOperationFailed(_))
        ));
        let mut forged_low = exchange.clone();
        forged_low.ephemeral_x25519_public_key =
            veil_crypto::X25519PublicKey::from_bytes(low_point);
        assert!(matches!(
            provider.verify_ephemeral_x25519_exchange(&forged_low),
            Err(SandboxError::HardwareKeyOperationFailed(_))
        ));
    }

    // Invalid tag_prefix configurations MUST fail closed.
    for bad_prefix in ["", "  ", " io.veil.", "io.veil.\0bad", &"a".repeat(65)] {
        let mut cfg = SecureEnclaveKeyConfig::ephemeral_default();
        cfg.tag_prefix = bad_prefix.to_owned();
        assert!(matches!(
            provider.generate_key_with_config("bad-prefix-key", &cfg),
            Err(SandboxError::InvalidPolicy(_))
        ));
    }

    // Key deletion removes the key cleanly.
    provider
        .delete_key("device-key-b")
        .expect("delete device-key-b");
    assert!(provider.public_key("device-key-b").is_err());
}

#[test]
fn abac_attestation_payload_matches_veil_server_wire_contract_and_prevents_escalation() {
    // 1. Software mock provider payload serializes cleanly to `"software_only"`.
    let mock = AppleSecureEnclaveProvider::software_mock();
    let handle = mock
        .generate_device_key("abac-key-1")
        .expect("generate key for attestation reference");
    let payload = mock
        .attestation_payload(Some("abac-key-1"))
        .expect("build attestation payload");
    assert_eq!(
        payload.hardware_isolation_posture,
        HardwareIsolationPosture::SoftwareOnly
    );
    assert!(!payload.hardware_backed);
    assert!(!payload.verified);
    let reference = payload
        .attestation_reference
        .as_deref()
        .expect("attestation_reference present");
    assert!(reference.starts_with("se-p256-"));
    assert!(reference.len() <= 64);
    validate_attestation_reference(reference).expect("valid reference");

    let json = serde_json::to_value(&payload).expect("serialize payload");
    assert_eq!(json["hardware_isolation_posture"], "software_only");
    assert_eq!(json["hardware_backed"], false);
    assert_eq!(json["verified"], false);

    // 2. Verified AppleSecureEnclave report serializes to `"apple_secure_enclave"`.
    let verified_report = HardwareAttestationReport {
        posture: HardwareIsolationPosture::AppleSecureEnclave,
        verified: true,
        platform: "macos".to_owned(),
        key_algorithm: SECURE_ENCLAVE_KEY_ALGORITHM.to_owned(),
        details: "hardware probe verified".to_owned(),
    };
    let ref_str = build_attestation_reference("abac-key-1", &handle.public_key_bytes)
        .expect("build reference");
    let verified_payload =
        SecureEnclaveAttestationPayload::from_report(&verified_report, Some(&ref_str))
            .expect("verified report payload");
    assert_eq!(
        verified_payload.hardware_isolation_posture,
        HardwareIsolationPosture::AppleSecureEnclave
    );
    assert!(verified_payload.hardware_backed);
    assert!(verified_payload.verified);
    let verified_json = serde_json::to_value(&verified_payload).expect("serialize verified");
    assert_eq!(
        verified_json["hardware_isolation_posture"],
        "apple_secure_enclave"
    );

    // 3. Fail-closed no-escalation: unverified AppleSecureEnclave report MUST degrade to software_only!
    let unverified_report = HardwareAttestationReport {
        posture: HardwareIsolationPosture::AppleSecureEnclave,
        verified: false,
        platform: "macos".to_owned(),
        key_algorithm: SECURE_ENCLAVE_KEY_ALGORITHM.to_owned(),
        details: "unverified claim".to_owned(),
    };
    let degraded = SecureEnclaveAttestationPayload::from_report(&unverified_report, None)
        .expect("unverified report degrades cleanly");
    assert_eq!(
        degraded.hardware_isolation_posture,
        HardwareIsolationPosture::SoftwareOnly
    );
    assert!(!degraded.hardware_backed);
    assert!(!degraded.verified);

    // 3b. Fail-closed no-escalation: wrong platform or wrong algorithm MUST degrade to software_only!
    let wrong_platform = HardwareAttestationReport {
        posture: HardwareIsolationPosture::AppleSecureEnclave,
        verified: true,
        platform: "linux".to_owned(),
        key_algorithm: SECURE_ENCLAVE_KEY_ALGORITHM.to_owned(),
        details: "spoofed non-macos report".to_owned(),
    };
    let degraded_platform = SecureEnclaveAttestationPayload::from_report(&wrong_platform, None)
        .expect("non-macos report degrades cleanly");
    assert_eq!(
        degraded_platform.hardware_isolation_posture,
        HardwareIsolationPosture::SoftwareOnly
    );
    assert!(!degraded_platform.hardware_backed);
    assert!(!degraded_platform.verified);

    let wrong_algorithm = HardwareAttestationReport {
        posture: HardwareIsolationPosture::AppleSecureEnclave,
        verified: true,
        platform: "macos".to_owned(),
        key_algorithm: SOFTWARE_MOCK_KEY_ALGORITHM.to_owned(),
        details: "spoofed mock algorithm report".to_owned(),
    };
    let degraded_alg = SecureEnclaveAttestationPayload::from_report(&wrong_algorithm, None)
        .expect("wrong-algorithm report degrades cleanly");
    assert_eq!(
        degraded_alg.hardware_isolation_posture,
        HardwareIsolationPosture::SoftwareOnly
    );
    assert!(!degraded_alg.hardware_backed);
    assert!(!degraded_alg.verified);

    // 4. Oversized (including multi-byte UTF-8 > 64 bytes), whitespace-padded, or
    //    control-character attestation references MUST be rejected.
    let too_long = "a".repeat(65);
    assert!(matches!(
        SecureEnclaveAttestationPayload::from_report(&verified_report, Some(&too_long)),
        Err(SandboxError::InvalidPolicy(_))
    ));
    let multibyte_80_bytes = "é".repeat(40);
    assert_eq!(multibyte_80_bytes.chars().count(), 40);
    assert_eq!(multibyte_80_bytes.len(), 80);
    assert!(matches!(
        validate_attestation_reference(&multibyte_80_bytes),
        Err(SandboxError::InvalidPolicy(_))
    ));
    assert!(matches!(
        validate_attestation_reference("  se-p256-padded  "),
        Err(SandboxError::InvalidPolicy(_))
    ));
    assert!(matches!(
        SecureEnclaveAttestationPayload::from_report(&verified_report, Some("bad\nref")),
        Err(SandboxError::InvalidPolicy(_))
    ));
}

#[test]
fn hardware_probe_never_panics_on_any_platform_or_ci_runner() {
    let probe = probe_hardware_secure_enclave();
    let provider = AppleSecureEnclaveProvider::new();
    let posture = provider.detect_capability();
    let report = provider.posture_report();

    assert!(matches!(
        posture,
        HardwareIsolationPosture::AppleSecureEnclave | HardwareIsolationPosture::SoftwareOnly
    ));
    assert_eq!(report.posture, posture);
    assert_eq!(probe.posture, posture);

    #[cfg(not(target_os = "macos"))]
    {
        assert!(!probe.available);
        assert!(!probe.verified);
        assert_eq!(posture, HardwareIsolationPosture::SoftwareOnly);
        assert!(!provider.is_hardware_backed());
        assert!(matches!(
            provider.generate_device_key("non-macos-key"),
            Err(SandboxError::UnsupportedPlatform(_))
        ));
    }
}

#[test]
#[ignore = "requires physical Apple Secure Enclave hardware and signed app bundle"]
fn apple_secure_enclave_hardware_key_lifecycle_round_trip() {
    let provider = AppleSecureEnclaveProvider::new()
        .with_key_config(SecureEnclaveKeyConfig::ephemeral_default());

    assert_eq!(
        provider.detect_capability(),
        HardwareIsolationPosture::AppleSecureEnclave,
        "physical Apple Secure Enclave hardware must be available for ignored hardware test"
    );
    assert!(provider.is_hardware_backed());

    let key_id = "veil-hw-test-key";
    let handle = provider
        .generate_device_key(key_id)
        .expect("create non-exportable Secure Enclave P-256 key");
    assert!(handle.hardware_backed);
    assert_eq!(handle.algorithm, SECURE_ENCLAVE_KEY_ALGORITHM);
    validate_p256_uncompressed_public_key(&handle.public_key_bytes)
        .expect("hardware P-256 public key must be 65-byte ANSI X9.63");

    // Non-exportability proof: private key export MUST be rejected by Security.framework.
    assert!(provider.attempt_export_private_key(key_id).is_err());
    assert!(
        provider
            .verify_non_exportable(key_id)
            .expect("verify hardware key is non-exportable and Secure Enclave token backed")
    );

    // Hardware ECDSA-P256-SHA256 sign/verify round-trip.
    let challenge = b"veil-physical-secure-enclave-challenge";
    let sig = provider
        .sign_challenge(key_id, challenge)
        .expect("hardware ECDSA sign");
    assert!(
        provider
            .verify_challenge_signature(key_id, &handle.public_key_bytes, challenge, &sig)
            .expect("verify hardware ECDSA signature")
    );
    assert!(
        !provider
            .verify_challenge_signature(key_id, &handle.public_key_bytes, b"wrong-msg", &sig)
            .expect("reject tampered message")
    );

    // Hardware ECDH-X963-SHA256 seal & unwrap round-trip.
    let dek = generate_symmetric_key(MemoryLockPolicy::BestEffort).expect("generate DEK");
    let sealed = provider
        .seal_key_material(key_id, &dek, b"hw-seal-aad")
        .expect("seal DEK to hardware Secure Enclave key");
    assert!(sealed.wrapped_kek.is_none());
    let unwrapped = provider
        .unwrap_key_material(&sealed, b"hw-seal-aad")
        .expect("unwrap DEK inside Apple Secure Enclave");
    assert_eq!(unwrapped.as_slice(), dek.as_slice());

    // Verified ABAC posture payload reports `"apple_secure_enclave"`.
    let attestation = provider
        .attestation_payload(Some(key_id))
        .expect("build hardware attestation payload");
    assert_eq!(
        attestation.hardware_isolation_posture,
        HardwareIsolationPosture::AppleSecureEnclave
    );
    assert!(attestation.hardware_backed);
    assert!(attestation.verified);

    provider
        .delete_key(key_id)
        .expect("clean up ephemeral hardware key");
}
