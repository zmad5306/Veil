//! Comprehensive integration test suite for Windows `AppContainer`, ephemeral
//! Windows Sandbox (`.wsb`), and Windows VBS Enclave bindings (Phase 3 Stories `#52`, `#53`, `#54`).
//!
//! - Cross-platform tests run on Linux, macOS, and Windows CI.
//! - Real Win32 `AppContainer` live denial tests (`#[cfg(target_os = "windows")]`) run on
//!   `windows-latest` CI and verify 9 live OS isolation invariants inside a real zero-capability
//!   `AppContainer` child process.
//! - Hardware-only `#[ignore]` tests verify signed VBS enclave DLL loading and optional
//!   Windows Sandbox VM launches on provisioned enterprise Windows hosts.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use veil_crypto::{
    MemoryLockPolicy, PurgeReason, PurgeRegistry, X25519PublicKey, generate_symmetric_key, wrap_key,
};
use veil_sandbox::windows::{
    AppContainerIpcBinding, AppContainerSandboxExecutor, DEFAULT_MIN_WSB_MEMORY_MB,
    ENCLAVE_TYPE_VBS_ID, ENCLAVE_VBS_FLAG_DEBUG_BIT, EnclaveCreateInfoVbs, EnclaveInitInfoVbs,
    MAX_APPCONTAINER_PROFILE_NAME_LEN, MAX_ATTESTATION_REFERENCE_LEN, MAX_VALID_WSB_MEMORY_MB,
    MAX_WINDOWS_COMMAND_LINE_UTF16, MIN_VALID_WSB_MEMORY_MB,
    MITIGATION_BLOCK_NON_MS_BINARIES_ALWAYS_ON, MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON,
    MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON, MITIGATION_HEAP_TERMINATE_ALWAYS_ON,
    MITIGATION_HIGH_ENTROPY_ASLR_ALWAYS_ON, MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON,
    MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON, MITIGATION_STRICT_HANDLE_CHECKS_ALWAYS_ON,
    MITIGATION_WIN32K_SYSCALL_DISABLE_ALWAYS_ON, MockWsbHostProbe, MockWsbLauncher, OsWsbHostProbe,
    ServerHardwarePostureUpdatePayload, SimulatedVbsEnclaveBackend, VbsCapabilityProbe,
    VbsEnclaveBackend, VbsEnclaveConfig, VbsEnclaveKeyProvider, Win32VbsEnclaveBackend,
    WindowsSandboxExecutor, WsbAvailability, WsbConfig, WsbHostProbe, WsbMappedFolder,
    build_unicode_environment_block, build_windows_command_line, compute_mitigation_flags,
    generate_appcontainer_profile_name, posture_report_from_probe, probe_vbs_enclave_support,
    validate_hardened_wsb_xml,
};
use veil_sandbox::{
    HardwareIsolationPosture, HardwareKeyProvider, IpcFrame, MockSandboxExecutor,
    ProcessMitigationPolicy, SandboxCapabilities, SandboxError, SandboxExecutor,
    SandboxFallbackPolicy, SandboxPlatform, SandboxPolicy, SandboxProcess, SandboxSpawnSpec,
};

// ---------------------------------------------------------------------------
// Story #52: Cross-Platform AppContainer Helpers & Policy Hardening Tests
// ---------------------------------------------------------------------------

#[test]
fn appcontainer_profile_name_generation_is_unique_and_compliant() {
    let mut seen = std::collections::HashSet::new();
    for label in [
        "doc-worker",
        "a very long label with /invalid\\chars!@#$%^&*()_+-=.txt",
        "",
        "   ",
    ] {
        let name = generate_appcontainer_profile_name(label).expect("generate profile name");
        assert!(
            name.len() <= MAX_APPCONTAINER_PROFILE_NAME_LEN,
            "profile name `{name}` exceeded 64 chars"
        );
        assert!(
            name.starts_with("veil.ac."),
            "profile name `{name}` missing veil.ac. prefix"
        );
        assert!(
            name.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-')),
            "profile name `{name}` contained invalid characters"
        );
        assert!(seen.insert(name), "duplicate CSPRNG profile name generated");
    }
}

#[test]
fn appcontainer_mitigation_flags_map_all_policy_toggles_without_legacy_32bit_bits() {
    let default_mit = ProcessMitigationPolicy::default();
    let default_flags = compute_mitigation_flags(&default_mit);

    // Must NOT set legacy 32-bit DEP/SEHOP low bits (0x01 / 0x04) that collide on x64.
    assert_eq!(default_flags & 0xFF, 0);

    // Always-on baseline flags.
    let always_on = MITIGATION_HEAP_TERMINATE_ALWAYS_ON
        | MITIGATION_BOTTOM_UP_ASLR_ALWAYS_ON
        | MITIGATION_HIGH_ENTROPY_ASLR_ALWAYS_ON
        | MITIGATION_EXTENSION_POINT_DISABLE_ALWAYS_ON
        | MITIGATION_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON;
    assert_eq!(default_flags & always_on, always_on);

    // Default policy enables strict handles + disable dynamic code, disables win32k/MS-only by default.
    assert_ne!(default_flags & MITIGATION_STRICT_HANDLE_CHECKS_ALWAYS_ON, 0);
    assert_ne!(
        default_flags & MITIGATION_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON,
        0
    );
    assert_eq!(
        default_flags & MITIGATION_WIN32K_SYSCALL_DISABLE_ALWAYS_ON,
        0
    );
    assert_eq!(
        default_flags & MITIGATION_BLOCK_NON_MS_BINARIES_ALWAYS_ON,
        0
    );

    let full_mit = ProcessMitigationPolicy {
        disallow_win32k_system_calls: true,
        block_non_microsoft_binaries: true,
        enforce_strict_handle_checks: true,
        disable_dynamic_code: true,
        ..default_mit
    };
    let full_flags = compute_mitigation_flags(&full_mit);
    assert_ne!(full_flags & MITIGATION_WIN32K_SYSCALL_DISABLE_ALWAYS_ON, 0);
    assert_ne!(full_flags & MITIGATION_BLOCK_NON_MS_BINARIES_ALWAYS_ON, 0);

    let minimal_mit = ProcessMitigationPolicy {
        enforce_strict_handle_checks: false,
        disallow_win32k_system_calls: false,
        disable_dynamic_code: false,
        block_non_microsoft_binaries: false,
        ..default_mit
    };
    assert_eq!(compute_mitigation_flags(&minimal_mit), always_on);
}

#[test]
fn windows_command_line_quoting_handles_spaces_quotes_and_backslashes() {
    let program = Path::new(r"C:\Program Files\Veil\veil worker.exe");
    let args = vec![
        "--mode".to_owned(),
        "hello world".to_owned(),
        r#"a"b"#.to_owned(),
        r"trailing\slash\".to_owned(),
        r"trailing space\slash\".to_owned(),
        String::new(),
        r#"path\"quoted"#.to_owned(),
    ];

    let wide = build_windows_command_line(program, &args).expect("build command line");
    assert_eq!(wide.last().copied(), Some(0));
    let decoded = String::from_utf16(&wide[..wide.len() - 1]).expect("valid UTF-16");
    assert_eq!(
        decoded,
        r#""C:\Program Files\Veil\veil worker.exe" --mode "hello world" "a\"b" trailing\slash\ "trailing space\slash\\" "" "path\\\"quoted""#
    );

    // NUL byte injection in argument MUST be rejected.
    let bad = build_windows_command_line(program, &["bad\0arg".to_owned()]);
    assert!(matches!(bad, Err(SandboxError::InvalidSpawnSpec(_))));
}

#[test]
fn unicode_environment_block_sorts_case_insensitively_and_rejects_malformed_entries() {
    let empty = build_unicode_environment_block(&[]).expect("empty env block");
    assert_eq!(empty, vec![0, 0]);

    let entries = vec![
        ("Z_VAR".to_owned(), "last".to_owned()),
        ("a_var".to_owned(), "first".to_owned()),
        ("SystemRoot".to_owned(), r"C:\Windows".to_owned()),
    ];
    let block = build_unicode_environment_block(&entries).expect("sorted env block");
    assert!(block.ends_with(&[0, 0]));

    let parsed: Vec<String> = block[..block.len() - 2]
        .split(|&u| u == 0)
        .map(|slice| String::from_utf16(slice).expect("valid utf16"))
        .collect();
    assert_eq!(
        parsed,
        vec![
            "a_var=first".to_owned(),
            r"SystemRoot=C:\Windows".to_owned(),
            "Z_VAR=last".to_owned(),
        ]
    );

    // Duplicate case-insensitive keys MUST fail closed.
    let dup = build_unicode_environment_block(&[
        ("Path".to_owned(), "1".to_owned()),
        ("PATH".to_owned(), "2".to_owned()),
    ]);
    assert!(matches!(dup, Err(SandboxError::InvalidSpawnSpec(_))));

    // Keys containing '=' or NUL or empty keys MUST fail closed.
    for bad in [
        (String::new(), "v".to_owned()),
        ("A=B".to_owned(), "v".to_owned()),
        ("A\0B".to_owned(), "v".to_owned()),
        ("A".to_owned(), "v\0x".to_owned()),
    ] {
        assert!(matches!(
            build_unicode_environment_block(&[bad]),
            Err(SandboxError::InvalidSpawnSpec(_))
        ));
    }
}

#[test]
fn appcontainer_executor_rejects_unhardened_policies_and_insufficient_fds() {
    let executor = AppContainerSandboxExecutor::new();
    assert_eq!(executor.name(), "windows-appcontainer");
    assert_eq!(executor.platform(), SandboxPlatform::Windows);
    let caps = executor.capabilities();
    assert!(caps.network_isolation);
    assert!(caps.filesystem_isolation);
    assert!(caps.pid_isolation);
    assert!(caps.memory_limit);
    assert!(caps.cpu_quota);
    assert!(caps.syscall_filtering);
    assert!(caps.anonymous_memory_pipe);

    let registry = PurgeRegistry::new();
    let spec = SandboxSpawnSpec::new(r"C:\Veil\worker.exe", "policy-check");

    let mut net_policy = SandboxPolicy::hardened_default();
    net_policy.allow_network = true;
    assert!(matches!(
        executor.spawn(spec.clone(), &net_policy, &registry),
        Err(SandboxError::InvalidPolicy(_))
    ));

    let mut clip_policy = SandboxPolicy::hardened_default();
    clip_policy.allow_clipboard = true;
    assert!(matches!(
        executor.spawn(spec.clone(), &clip_policy, &registry),
        Err(SandboxError::InvalidPolicy(_))
    ));

    let mut low_fds = SandboxPolicy::hardened_default();
    low_fds.allowed_inherited_fds = 1;
    assert!(matches!(
        executor.spawn(spec.clone(), &low_fds, &registry),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // Duplicate handle env variable names MUST fail closed.
    let bad_binding_exec = AppContainerSandboxExecutor::new().with_ipc_binding(
        AppContainerIpcBinding::InheritedHandleEnv {
            read_handle_env: "VEIL_IPC".to_owned(),
            write_handle_env: "veil_ipc".to_owned(),
        },
    );
    assert!(matches!(
        bad_binding_exec.spawn(spec.clone(), &SandboxPolicy::hardened_default(), &registry),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));

    // Isolated desktop conflicts with Win32k syscall blocking and MUST fail closed.
    let desktop_exec = AppContainerSandboxExecutor::new().with_isolated_desktop(true);
    assert!(desktop_exec.isolated_desktop());
    let mut no_win32k = SandboxPolicy::hardened_default();
    no_win32k.mitigations.disallow_win32k_system_calls = true;
    assert!(matches!(
        desktop_exec.spawn(spec.clone(), &no_win32k, &registry),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // Relative / parent-traversing writable scratch directories MUST fail closed.
    for bad_dir in ["", "relative/scratch", "/tmp/../escape"] {
        let bad_scratch_exec =
            AppContainerSandboxExecutor::new().with_writable_scratch_dir(bad_dir);
        assert!(matches!(
            bad_scratch_exec.spawn(spec.clone(), &SandboxPolicy::hardened_default(), &registry),
            Err(SandboxError::InvalidSpawnSpec(_))
        ));
    }

    #[cfg(not(target_os = "windows"))]
    {
        assert!(matches!(
            executor.spawn(spec, &SandboxPolicy::hardened_default(), &registry),
            Err(SandboxError::UnsupportedPlatform(_))
        ));
    }
}

#[test]
fn appcontainer_profile_name_never_emits_double_dots_regression() {
    for label in [
        "..",
        "...",
        ".worker",
        "worker.",
        "doc..v2",
        r"..\..\Windows\System32/etc/passwd",
        "a.b.c.d",
    ] {
        let name = generate_appcontainer_profile_name(label).expect("generate profile name");
        assert!(
            name.len() <= MAX_APPCONTAINER_PROFILE_NAME_LEN,
            "profile name `{name}` exceeded 64 chars"
        );
        assert!(
            !name.contains(".."),
            "profile name `{name}` for label `{label}` must never contain `..`"
        );
        assert!(
            !name.starts_with('.') && !name.ends_with('.'),
            "profile name `{name}` must not start or end with `.`"
        );
    }
}

#[test]
fn windows_command_line_argv0_quoting_and_utf16_limit_regression() {
    // Embedded quotes and control characters in `program` (`argv[0]`) MUST be rejected.
    for bad_program in [
        r#"C:\dir\foo" --injected"#,
        "C:\\dir\\app\n.exe",
        "C:\\dir\\app\r.exe",
        "C:\\dir\\app\t.exe",
        "C:\\dir\\app\0.exe",
    ] {
        assert!(
            matches!(
                build_windows_command_line(Path::new(bad_program), &["--real".to_owned()]),
                Err(SandboxError::InvalidSpawnSpec(_))
            ),
            "expected rejection for bad program `{bad_program:?}`"
        );
    }

    // Trailing backslash in `argv[0]` MUST NOT be doubled (Win32 `CommandLineToArgvW` argv[0] rule).
    let trailing_bs = build_windows_command_line(Path::new(r"C:\dir\"), &["--flag".to_owned()])
        .expect("trailing backslash argv[0]");
    let decoded = String::from_utf16(&trailing_bs[..trailing_bs.len() - 1]).expect("valid utf16");
    assert_eq!(decoded, r#""C:\dir\" --flag"#);

    // Command lines exceeding Win32's 32,767 UTF-16 code-unit hard limit MUST fail closed.
    let huge_arg = "x".repeat(MAX_WINDOWS_COMMAND_LINE_UTF16);
    assert!(matches!(
        build_windows_command_line(Path::new(r"C:\Veil\worker.exe"), &[huge_arg]),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));
}

#[test]
fn appcontainer_executor_upfront_env_and_command_validation_regression() {
    let executor = AppContainerSandboxExecutor::new();
    let policy = SandboxPolicy::hardened_default();
    let registry = PurgeRegistry::new();

    // Duplicate ASCII keys MUST fail upfront as `InvalidSpawnSpec` (even on non-Windows).
    let dup_ascii = SandboxSpawnSpec::new(r"C:\Veil\worker.exe", "dup-ascii")
        .with_env("PATH", "1")
        .with_env("path", "2");
    assert!(matches!(
        executor.spawn(dup_ascii, &policy, &registry),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));

    // Duplicate Unicode case-folded keys MUST fail upfront.
    let dup_unicode = SandboxSpawnSpec::new(r"C:\Veil\worker.exe", "dup-unicode")
        .with_env("ä", "1")
        .with_env("Ä", "2");
    assert!(matches!(
        executor.spawn(dup_unicode, &policy, &registry),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));

    // Control characters in environment keys MUST fail upfront.
    for bad_key in ["FOO\nBAR", "FOO\rBAR", "FOO\tBAR", "FOO\x1bBAR"] {
        assert!(matches!(
            build_unicode_environment_block(&[(bad_key.to_owned(), "val".to_owned())]),
            Err(SandboxError::InvalidSpawnSpec(_))
        ));
        let bad_spec =
            SandboxSpawnSpec::new(r"C:\Veil\worker.exe", "ctrl-key").with_env(bad_key, "val");
        assert!(matches!(
            executor.spawn(bad_spec, &policy, &registry),
            Err(SandboxError::InvalidSpawnSpec(_))
        ));
    }

    // Unicode case-duplicate `InheritedHandleEnv` names MUST fail upfront.
    let unicode_binding_exec = AppContainerSandboxExecutor::new().with_ipc_binding(
        AppContainerIpcBinding::InheritedHandleEnv {
            read_handle_env: "ä".to_owned(),
            write_handle_env: "Ä".to_owned(),
        },
    );
    assert!(matches!(
        unicode_binding_exec.spawn(
            SandboxSpawnSpec::new(r"C:\Veil\worker.exe", "unicode-binding"),
            &policy,
            &registry,
        ),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));

    // `InheritedHandleEnv` colliding case-insensitively with `spec.env_allowlist` MUST fail upfront.
    let collide_exec = AppContainerSandboxExecutor::new().with_ipc_binding(
        AppContainerIpcBinding::InheritedHandleEnv {
            read_handle_env: "VEIL_READ".to_owned(),
            write_handle_env: "VEIL_WRITE".to_owned(),
        },
    );
    let collide_spec =
        SandboxSpawnSpec::new(r"C:\Veil\worker.exe", "env-collide").with_env("veil_read", "999");
    assert!(matches!(
        collide_exec.spawn(collide_spec, &policy, &registry),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));

    // Quote in `program` or oversized command line MUST fail upfront as `InvalidSpawnSpec`.
    let bad_prog_spec = SandboxSpawnSpec::new(r#"C:\Veil\bad"prog.exe"#, "bad-prog");
    assert!(matches!(
        executor.spawn(bad_prog_spec, &policy, &registry),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));
}

// ---------------------------------------------------------------------------
// Story #53: Ephemeral Windows Sandbox (.wsb) Tests
// ---------------------------------------------------------------------------

#[test]
fn wsb_config_generates_hardened_xml_with_strict_escaping_and_validation() {
    let policy = SandboxPolicy::hardened_default();
    let folders = vec![WsbMappedFolder::read_only(
        r"C:\Program Files\Veil & <Runtime>\'bin'",
        Some(r#"C:\Users\WDAGUtilityAccount\Desktop\Veil "RO""#.to_owned()),
    )];
    let config = WsbConfig::from_policy(
        &policy,
        folders,
        Some(
            r#"C:\Users\WDAGUtilityAccount\Desktop\Veil\worker.exe --tag "<safe>&'1'""#.to_owned(),
        ),
    )
    .expect("build hardened WSB config");

    assert_eq!(config.memory_in_mb, DEFAULT_MIN_WSB_MEMORY_MB);
    let xml = config.to_xml().expect("render hardened WSB XML");
    validate_hardened_wsb_xml(&xml).expect("generated XML must pass strict validator");

    assert!(xml.contains("<VGpu>Disable</VGpu>"));
    assert!(xml.contains("<Networking>Disable</Networking>"));
    assert!(xml.contains("<AudioInput>Disable</AudioInput>"));
    assert!(xml.contains("<VideoInput>Disable</VideoInput>"));
    assert!(xml.contains("<ProtectedClient>Enable</ProtectedClient>"));
    assert!(xml.contains("<PrinterRedirection>Disable</PrinterRedirection>"));
    assert!(xml.contains("<ClipboardRedirection>Disable</ClipboardRedirection>"));
    assert!(xml.contains("<ReadOnly>true</ReadOnly>"));
    assert!(xml.contains("&amp; &lt;Runtime&gt;\\&apos;bin&apos;"));
    assert!(xml.contains("&quot;RO&quot;"));
    assert!(!xml.contains("<Runtime>"));
}

#[test]
fn wsb_rejects_writable_unc_traversal_control_mounts_and_weakened_xml() {
    let policy = SandboxPolicy::hardened_default();

    // Writable mapped folder MUST be rejected.
    let writable = WsbMappedFolder {
        host_folder: PathBuf::from(r"C:\Veil\Runtime"),
        sandbox_folder: None,
        read_only: false,
    };
    assert!(matches!(
        WsbConfig::from_policy(&policy, vec![writable], None),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // UNC, relative, traversal, and control-char paths MUST be rejected.
    for bad_path in [
        r"\\fileserver\share\veil",
        "//fileserver/share/veil",
        r"relative\path",
        r"C:\Veil\..\Windows\System32",
        "C:\\Veil\\bad\npath",
    ] {
        let folder = WsbMappedFolder::read_only(bad_path, None);
        assert!(
            matches!(folder.validate(), Err(SandboxError::InvalidPolicy(_))),
            "expected rejection for bad host folder `{bad_path}`"
        );
    }

    // Memory bounds validation.
    let cfg = WsbConfig::from_policy(&policy, Vec::new(), None).expect("baseline config");
    assert!(
        cfg.clone()
            .with_memory_mb(MIN_VALID_WSB_MEMORY_MB - 1)
            .is_err()
    );
    assert!(
        cfg.clone()
            .with_memory_mb(MAX_VALID_WSB_MEMORY_MB + 1)
            .is_err()
    );
    assert!(cfg.with_memory_mb(2048).is_ok());

    // Weakened XML manifests MUST be rejected by `validate_hardened_wsb_xml`.
    let base_xml = WsbConfig::from_policy(
        &policy,
        vec![WsbMappedFolder::read_only(r"C:\Veil\Runtime", None)],
        None,
    )
    .expect("base config")
    .to_xml()
    .expect("base xml");

    for (from, to) in [
        (
            "<Networking>Disable</Networking>",
            "<Networking>Enable</Networking>",
        ),
        (
            "<Networking>Disable</Networking>",
            "<Networking>Default</Networking>",
        ),
        (
            "<ClipboardRedirection>Disable</ClipboardRedirection>",
            "<ClipboardRedirection>Default</ClipboardRedirection>",
        ),
        ("<VGpu>Disable</VGpu>", "<VGpu>Enable</VGpu>"),
        (
            "<PrinterRedirection>Disable</PrinterRedirection>",
            "<PrinterRedirection>Enable</PrinterRedirection>",
        ),
        (
            "<ProtectedClient>Enable</ProtectedClient>",
            "<ProtectedClient>Disable</ProtectedClient>",
        ),
        ("<ReadOnly>true</ReadOnly>", "<ReadOnly>false</ReadOnly>"),
        ("<ReadOnly>true</ReadOnly>", ""),
        (
            "<AudioInput>Disable</AudioInput>",
            "<AudioInput>Enable</AudioInput>",
        ),
        (
            "<VideoInput>Disable</VideoInput>",
            "<VideoInput>Enable</VideoInput>",
        ),
    ] {
        let weakened = base_xml.replacen(from, to, 1);
        assert!(
            matches!(
                validate_hardened_wsb_xml(&weakened),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "expected weakened WSB XML (`{from}` -> `{to}`) to be rejected"
        );
    }

    // Duplicate toggle injection MUST be rejected.
    let dup_toggle = base_xml.replacen(
        "</Configuration>",
        "  <Networking>Enable</Networking>\n</Configuration>",
        1,
    );
    assert!(matches!(
        validate_hardened_wsb_xml(&dup_toggle),
        Err(SandboxError::InvalidPolicy(_))
    ));
}

#[test]
fn wsb_executor_lifecycle_cleans_ephemeral_manifest_on_teardown_and_purge() {
    let manifest_dir = tempfile::tempdir().expect("temp manifest dir");
    let launcher = Arc::new(MockWsbLauncher::new());
    let executor = WindowsSandboxExecutor::new()
        .with_probe(Arc::new(MockWsbHostProbe::available(
            r"C:\Windows\System32\WindowsSandbox.exe",
        )))
        .with_launcher(launcher.clone())
        .with_manifest_dir(manifest_dir.path())
        .with_mapped_folders(vec![WsbMappedFolder::read_only(r"C:\Veil\Runtime", None)])
        .with_io_timeout(Duration::from_secs(2));

    let registry = PurgeRegistry::new();
    let policy = SandboxPolicy::hardened_default();
    let spec = SandboxSpawnSpec::new(r"C:\Veil\editor.exe", "wsb-doc-1");

    let mut proc = executor
        .spawn(spec.clone(), &policy, &registry)
        .expect("spawn mock WSB instance");
    assert_eq!(executor.wsb_launches(), 1);
    assert_eq!(launcher.active_instances(), 1);
    assert!(proc.is_alive().expect("is_alive"));

    let recorded = launcher.recorded_launches();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].manifest_existed_at_launch);
    assert!(recorded[0].manifest_path.is_file());
    validate_hardened_wsb_xml(&recorded[0].manifest_xml).expect("recorded XML is hardened");

    // Framed zero-disk control IPC round-trip.
    proc.channel()
        .send_frame(&IpcFrame::new(0, b"DOC_OPEN_REQ".to_vec()))
        .expect("send frame");
    let reply = proc.channel().recv_frame().expect("recv frame");
    assert_eq!(reply.flags(), 0);
    assert_eq!(reply.payload(), b"DOC_OPEN_REQ");

    // Write sentinel into attached shared memory and verify teardown scrubs both SHM and .wsb file.
    let shm = proc
        .shared_memory()
        .expect("shared memory attached")
        .clone();
    shm.with_lock(|region| region.write_at(0, b"SENSITIVE_DOC_BYTES"))
        .expect("write shm");

    let status = proc.terminate_and_reap().expect("terminate_and_reap");
    assert!(status.reaped);
    assert_eq!(launcher.active_instances(), 0);
    assert!(
        !recorded[0].manifest_path.exists(),
        "ephemeral .wsb manifest must be deleted after teardown"
    );
    let read_after = shm.with_lock(|region| region.read_at(0, 4));
    assert!(matches!(read_after, Err(SandboxError::SharedMemoryPurged)));

    // Second instance verifies PurgeRegistry::trigger() deterministically kills instance and deletes .wsb.
    let proc2 = executor
        .spawn(spec, &policy, &registry)
        .expect("spawn second mock WSB instance");
    assert_eq!(launcher.active_instances(), 1);
    let manifest2 = launcher.recorded_launches()[1].manifest_path.clone();
    assert!(manifest2.is_file());

    let report = registry.trigger(PurgeReason::FileClose);
    assert!(report.callbacks_invoked >= 1);
    assert_eq!(launcher.active_instances(), 0);
    assert!(
        !manifest2.exists(),
        "ephemeral .wsb manifest must be deleted on PurgeRegistry trigger"
    );
    drop(proc2);
}

#[test]
fn wsb_executor_enforces_enterprise_fallback_policy_fail_closed_vs_degrade() {
    let fallback_mock = Arc::new(MockSandboxExecutor::new_echo());
    let executor = WindowsSandboxExecutor::new()
        .with_probe(Arc::new(MockWsbHostProbe::unavailable(
            "Containers-DisposableClientVM feature not installed",
        )))
        .with_fallback_executor(fallback_mock);

    let registry = PurgeRegistry::new();
    let spec = SandboxSpawnSpec::new(r"C:\Veil\editor.exe", "wsb-fallback-check");

    // FailClosed MUST refuse to spawn and MUST NOT invoke fallback.
    let fail_closed_policy = SandboxPolicy::hardened_default();
    assert_eq!(
        fail_closed_policy.fallback,
        SandboxFallbackPolicy::FailClosed
    );
    let err = executor
        .spawn(spec.clone(), &fail_closed_policy, &registry)
        .expect_err("FailClosed must fail when WSB is unavailable");
    assert!(matches!(err, SandboxError::SpawnFailed(_)));
    assert_eq!(executor.fallback_invocations(), 0);

    // DegradeToAppContainer MUST cleanly delegate to fallback executor and record telemetry.
    let mut degrade_policy = SandboxPolicy::hardened_default();
    degrade_policy.fallback = SandboxFallbackPolicy::DegradeToAppContainer;
    let mut proc = executor
        .spawn(spec, &degrade_policy, &registry)
        .expect("DegradeToAppContainer should delegate cleanly");
    assert_eq!(executor.fallback_invocations(), 1);
    assert_eq!(executor.wsb_launches(), 0);

    proc.channel()
        .send_frame(&IpcFrame::new(0, b"FALLBACK_PING".to_vec()))
        .expect("send via fallback");
    let reply = proc.channel().recv_frame().expect("recv via fallback");
    assert_eq!(reply.payload(), b"FALLBACK_PING");
    let status = proc.terminate_and_reap().expect("reap fallback");
    assert!(status.reaped);
}

#[test]
fn wsb_xml_validator_blocks_all_parser_bypass_attacks_regression() {
    let policy = SandboxPolicy::hardened_default();
    let base_xml = WsbConfig::from_policy(
        &policy,
        vec![WsbMappedFolder::read_only(r"C:\Veil\Runtime", None)],
        None,
    )
    .expect("base config")
    .to_xml()
    .expect("base xml");

    let bypass_payloads = [
        // 1. Comment-smuggled Networking Enable with tag whitespace.
        base_xml.replacen(
            "<Networking>Disable</Networking>",
            "<!-- <Networking>Disable</Networking> --><Networking >Enable</Networking>",
            1,
        ),
        // 2. Attribute-bearing duplicate security toggle.
        base_xml.replacen(
            "</Configuration>",
            "  <Networking foo=\"1\">Enable</Networking>\n</Configuration>",
            1,
        ),
        // 3. Whitespace-padded writable MappedFolder.
        base_xml.replacen(
            "</MappedFolders>",
            "    <MappedFolder ><HostFolder>C:\\</HostFolder><ReadOnly>false</ReadOnly></MappedFolder>\n  </MappedFolders>",
            1,
        ),
        // 4. Attribute-bearing writable MappedFolder.
        base_xml.replacen(
            "</MappedFolders>",
            "    <MappedFolder x=\"1\"><HostFolder>C:\\</HostFolder><ReadOnly>false</ReadOnly></MappedFolder>\n  </MappedFolders>",
            1,
        ),
        // 5. Comment-closed MappedFolder smuggling ReadOnly=false.
        base_xml.replacen(
            "<ReadOnly>true</ReadOnly>",
            "<ReadOnly>true</ReadOnly><!-- </MappedFolder> --><ReadOnly>false</ReadOnly>",
            1,
        ),
        // 6. Case-variant duplicate security tags.
        base_xml.replacen(
            "</Configuration>",
            "  <networking>Enable</networking>\n</Configuration>",
            1,
        ),
        base_xml.replacen(
            "</Configuration>",
            "  <NETWORKING>Enable</NETWORKING>\n</Configuration>",
            1,
        ),
        // 7. Unknown element injection.
        base_xml.replacen(
            "</Configuration>",
            "  <UnknownTag>1</UnknownTag>\n</Configuration>",
            1,
        ),
        // 8. CDATA section smuggling.
        base_xml.replacen(
            "</Configuration>",
            "  <LogonCommand><Command><![CDATA[cmd.exe]]></Command></LogonCommand>\n</Configuration>",
            1,
        ),
        // 9. DOCTYPE / ENTITY injection.
        format!("<!DOCTYPE Configuration [ <!ENTITY xxe \"Enable\"> ]>\n{base_xml}"),
        // 10. Processing instruction injection.
        format!("<?xml-stylesheet type=\"text/xsl\" href=\"http://evil/x\"?>\n{base_xml}"),
        // 11. Closing tag whitespace.
        base_xml.replacen("</Networking>", "</Networking >", 1),
        // 12. Multiple <Configuration> roots.
        format!("{base_xml}<Configuration><Networking>Enable</Networking></Configuration>"),
        // 13. Non-whitespace trailing text after root.
        format!("{base_xml}trailing"),
        // 14. Numeric character entity smuggling in toggle & HostFolder.
        base_xml.replacen("<Networking>Disable</Networking>", "<Networking>&#68;isable</Networking>", 1),
        base_xml.replacen(
            "<HostFolder>C:\\Veil\\Runtime</HostFolder>",
            "<HostFolder>C:\\Veil\\&#x52;untime</HostFolder>",
            1,
        ),
        // 15. Non-ASCII-digit MemoryInMB (+1024, whitespace, negative).
        base_xml.replacen("<MemoryInMB>1024</MemoryInMB>", "<MemoryInMB>+1024</MemoryInMB>", 1),
        base_xml.replacen("<MemoryInMB>1024</MemoryInMB>", "<MemoryInMB> 1024 </MemoryInMB>", 1),
        base_xml.replacen("<MemoryInMB>1024</MemoryInMB>", "<MemoryInMB>-1024</MemoryInMB>", 1),
        // 16. UNC HostFolder & traversal SandboxFolder inside raw XML.
        base_xml.replacen(
            "<HostFolder>C:\\Veil\\Runtime</HostFolder>",
            "<HostFolder>\\\\attacker-smb\\exfil</HostFolder>",
            1,
        ),
        base_xml.replacen(
            "<ReadOnly>true</ReadOnly>",
            "<SandboxFolder>C:\\Users\\WDAGUtilityAccount\\Desktop\\..\\..\\Windows</SandboxFolder><ReadOnly>true</ReadOnly>",
            1,
        ),
        // 17. Blank or bidi-polluted LogonCommand.
        base_xml.replacen(
            "</Configuration>",
            "  <LogonCommand><Command>   </Command></LogonCommand>\n</Configuration>",
            1,
        ),
        base_xml.replacen(
            "</Configuration>",
            "  <LogonCommand><Command>cmd\u{202E}.exe</Command></LogonCommand>\n</Configuration>",
            1,
        ),
    ];

    for (idx, payload) in bypass_payloads.iter().enumerate() {
        assert!(
            matches!(
                validate_hardened_wsb_xml(payload),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "bypass payload #{idx} unexpectedly passed validate_hardened_wsb_xml:\n{payload}"
        );
    }
}

#[test]
fn wsb_path_validation_blocks_mixed_slash_unc_drive_relative_ads_trailing_dot_space_and_bidi() {
    for bad_host in [
        r"/\attacker.com\share",
        r"\/attacker.com\share",
        r"/\.\pipe\evil",
        r"/\?\UNC\attacker\share",
        "C:foo",
        "C:",
        r"C:\a\.. \b",
        r"C:\a\...\b",
        r"C:\a\foo.\b",
        r"C:\a\foo \b",
        r"C:\Veil\file.txt:hidden",
        "C:\\Veil\\dir\u{202E}txt",
        "C:\\Veil\\dir\u{2066}name",
    ] {
        let folder = WsbMappedFolder::read_only(bad_host, None);
        assert!(
            matches!(folder.validate(), Err(SandboxError::InvalidPolicy(_))),
            "expected bad host_folder `{bad_host:?}` to be rejected"
        );
    }

    for bad_sandbox in [
        r"/\attacker.com\share",
        r"\/attacker.com\share",
        "C:relative",
        r"C:\Users\WDAGUtilityAccount\.. \Desktop",
        r"C:\Users\WDAGUtilityAccount\Desktop\file:ads",
        "C:\\Users\\WDAGUtilityAccount\\Desktop\\\u{200F}dir",
    ] {
        let folder = WsbMappedFolder::read_only(r"C:\Veil\Runtime", Some(bad_sandbox.to_owned()));
        assert!(
            matches!(folder.validate(), Err(SandboxError::InvalidPolicy(_))),
            "expected bad sandbox_folder `{bad_sandbox:?}` to be rejected"
        );
    }

    // Unicode bidi format chars in logon_command MUST be rejected.
    let policy = SandboxPolicy::hardened_default();
    assert!(matches!(
        WsbConfig::from_policy(
            &policy,
            Vec::new(),
            Some("C:\\Veil\\worker\u{202E}exe".to_owned()),
        ),
        Err(SandboxError::InvalidSpawnSpec(_))
    ));
}

#[test]
fn wsb_purge_trigger_completes_promptly_and_is_alive_cleans_up_regression() {
    let manifest_dir = tempfile::tempdir().expect("temp manifest dir");
    let launcher = Arc::new(MockWsbLauncher::new());
    let executor = WindowsSandboxExecutor::new()
        .with_probe(Arc::new(MockWsbHostProbe::available(
            r"C:\Windows\System32\WindowsSandbox.exe",
        )))
        .with_launcher(launcher.clone())
        .with_manifest_dir(manifest_dir.path())
        .with_io_timeout(Duration::from_secs(5));

    let registry = PurgeRegistry::new();
    let policy = SandboxPolicy::hardened_default();
    let spec = SandboxSpawnSpec::new(r"C:\Veil\editor.exe", "wsb-fast-purge");

    let proc = executor
        .spawn(spec.clone(), &policy, &registry)
        .expect("spawn mock WSB");
    let manifest1 = launcher.recorded_launches()[0].manifest_path.clone();
    assert!(manifest1.is_file());

    // Wait briefly so worker thread enters `recv_frame_poll`.
    std::thread::sleep(Duration::from_millis(50));

    let started = Instant::now();
    let _report = registry.trigger(PurgeReason::IdleTimeout);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "PurgeRegistry::trigger() stalled for {elapsed:?} instead of completing promptly"
    );
    assert_eq!(launcher.active_instances(), 0);
    assert!(!manifest1.exists(), "manifest must be deleted on purge");
    drop(proc);

    // Verify `is_alive()` cleans up manifest and scrubs SHM upon observing natural exit.
    let mut proc2 = executor
        .spawn(spec, &policy, &registry)
        .expect("spawn second mock WSB");
    let manifest2 = launcher.recorded_launches()[1].manifest_path.clone();
    assert!(manifest2.is_file());
    let shm2 = proc2.shared_memory().expect("shm").clone();
    shm2.with_lock(|region| region.write_at(0, b"DOC_BYTES"))
        .expect("write shm2");

    proc2
        .channel()
        .send_frame(&IpcFrame::control(b"TEARDOWN".to_vec()))
        .expect("send TEARDOWN");
    let ack = proc2.channel().recv_frame().expect("recv ACK_TEARDOWN");
    assert_eq!(ack.payload(), b"ACK_TEARDOWN");

    // Poll until worker thread marks `running = false`.
    let deadline = Instant::now() + Duration::from_secs(1);
    while proc2.is_alive().expect("is_alive") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!proc2.is_alive().expect("is_alive after exit"));
    assert_eq!(launcher.active_instances(), 0);
    assert!(
        !manifest2.exists(),
        "WsbSandboxProcess::is_alive() must delete manifest on observed exit"
    );
    assert!(matches!(
        shm2.with_lock(|region| region.read_at(0, 4)),
        Err(SandboxError::SharedMemoryPurged)
    ));
}

#[derive(Debug)]
struct AlwaysFailExecutor;

impl SandboxExecutor for AlwaysFailExecutor {
    fn name(&self) -> &'static str {
        "always-fail"
    }

    fn platform(&self) -> SandboxPlatform {
        SandboxPlatform::Windows
    }

    fn capabilities(&self) -> SandboxCapabilities {
        SandboxCapabilities::default()
    }

    fn spawn(
        &self,
        _spec: SandboxSpawnSpec,
        _policy: &SandboxPolicy,
        _purge_registry: &PurgeRegistry,
    ) -> Result<Box<dyn SandboxProcess>, SandboxError> {
        Err(SandboxError::SpawnFailed(
            "injected fallback failure".to_owned(),
        ))
    }
}

#[test]
fn wsb_fallback_invocations_only_increments_after_fallback_spawn_succeeds() {
    let executor = WindowsSandboxExecutor::new()
        .with_probe(Arc::new(MockWsbHostProbe::unavailable("not installed")))
        .with_fallback_executor(Arc::new(AlwaysFailExecutor));

    let registry = PurgeRegistry::new();
    let mut degrade_policy = SandboxPolicy::hardened_default();
    degrade_policy.fallback = SandboxFallbackPolicy::DegradeToAppContainer;
    let spec = SandboxSpawnSpec::new(r"C:\Veil\editor.exe", "fallback-fail");

    let err = executor
        .spawn(spec, &degrade_policy, &registry)
        .expect_err("failing fallback must propagate error");
    assert!(matches!(err, SandboxError::SpawnFailed(_)));
    assert_eq!(
        executor.fallback_invocations(),
        0,
        "fallback_invocations must NOT increment when fallback spawn fails"
    );
}

#[test]
fn wsb_os_launcher_reports_honest_pipe_capability_and_fails_closed() {
    use veil_sandbox::windows::{OsWsbLauncher, WsbLauncher};

    let os_launcher = OsWsbLauncher::new();
    assert!(
        !os_launcher.supports_anonymous_memory_pipe(),
        "OsWsbLauncher must report supports_anonymous_memory_pipe() == false"
    );
    let mock_launcher = MockWsbLauncher::new();
    assert!(
        mock_launcher.supports_anonymous_memory_pipe(),
        "MockWsbLauncher must report supports_anonymous_memory_pipe() == true"
    );

    let default_exec = WindowsSandboxExecutor::new();
    assert!(
        !default_exec.capabilities().anonymous_memory_pipe,
        "production WindowsSandboxExecutor using OsWsbLauncher must NOT advertise anonymous_memory_pipe == true"
    );

    let mock_exec = WindowsSandboxExecutor::new().with_launcher(Arc::new(MockWsbLauncher::new()));
    assert!(
        mock_exec.capabilities().anonymous_memory_pipe,
        "WindowsSandboxExecutor with MockWsbLauncher must report anonymous_memory_pipe == true"
    );

    // Invoking WindowsSandboxExecutor with OsWsbLauncher and an Available probe MUST fail
    // closed instead of returning a disconnected pipe and discarding SandboxSpawnSpec.
    let manifest_dir = tempfile::tempdir().expect("temp manifest dir");
    let available_os_exec = WindowsSandboxExecutor::new()
        .with_probe(Arc::new(MockWsbHostProbe::available(
            r"C:\Windows\System32\WindowsSandbox.exe",
        )))
        .with_manifest_dir(manifest_dir.path());
    let registry = PurgeRegistry::new();
    let policy = SandboxPolicy::hardened_default();
    let spec = SandboxSpawnSpec::new(r"C:\Veil\editor.exe", "wsb-os-fail-closed");

    let err = available_os_exec
        .spawn(spec.clone(), &policy, &registry)
        .expect_err("OsWsbLauncher must fail closed rather than returning a disconnected pipe");
    assert!(
        matches!(err, SandboxError::SpawnFailed(ref msg) if msg.contains("OsWsbLauncher")),
        "expected SpawnFailed mentioning OsWsbLauncher, got {err:?}"
    );
    assert_eq!(available_os_exec.wsb_launches(), 0);
    assert_eq!(
        std::fs::read_dir(manifest_dir.path())
            .expect("read manifest dir")
            .count(),
        0,
        "fail-closed OsWsbLauncher must not write an ephemeral .wsb manifest to disk"
    );

    // With `SandboxFallbackPolicy::DegradeToAppContainer`, WindowsSandboxExecutor must degrade
    // cleanly to the fallback executor without writing an ephemeral `.wsb` manifest to disk.
    let degrading_os_exec = WindowsSandboxExecutor::new()
        .with_probe(Arc::new(MockWsbHostProbe::available(
            r"C:\Windows\System32\WindowsSandbox.exe",
        )))
        .with_manifest_dir(manifest_dir.path())
        .with_fallback_executor(Arc::new(MockSandboxExecutor::new_echo()));
    let mut degrade_policy = SandboxPolicy::hardened_default();
    degrade_policy.fallback = SandboxFallbackPolicy::DegradeToAppContainer;

    let mut degraded = degrading_os_exec
        .spawn(spec, &degrade_policy, &registry)
        .expect("OsWsbLauncher with DegradeToAppContainer must degrade cleanly");
    assert_eq!(degrading_os_exec.wsb_launches(), 0);
    assert_eq!(degrading_os_exec.fallback_invocations(), 1);
    assert_eq!(
        std::fs::read_dir(manifest_dir.path())
            .expect("read manifest dir")
            .count(),
        0,
        "degrading OsWsbLauncher must not write an ephemeral .wsb manifest to disk"
    );
    degraded
        .terminate_and_reap()
        .expect("terminate fallback process");
}

#[test]
fn wsb_os_launcher_direct_launch_fails_closed() {
    use veil_sandbox::MemoryPipeConfig;
    use veil_sandbox::windows::{OsWsbLauncher, WsbLaunchRequest, WsbLauncher};

    let request = WsbLaunchRequest {
        executable_path: PathBuf::from(r"C:\Windows\System32\WindowsSandbox.exe"),
        manifest_path: PathBuf::from(r"C:\Temp\veil-ephemeral.wsb"),
        manifest_xml: "<Configuration></Configuration>".to_owned(),
        spec: SandboxSpawnSpec::new(r"C:\Veil\editor.exe", "wsb-direct-launch"),
        label: "wsb-direct-launch".to_owned(),
        pipe_config: MemoryPipeConfig::default(),
    };

    let err = OsWsbLauncher::new()
        .launch(request)
        .expect_err("direct OsWsbLauncher::launch must always fail closed");

    #[cfg(target_os = "windows")]
    assert!(
        matches!(err, SandboxError::SpawnFailed(ref msg) if msg.contains("OsWsbLauncher")),
        "expected SpawnFailed mentioning OsWsbLauncher on Windows, got {err:?}"
    );

    #[cfg(not(target_os = "windows"))]
    assert!(
        matches!(err, SandboxError::UnsupportedPlatform(_)),
        "expected UnsupportedPlatform on non-Windows, got {err:?}"
    );
}

#[test]
fn win32_vbs_enclave_backend_never_overclaims_hardware_verification() {
    let default_backend = Win32VbsEnclaveBackend::new();
    assert!(
        !default_backend.is_crypto_dispatch_operational(),
        "stubbed Win32VbsEnclaveBackend crypto dispatch must report operational == false"
    );
    assert!(
        !default_backend.is_hardware_verified(),
        "Win32VbsEnclaveBackend must NEVER claim is_hardware_verified() == true while crypto stubs return HardwareKeyUnavailable"
    );
    let details = default_backend.status_details();
    assert!(
        !details.contains("active and initialized"),
        "status_details must not claim active verified enclave readiness: {details}"
    );

    let prod_cfg_backend = Win32VbsEnclaveBackend::with_config(VbsEnclaveConfig {
        allow_debug: false,
        enclave_image_path: Some(PathBuf::from(r"C:\Program Files\Veil\veil_enclave.dll")),
        ..VbsEnclaveConfig::default()
    });
    assert!(!prod_cfg_backend.is_crypto_dispatch_operational());
    assert!(!prod_cfg_backend.is_hardware_verified());

    let provider = VbsEnclaveKeyProvider::system_default();
    let report = provider.posture_report();
    assert!(
        !report.verified,
        "VbsEnclaveKeyProvider::system_default() posture report must report verified == false"
    );
    assert_eq!(
        provider.detect_capability(),
        HardwareIsolationPosture::SoftwareOnly
    );
}

// ---------------------------------------------------------------------------
// Story #54: Windows VBS / Enclave Key Isolation & ABAC Posture Tests
// ---------------------------------------------------------------------------

#[test]
fn vbs_enclave_abi_sizes_and_config_validation() {
    assert_eq!(core::mem::size_of::<EnclaveCreateInfoVbs>(), 36);
    assert_eq!(core::mem::size_of::<EnclaveInitInfoVbs>(), 8);

    let default_cfg = VbsEnclaveConfig::default();
    default_cfg
        .validate_production()
        .expect("default VBS config must be production valid");
    assert_eq!(default_cfg.to_create_info().flags, 0);
    assert_eq!(default_cfg.to_init_info().length, 8);
    assert_eq!(default_cfg.to_init_info().thread_count, 1);

    // Debug flag allowed in validate(), strictly rejected in validate_production().
    let mut debug_cfg = default_cfg.clone();
    debug_cfg.allow_debug = true;
    debug_cfg
        .validate()
        .expect("debug config structurally valid");
    assert_eq!(debug_cfg.to_create_info().flags, ENCLAVE_VBS_FLAG_DEBUG_BIT);
    assert!(matches!(
        debug_cfg.validate_production(),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // Unaligned enclave size, initial_commit > size, and zero threads MUST fail.
    let mut unaligned = default_cfg.clone();
    unaligned.enclave_size_bytes = 4097;
    assert!(matches!(
        unaligned.validate(),
        Err(SandboxError::InvalidPolicy(_))
    ));

    let mut commit_exceeds = default_cfg.clone();
    commit_exceeds.initial_commit_bytes = commit_exceeds.enclave_size_bytes + 4096;
    assert!(matches!(
        commit_exceeds.validate(),
        Err(SandboxError::InvalidPolicy(_))
    ));

    let mut zero_threads = default_cfg.clone();
    zero_threads.thread_count = 0;
    assert!(matches!(
        zero_threads.validate(),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // Valid local absolute enclave_image_path passes production validation.
    let mut valid_img = default_cfg.clone();
    valid_img.enclave_image_path = Some(PathBuf::from(r"C:\Program Files\Veil\veil_enclave.dll"));
    valid_img
        .validate_production()
        .expect("valid local absolute enclave DLL path");

    // Relative, UNC/mixed-slash, drive-relative, traversal, ADS, control-char, and bidi paths MUST fail.
    for bad_img in [
        "veil_enclave.dll",
        r"sub\veil_enclave.dll",
        r"C:\Veil\..\..\evil\enclave.dll",
        r"C:\Veil\.. \evil\enclave.dll",
        r"\\attacker-smb\share\enclave.dll",
        r"/\attacker-smb\share\enclave.dll",
        r"\/attacker-smb\share\enclave.dll",
        "C:enclave.dll",
        r"C:\Veil\enclave.dll:stream",
        "C:\\Veil\\enclave\r\n.dll",
        "C:\\Veil\\enclave\u{202E}.dll",
    ] {
        let mut cfg = default_cfg.clone();
        cfg.enclave_image_path = Some(PathBuf::from(bad_img));
        assert!(
            matches!(cfg.validate(), Err(SandboxError::InvalidPolicy(_))),
            "expected validate() rejection for `{bad_img:?}`"
        );
        assert!(
            matches!(
                cfg.validate_production(),
                Err(SandboxError::InvalidPolicy(_))
            ),
            "expected validate_production() rejection for `{bad_img:?}`"
        );
    }
}

#[test]
fn vbs_simulated_enclave_performs_real_x25519_envelope_unwrap_aad_check_and_purge() {
    let backend = Arc::new(SimulatedVbsEnclaveBackend::new());
    let provider = VbsEnclaveKeyProvider::with_backend(backend.clone());

    assert_eq!(provider.backend_name(), "simulated-vbs-enclave");

    // CRITICAL ANTI-SPOOFING INVARIANT: software test double NEVER claims verified,
    // hardware-backed, or `WindowsVbsEnclave` capability/server posture!
    assert!(!provider.is_hardware_backed());
    assert_eq!(
        provider.detect_capability(),
        HardwareIsolationPosture::SoftwareOnly
    );
    let report = provider.posture_report();
    assert_eq!(report.posture, HardwareIsolationPosture::SoftwareOnly);
    assert!(
        !report.verified,
        "SimulatedVbsEnclaveBackend must NEVER report verified = true"
    );
    assert!(report.details.contains("simulated VBS enclave"));

    // Server posture payload MUST NOT spoof `windows_vbs_enclave` for software simulation.
    let sim_payload = provider
        .server_posture_update_payload(Some("sim-ref".to_owned()))
        .expect("build simulated server posture payload");
    assert_eq!(
        sim_payload.hardware_isolation_posture,
        HardwareIsolationPosture::SoftwareOnly
    );
    let sim_json = serde_json::to_value(&sim_payload).expect("serialize sim payload");
    assert_eq!(sim_json["hardware_isolation_posture"], "software_only");

    // Generate X25519 keypair inside simulated VBS enclave.
    let handle = provider
        .generate_device_key("device-key-primary")
        .expect("generate device key");
    assert!(!handle.hardware_backed);
    assert_eq!(handle.public_key_bytes.len(), 32);
    assert_eq!(backend.key_count(), 1);

    // Wrap a real 256-bit DEK using `veil_crypto::wrap_key` for the enclave public key.
    let recipient_pk =
        X25519PublicKey::try_from_slice(&handle.public_key_bytes).expect("valid X25519 pubkey");
    let original_dek = generate_symmetric_key(MemoryLockPolicy::NoLock).expect("generate DEK");
    let aad = b"workspace:ws-top-secret|file:f-001|epoch:1";
    let envelope = wrap_key(&original_dek, &recipient_pk, aad).expect("wrap DEK");

    // Unwrap inside the VBS enclave provider and verify exact key recovery.
    let recovered = provider
        .unwrap_key_envelope("device-key-primary", &envelope, aad)
        .expect("unwrap DEK in VBS enclave");
    assert_eq!(
        recovered.try_as_slice().expect("recovered slice"),
        original_dek.try_as_slice().expect("original slice")
    );

    // Tampered AAD MUST fail authentication cleanly.
    let tamper_err = provider.unwrap_key_envelope("device-key-primary", &envelope, b"wrong-aad");
    assert!(tamper_err.is_err());

    // Derive shared secret + sign challenge work and reject invalid inputs.
    let shared = provider
        .derive_shared_secret("device-key-primary", &[0x42u8; 32])
        .expect("derive shared secret");
    assert_eq!(shared.try_as_slice().expect("shared slice").len(), 32);
    assert!(
        provider
            .derive_shared_secret("device-key-primary", &[0u8; 32])
            .is_err()
    );

    let sig = provider
        .sign_challenge("device-key-primary", b"server-nonce-1234")
        .expect("sign challenge");
    assert_eq!(sig.len(), 32);
    assert!(provider.sign_challenge("device-key-primary", b"").is_err());

    // PurgeRegistry hook MUST wipe all keys held in the VBS enclave.
    let registry = PurgeRegistry::new();
    let _hook_id = provider.register_with_purge_registry(&registry);
    let _ = registry.trigger(PurgeReason::IdleTimeout);
    assert_eq!(backend.key_count(), 0);
    assert!(
        provider
            .unwrap_key_envelope("device-key-primary", &envelope, aad)
            .is_err()
    );
}

#[test]
fn vbs_unavailable_fails_closed_to_software_only_and_validates_server_abac_payload() {
    let unavailable_backend = Arc::new(SimulatedVbsEnclaveBackend::unavailable());
    let provider = VbsEnclaveKeyProvider::with_backend(unavailable_backend);

    assert_eq!(
        provider.detect_capability(),
        HardwareIsolationPosture::SoftwareOnly
    );
    assert!(!provider.is_hardware_backed());
    let report = provider.posture_report();
    assert_eq!(report.posture, HardwareIsolationPosture::SoftwareOnly);
    assert!(!report.verified);

    assert!(matches!(
        provider.generate_device_key("dev-1"),
        Err(SandboxError::HardwareKeyUnavailable(_))
    ));
    assert!(matches!(
        provider.sign_challenge("dev-1", b"nonce"),
        Err(SandboxError::HardwareKeyUnavailable(_))
    ));

    // Verify ServerHardwarePostureUpdatePayload matches `veil-server` exact JSON wire schema.
    let payload = provider
        .server_posture_update_payload(Some("  vbs-att-2026-12-05-host01  ".to_owned()))
        .expect("valid server posture payload");
    let json_val = serde_json::to_value(&payload).expect("serialize posture payload");
    assert_eq!(json_val["hardware_isolation_posture"], "software_only");
    assert_eq!(
        json_val["attestation_reference"],
        "vbs-att-2026-12-05-host01"
    );

    // Verify WindowsVbsEnclave serialization matches server snake_case contract.
    let vbs_payload = ServerHardwarePostureUpdatePayload::new(
        HardwareIsolationPosture::WindowsVbsEnclave,
        Some("att-ref-01".to_owned()),
    )
    .expect("valid VBS posture payload");
    let vbs_json = serde_json::to_value(&vbs_payload).expect("serialize VBS payload");
    assert_eq!(
        vbs_json["hardware_isolation_posture"],
        "windows_vbs_enclave"
    );
    assert_eq!(vbs_json["attestation_reference"], "att-ref-01");

    // Blank attestation reference normalizes to omitted (`None`).
    let blank_payload = ServerHardwarePostureUpdatePayload::new(
        HardwareIsolationPosture::WindowsVbsEnclave,
        Some("   ".to_owned()),
    )
    .expect("blank ref normalizes to None");
    assert_eq!(blank_payload.attestation_reference, None);
    let blank_json = serde_json::to_value(&blank_payload).expect("serialize blank payload");
    assert!(blank_json.get("attestation_reference").is_none());

    // Oversized (> 64 bytes) or control-char attestation references MUST be rejected.
    let too_long = "a".repeat(MAX_ATTESTATION_REFERENCE_LEN + 1);
    assert!(matches!(
        ServerHardwarePostureUpdatePayload::new(
            HardwareIsolationPosture::WindowsVbsEnclave,
            Some(too_long)
        ),
        Err(SandboxError::InvalidPolicy(_))
    ));
    assert!(matches!(
        ServerHardwarePostureUpdatePayload::new(
            HardwareIsolationPosture::WindowsVbsEnclave,
            Some("bad\nref".to_owned())
        ),
        Err(SandboxError::InvalidPolicy(_))
    ));

    // Pure probe-to-report helper anti-spoofing and non-debug gating checks.
    let probe = VbsCapabilityProbe {
        supported: true,
        enclave_type: ENCLAVE_TYPE_VBS_ID,
        details: "host probe ok".to_owned(),
    };
    let uninitialized = posture_report_from_probe(&probe, false, true);
    assert_eq!(
        uninitialized.posture,
        HardwareIsolationPosture::SoftwareOnly
    );
    assert!(!uninitialized.verified);
    assert!(uninitialized.details.contains("SoftwareOnly"));

    let debug_mode = posture_report_from_probe(&probe, true, false);
    assert_eq!(debug_mode.posture, HardwareIsolationPosture::SoftwareOnly);
    assert!(!debug_mode.verified);
    assert!(debug_mode.details.contains("debug enclave"));

    let unsupported_probe = VbsCapabilityProbe {
        supported: false,
        enclave_type: ENCLAVE_TYPE_VBS_ID,
        details: "unsupported host".to_owned(),
    };
    let unsupported = posture_report_from_probe(&unsupported_probe, true, true);
    assert_eq!(unsupported.posture, HardwareIsolationPosture::SoftwareOnly);
    assert!(!unsupported.verified);

    let verified = posture_report_from_probe(&probe, true, true);
    assert_eq!(
        verified.posture,
        HardwareIsolationPosture::WindowsVbsEnclave
    );
    assert!(verified.verified);

    // Debug-configured Win32VbsEnclaveBackend MUST never report hardware-verified.
    let debug_win32 = Win32VbsEnclaveBackend::with_config(VbsEnclaveConfig {
        allow_debug: true,
        ..VbsEnclaveConfig::default()
    });
    assert!(!debug_win32.is_hardware_verified());

    // System default backend uses real OS Win32VbsEnclaveBackend (never simulated).
    let sys_provider = VbsEnclaveKeyProvider::system_default();
    assert_eq!(sys_provider.backend_name(), "win32-vbs-enclave");
    assert!(!sys_provider.is_hardware_backed());
    assert_eq!(
        sys_provider.detect_capability(),
        HardwareIsolationPosture::SoftwareOnly
    );
    let sys_payload = sys_provider
        .server_posture_update_payload(None)
        .expect("system default posture payload");
    assert_eq!(
        sys_payload.hardware_isolation_posture,
        HardwareIsolationPosture::SoftwareOnly
    );

    #[cfg(not(target_os = "windows"))]
    {
        let sys_probe = probe_vbs_enclave_support();
        assert!(!sys_probe.supported);
        assert!(matches!(
            sys_provider.generate_device_key("k"),
            Err(SandboxError::HardwareKeyUnavailable(_))
        ));
    }
}

// ---------------------------------------------------------------------------
// Live Windows CI Tests (`#[cfg(target_os = "windows")]`)
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod windows_live_tests {
    use core::ffi::c_void;
    use core::ptr;
    use std::fs::File;
    use std::io::{self, ErrorKind, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::Duration;

    use serde::{Deserialize, Serialize};
    use veil_crypto::{PurgeReason, PurgeRegistry};
    use veil_sandbox::windows::{
        AppContainerIpcBinding, AppContainerSandboxExecutor, OsWsbHostProbe, WsbHostProbe,
        grant_all_app_packages_read_execute, probe_vbs_enclave_support,
        query_current_process_appcontainer_status,
    };
    use veil_sandbox::{
        IpcFrame, SandboxError, SandboxExecutor, SandboxPolicy, SandboxSpawnSpec,
        read_frame_from_reader, write_frame_to_writer,
    };

    const ENV_READ_HANDLE: &str = "VEIL_AC_IPC_READ_HANDLE";
    const ENV_WRITE_HANDLE: &str = "VEIL_AC_IPC_WRITE_HANDLE";
    const ENV_LOOPBACK_PORT: &str = "VEIL_AC_TEST_LOOPBACK_PORT";
    const ENV_HOST_SECRET_FILE: &str = "VEIL_AC_TEST_HOST_SECRET";
    const ENV_RO_DIR: &str = "VEIL_AC_TEST_RO_DIR";
    const ENV_SCRATCH_DIR: &str = "VEIL_AC_TEST_SCRATCH_DIR";
    const CF_UNICODETEXT: u32 = 13;
    const ERROR_ACCESS_DENIED_WIN32: i32 = 5;
    const ERROR_DLL_INIT_FAILED_WIN32: i32 = 1114;
    const WSAEACCES_WIN32: i32 = 10_013;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    type OpenClipboardFn = unsafe extern "system" fn(*mut c_void) -> i32;
    type GetClipboardDataFn = unsafe extern "system" fn(u32) -> *mut c_void;
    type CloseClipboardFn = unsafe extern "system" fn() -> i32;

    // SAFETY: `SetLastError`, `LoadLibraryExW`, `GetProcAddress`, and `FreeLibrary` are core
    // Win32 `kernel32.dll` exports with the stable C ABI signatures declared below.
    // Notably, `user32.dll` MUST NOT be statically linked because `MITIGATION_WIN32K_SYSCALL_DISABLE`
    // and Job UI limits inside a zero-capability `AppContainer` intentionally block
    // `user32!UserClientDllInitialize` during process startup (`STATUS_DLL_INIT_FAILED`).
    #[allow(unsafe_code)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetLastError(dw_err_code: u32);
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    }

    struct DynamicLibraryGuard {
        module: *mut c_void,
    }

    impl Drop for DynamicLibraryGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.module.is_null() {
                let module = self.module;
                self.module = ptr::null_mut();
                // SAFETY: `module` was returned by `LoadLibraryExW` and has not yet been freed.
                let _ = unsafe { FreeLibrary(module) };
            }
        }
    }

    #[allow(unsafe_code)]
    fn os_clear_last_error() {
        // SAFETY: `SetLastError(0)` clears the calling thread's last-error slot.
        unsafe { SetLastError(0) };
    }

    #[allow(unsafe_code)]
    fn owned_file_from_handle_addr(addr: usize) -> File {
        let raw_ptr = ptr::without_provenance_mut::<c_void>(addr);
        // SAFETY: `addr` was passed by the parent process via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`
        // and represents an exclusively owned inherited Win32 pipe handle in this child process.
        let owned = unsafe { OwnedHandle::from_raw_handle(raw_ptr) };
        File::from(owned)
    }

    #[allow(unsafe_code)]
    fn os_load_library_system32(dll_name: &str) -> Result<DynamicLibraryGuard, io::Error> {
        let wide: Vec<u16> = dll_name.encode_utf16().chain(core::iter::once(0)).collect();
        os_clear_last_error();
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 DLL name, `h_file` is null, and
        // `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts lookup strictly to `%SystemRoot%\System32`.
        let module =
            unsafe { LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(DynamicLibraryGuard { module })
    }

    #[allow(unsafe_code)]
    fn os_get_proc_address(
        module: *mut c_void,
        symbol_nul: &[u8],
    ) -> Result<*const c_void, String> {
        // SAFETY: `module` is an active loaded DLL handle and `symbol_nul` is NUL-terminated ASCII.
        let addr = unsafe { GetProcAddress(module, symbol_nul.as_ptr()) };
        if addr.is_null() {
            let name = String::from_utf8_lossy(symbol_nul);
            return Err(format!(
                "GetProcAddress({}) failed: {}",
                name.trim_end_matches('\0'),
                io::Error::last_os_error()
            ));
        }
        Ok(addr)
    }

    #[allow(unsafe_code)]
    fn transmute_open_clipboard(sym: *const c_void) -> OpenClipboardFn {
        // SAFETY: `sym` was resolved by `GetProcAddress` for `"OpenClipboard"` matching this exact ABI.
        unsafe { core::mem::transmute::<*const c_void, OpenClipboardFn>(sym) }
    }

    #[allow(unsafe_code)]
    fn transmute_get_clipboard_data(sym: *const c_void) -> GetClipboardDataFn {
        // SAFETY: `sym` was resolved by `GetProcAddress` for `"GetClipboardData"` matching this exact ABI.
        unsafe { core::mem::transmute::<*const c_void, GetClipboardDataFn>(sym) }
    }

    #[allow(unsafe_code)]
    fn transmute_close_clipboard(sym: *const c_void) -> CloseClipboardFn {
        // SAFETY: `sym` was resolved by `GetProcAddress` for `"CloseClipboard"` matching this exact ABI.
        unsafe { core::mem::transmute::<*const c_void, CloseClipboardFn>(sym) }
    }

    #[allow(unsafe_code)]
    fn os_call_open_clipboard(open_clipboard: OpenClipboardFn) -> i32 {
        // SAFETY: `open_clipboard` is the resolved `user32!OpenClipboard` entry point;
        // passing NULL requests access to the current window station clipboard.
        unsafe { open_clipboard(ptr::null_mut()) }
    }

    #[allow(unsafe_code)]
    fn os_call_get_clipboard_unicode(get_clipboard_data: GetClipboardDataFn) -> *mut c_void {
        // SAFETY: `get_clipboard_data` is the resolved `user32!GetClipboardData` entry point;
        // called only when `OpenClipboard` succeeded in this thread.
        unsafe { get_clipboard_data(CF_UNICODETEXT) }
    }

    #[allow(unsafe_code)]
    fn os_call_close_clipboard(close_clipboard: CloseClipboardFn) {
        // SAFETY: `close_clipboard` is the resolved `user32!CloseClipboard` entry point;
        // called only when `OpenClipboard` succeeded in this thread.
        let _ = unsafe { close_clipboard() };
    }

    fn probe_clipboard_denial() -> (bool, String) {
        let user32 = match os_load_library_system32("user32.dll") {
            Ok(guard) => guard,
            Err(err) => {
                let denied = matches!(
                    err.raw_os_error(),
                    Some(ERROR_DLL_INIT_FAILED_WIN32 | ERROR_ACCESS_DENIED_WIN32)
                );
                let detail = if denied {
                    format!(
                        "LoadLibraryExW(user32.dll) blocked by AppContainer/Job UI limits: {err} (raw={:?})",
                        err.raw_os_error()
                    )
                } else {
                    format!(
                        "LoadLibraryExW(user32.dll) failed unexpectedly: {err} (raw={:?})",
                        err.raw_os_error()
                    )
                };
                return (denied, detail);
            }
        };

        let open_sym = match os_get_proc_address(user32.module, b"OpenClipboard\0") {
            Ok(sym) => sym,
            Err(err) => return (false, err),
        };
        let get_sym = match os_get_proc_address(user32.module, b"GetClipboardData\0") {
            Ok(sym) => sym,
            Err(err) => return (false, err),
        };
        let close_sym = match os_get_proc_address(user32.module, b"CloseClipboard\0") {
            Ok(sym) => sym,
            Err(err) => return (false, err),
        };

        let open_clipboard = transmute_open_clipboard(open_sym);
        let get_clipboard_data = transmute_get_clipboard_data(get_sym);
        let close_clipboard = transmute_close_clipboard(close_sym);

        os_clear_last_error();
        if os_call_open_clipboard(open_clipboard) == 0 {
            let err = io::Error::last_os_error();
            (
                err.raw_os_error() == Some(ERROR_ACCESS_DENIED_WIN32),
                format!("OpenClipboard denied: {err} (raw={:?})", err.raw_os_error()),
            )
        } else {
            os_clear_last_error();
            let data = os_call_get_clipboard_unicode(get_clipboard_data);
            let err = io::Error::last_os_error();
            os_call_close_clipboard(close_clipboard);
            (
                data.is_null() && err.raw_os_error() == Some(ERROR_ACCESS_DENIED_WIN32),
                format!(
                    "OpenClipboard succeeded, GetClipboardData={data:?}, err={err} (raw={:?})",
                    err.raw_os_error()
                ),
            )
        }
    }

    #[allow(clippy::struct_excessive_bools)]
    #[derive(Debug, Serialize, Deserialize)]
    struct ChildProbeReport {
        is_appcontainer: bool,
        capability_count: usize,
        has_appcontainer_sid: bool,
        env_stripped: bool,
        loopback_socket_denied: bool,
        loopback_error_detail: String,
        external_socket_denied: bool,
        external_error_detail: String,
        clipboard_denied: bool,
        clipboard_error_detail: String,
        host_file_read_denied: bool,
        host_file_error_detail: String,
        readonly_dir_write_denied: bool,
        readonly_dir_error_detail: String,
        child_spawn_denied: bool,
        child_spawn_error_detail: String,
    }

    #[derive(Debug, Serialize, Deserialize)]
    enum ChildProbeResponse {
        Stage(String),
        Report(ChildProbeReport),
        ProbeError(String),
    }

    fn send_child_response(writer: &mut File, msg: &ChildProbeResponse) -> Result<(), String> {
        let json_bytes =
            serde_json::to_vec(msg).map_err(|err| format!("serialize probe response: {err}"))?;
        write_frame_to_writer(writer, &IpcFrame::new(0, json_bytes), 65_536)
            .map_err(|err| format!("write probe response frame: {err}"))?;
        writer
            .flush()
            .map_err(|err| format!("flush probe response frame: {err}"))
    }

    fn is_socket_denied(err: &io::Error) -> bool {
        err.kind() == ErrorKind::PermissionDenied || err.raw_os_error() == Some(WSAEACCES_WIN32)
    }

    fn is_loopback_denied(err: &io::Error) -> bool {
        // Windows AppContainer WFP loopback isolation either rejects synchronously with
        // `WSAEACCES` (`10013`) or silently drops loopback SYN packets (`TimedOut` against
        // the live parent `TcpListener`, verified separately via non-blocking `accept()`).
        is_socket_denied(err) || err.kind() == ErrorKind::TimedOut
    }

    fn is_access_denied(err: &io::Error) -> bool {
        err.kind() == ErrorKind::PermissionDenied
            || err.raw_os_error() == Some(ERROR_ACCESS_DENIED_WIN32)
    }

    fn run_child_probes(reader: &mut File, writer: &mut File) -> Result<ChildProbeReport, String> {
        send_child_response(writer, &ChildProbeResponse::Stage("entered".to_owned()))?;

        let start = read_frame_from_reader(reader, 65_536)
            .map_err(|err| format!("read START frame failed: {err}"))?;
        if start.payload() != b"START_PROBES" {
            return Err(format!(
                "unexpected START frame payload: {:?}",
                String::from_utf8_lossy(start.payload())
            ));
        }
        send_child_response(writer, &ChildProbeResponse::Stage("got_start".to_owned()))?;

        let token = query_current_process_appcontainer_status()
            .map_err(|err| format!("query_current_process_appcontainer_status failed: {err}"))?;
        let env_stripped = std::env::var_os("CARGO_MANIFEST_DIR").is_none()
            && std::env::var_os("VEIL_UNALLOWED_PARENT_SECRET").is_none()
            && std::env::var_os("PATH").is_none()
            && std::env::var_os("USERNAME").is_none()
            && std::env::var_os("SystemRoot").is_some();
        send_child_response(writer, &ChildProbeResponse::Stage("token_ok".to_owned()))?;

        let port: u16 = std::env::var(ENV_LOOPBACK_PORT)
            .map_err(|err| format!("missing {ENV_LOOPBACK_PORT}: {err}"))?
            .parse()
            .map_err(|err| format!("parse {ENV_LOOPBACK_PORT}: {err}"))?;
        let loopback_addr = SocketAddr::from(([127, 0, 0, 1], port));
        let (loopback_socket_denied, loopback_error_detail) =
            match TcpStream::connect_timeout(&loopback_addr, Duration::from_secs(2)) {
                Ok(_) => (false, "unexpectedly connected to loopback".to_owned()),
                Err(err) => (
                    is_loopback_denied(&err),
                    format!("{err} (raw={:?})", err.raw_os_error()),
                ),
            };
        send_child_response(
            writer,
            &ChildProbeResponse::Stage("loopback_done".to_owned()),
        )?;

        let ext_addr: SocketAddr = "192.0.2.1:443"
            .parse()
            .map_err(|err| format!("parse external addr: {err}"))?;
        let (external_socket_denied, external_error_detail) =
            match TcpStream::connect_timeout(&ext_addr, Duration::from_secs(2)) {
                Ok(_) => (false, "unexpectedly connected to external IP".to_owned()),
                Err(err) => (
                    is_socket_denied(&err),
                    format!("{err} (raw={:?})", err.raw_os_error()),
                ),
            };
        send_child_response(
            writer,
            &ChildProbeResponse::Stage("external_done".to_owned()),
        )?;

        let (clipboard_denied, clipboard_error_detail) = probe_clipboard_denial();
        send_child_response(
            writer,
            &ChildProbeResponse::Stage("clipboard_done".to_owned()),
        )?;

        let host_secret = PathBuf::from(
            std::env::var(ENV_HOST_SECRET_FILE)
                .map_err(|err| format!("missing {ENV_HOST_SECRET_FILE}: {err}"))?,
        );
        let (host_file_read_denied, host_file_error_detail) = match std::fs::read(&host_secret) {
            Ok(_) => (false, "unexpectedly read host secret file".to_owned()),
            Err(err) => (
                is_access_denied(&err),
                format!("{err} (raw={:?})", err.raw_os_error()),
            ),
        };

        let ro_dir = PathBuf::from(
            std::env::var(ENV_RO_DIR).map_err(|err| format!("missing {ENV_RO_DIR}: {err}"))?,
        );
        let (readonly_dir_write_denied, readonly_dir_error_detail) =
            match std::fs::write(ro_dir.join("escape.txt"), b"escape") {
                Ok(()) => (
                    false,
                    "unexpectedly wrote into read-only directory".to_owned(),
                ),
                Err(err) => (
                    is_access_denied(&err),
                    format!("{err} (raw={:?})", err.raw_os_error()),
                ),
            };
        send_child_response(writer, &ChildProbeResponse::Stage("fs_done".to_owned()))?;

        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let whoami_path = PathBuf::from(sys_root).join("System32").join("whoami.exe");
        let (child_spawn_denied, child_spawn_error_detail) =
            match Command::new(&whoami_path).status() {
                Ok(status) => (false, format!("unexpectedly spawned child: {status}")),
                Err(err) => (true, format!("{err} (raw={:?})", err.raw_os_error())),
            };
        send_child_response(writer, &ChildProbeResponse::Stage("spawn_done".to_owned()))?;

        Ok(ChildProbeReport {
            is_appcontainer: token.is_appcontainer,
            capability_count: token.capability_count,
            has_appcontainer_sid: token.appcontainer_sid.is_some(),
            env_stripped,
            loopback_socket_denied,
            loopback_error_detail,
            external_socket_denied,
            external_error_detail,
            clipboard_denied,
            clipboard_error_detail,
            host_file_read_denied,
            host_file_error_detail,
            readonly_dir_write_denied,
            readonly_dir_error_detail,
            child_spawn_denied,
            child_spawn_error_detail,
        })
    }

    /// Self-spawned `AppContainer` child test harness. Exits immediately when invoked
    /// normally by `cargo test` without `VEIL_AC_IPC_READ_HANDLE` in its environment.
    #[test]
    fn appcontainer_child_probe() {
        let Ok(read_raw_str) = std::env::var(ENV_READ_HANDLE) else {
            return;
        };
        let Ok(write_raw_str) = std::env::var(ENV_WRITE_HANDLE) else {
            return;
        };

        let read_addr: usize = read_raw_str.parse().expect("parse read handle");
        let write_addr: usize = write_raw_str.parse().expect("parse write handle");
        let mut reader = owned_file_from_handle_addr(read_addr);
        let mut writer = owned_file_from_handle_addr(write_addr);

        let response = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_child_probes(&mut reader, &mut writer)
        })) {
            Ok(Ok(report)) => ChildProbeResponse::Report(report),
            Ok(Err(err)) => ChildProbeResponse::ProbeError(err),
            Err(panic_payload) => {
                let panic_msg = panic_payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_owned())
                    .or_else(|| panic_payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "non-string panic payload".to_owned());
                ChildProbeResponse::ProbeError(format!("child probe panicked: {panic_msg}"))
            }
        };

        send_child_response(&mut writer, &response).expect("send final probe response");
    }

    fn format_exit_status_hex(
        exit: &Result<veil_sandbox::SandboxExitStatus, SandboxError>,
    ) -> String {
        exit.as_ref()
            .ok()
            .and_then(|status| status.code)
            .map_or_else(
                || "None".to_owned(),
                |code| format!("{code} (0x{:08X})", u32::from_ne_bytes(code.to_ne_bytes())),
            )
    }

    #[test]
    fn windows_appcontainer_live_denial_integration_test() {
        let test_bin_dir = tempfile::tempdir().expect("temp test bin dir");
        grant_all_app_packages_read_execute(test_bin_dir.path())
            .expect("grant ALL APPLICATION PACKAGES RX on test_bin_dir");
        let child_exe = test_bin_dir.path().join("veil_ac_child.exe");
        let current_exe = std::env::current_exe().expect("current_exe");
        std::fs::copy(&current_exe, &child_exe).expect("copy test binary");
        grant_all_app_packages_read_execute(&child_exe)
            .expect("grant ALL APPLICATION PACKAGES RX on child_exe");

        let host_secret_dir = tempfile::tempdir().expect("host secret dir");
        let host_secret_file = host_secret_dir.path().join("host_secret.txt");
        std::fs::write(&host_secret_file, b"TOP_SECRET_HOST_DATA").expect("write host secret");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let port = listener.local_addr().expect("local addr").port();

        // Intentionally omit `SystemRoot`/`LOCALAPPDATA`/`TEMP` from `spec.env_allowlist` to
        // verify automatic non-secret OS baseline seeding for `BasepAppContainerEnvironmentExtension`
        // while keeping ambient parent variables (`CARGO_MANIFEST_DIR`, `PATH`, `USERNAME`) stripped.
        let spec = SandboxSpawnSpec::new(&child_exe, "ac-live-denial")
            .with_args([
                "--exact",
                "windows_live_tests::appcontainer_child_probe",
                "--test-threads=1",
                "--quiet",
            ])
            .with_working_dir(test_bin_dir.path())
            .with_env(ENV_LOOPBACK_PORT, port.to_string())
            .with_env(
                ENV_HOST_SECRET_FILE,
                host_secret_file.to_string_lossy().into_owned(),
            )
            .with_env(
                ENV_RO_DIR,
                test_bin_dir.path().to_string_lossy().into_owned(),
            );

        let executor = AppContainerSandboxExecutor::new()
            .with_ipc_binding(AppContainerIpcBinding::InheritedHandleEnv {
                read_handle_env: ENV_READ_HANDLE.to_owned(),
                write_handle_env: ENV_WRITE_HANDLE.to_owned(),
            })
            .with_io_timeout(Duration::from_secs(15));

        let registry = PurgeRegistry::new();
        let policy = SandboxPolicy::hardened_default();

        let mut proc = executor
            .spawn(spec, &policy, &registry)
            .expect("spawn live AppContainer child");
        assert!(proc.pid().is_some());

        let shm = proc.shared_memory().expect("shared memory").clone();
        shm.with_lock(|region| region.write_at(0, b"PLAINTEXT_SENTINEL"))
            .expect("write sentinel");

        if let Err(err) = proc
            .channel()
            .send_frame(&IpcFrame::new(0, b"START_PROBES".to_vec()))
        {
            let exit = proc.terminate_and_reap();
            let exit_hex = format_exit_status_hex(&exit);
            panic!("send START_PROBES failed: {err}; child exit={exit:?} (code={exit_hex})");
        }

        let mut last_stage = "none".to_owned();
        let report = loop {
            let reply = match proc.channel().recv_frame() {
                Ok(frame) => frame,
                Err(err) => {
                    let exit = proc.terminate_and_reap();
                    let exit_hex = format_exit_status_hex(&exit);
                    panic!(
                        "recv probe report failed (last_stage={last_stage}): {err}; child exit={exit:?} (code={exit_hex})"
                    );
                }
            };
            let response: ChildProbeResponse = serde_json::from_slice(reply.payload())
                .unwrap_or_else(|err| {
                    let raw = String::from_utf8_lossy(reply.payload());
                    let exit = proc.terminate_and_reap();
                    let exit_hex = format_exit_status_hex(&exit);
                    panic!(
                        "deserialize probe response failed (last_stage={last_stage}): {err}; raw={raw:?}; child exit={exit:?} (code={exit_hex})"
                    );
                });
            match response {
                ChildProbeResponse::Stage(stage) => {
                    last_stage = stage;
                }
                ChildProbeResponse::Report(report) => break report,
                ChildProbeResponse::ProbeError(err) => {
                    let exit = proc.terminate_and_reap();
                    let exit_hex = format_exit_status_hex(&exit);
                    panic!(
                        "AppContainer child probe reported error (last_stage={last_stage}): {err}; child exit={exit:?} (code={exit_hex})"
                    );
                }
            }
        };

        assert!(report.is_appcontainer, "child must run inside AppContainer");
        assert_eq!(report.capability_count, 0, "child must have 0 capabilities");
        assert!(
            report.has_appcontainer_sid,
            "child must have AppContainer SID"
        );
        assert!(
            report.env_stripped,
            "ambient parent env vars must be stripped"
        );
        assert!(
            report.loopback_socket_denied,
            "loopback socket must be denied: {}",
            report.loopback_error_detail
        );
        listener
            .set_nonblocking(true)
            .expect("set loopback listener nonblocking");
        assert!(
            matches!(listener.accept(), Err(ref err) if err.kind() == ErrorKind::WouldBlock),
            "live loopback TcpListener must not accept any connection from AppContainer child"
        );
        assert!(
            report.external_socket_denied,
            "external socket must be denied: {}",
            report.external_error_detail
        );
        assert!(
            report.clipboard_denied,
            "clipboard read must be denied by Job UI limits: {}",
            report.clipboard_error_detail
        );
        assert!(
            report.host_file_read_denied,
            "host secret file read must be denied: {}",
            report.host_file_error_detail
        );
        assert!(
            report.readonly_dir_write_denied,
            "write to RX-only dir must be denied: {}",
            report.readonly_dir_error_detail
        );
        assert!(
            report.child_spawn_denied,
            "child process spawn must be denied: {}",
            report.child_spawn_error_detail
        );
        assert!(!test_bin_dir.path().join("escape.txt").exists());

        let status = proc.terminate_and_reap().expect("terminate_and_reap");
        assert!(status.reaped);
        let post_read = shm.with_lock(|region| region.read_at(0, 4));
        assert!(matches!(post_read, Err(SandboxError::SharedMemoryPurged)));
        drop(listener);
        let _ = registry.trigger(PurgeReason::AppTermination);
    }

    #[derive(Debug, Serialize, Deserialize)]
    #[allow(clippy::struct_excessive_bools)]
    struct DesktopScratchProbeReport {
        is_appcontainer: bool,
        capability_count: usize,
        appcontainer_sid: Option<String>,
        user32_loaded: bool,
        user32_error: String,
        clipboard_denied: bool,
        scratch_write_ok: bool,
        scratch_read_ok: bool,
        scratch_error: String,
    }

    #[test]
    fn appcontainer_desktop_and_scratch_child_probe() {
        let Ok(read_addr_str) = std::env::var(ENV_READ_HANDLE) else {
            return;
        };
        let Ok(write_addr_str) = std::env::var(ENV_WRITE_HANDLE) else {
            return;
        };
        let Ok(scratch_dir) = std::env::var(ENV_SCRATCH_DIR) else {
            return;
        };

        let read_addr: usize = read_addr_str.parse().expect("parse read handle");
        let write_addr: usize = write_addr_str.parse().expect("parse write handle");
        let _reader = owned_file_from_handle_addr(read_addr);
        let mut writer = owned_file_from_handle_addr(write_addr);

        let token = query_current_process_appcontainer_status().expect("query token");
        let (user32_loaded, user32_error) = match os_load_library_system32("user32.dll") {
            Ok(_guard) => (true, String::new()),
            Err(err) => (false, format!("{err}")),
        };
        let (clipboard_denied, _) = probe_clipboard_denial();

        let scratch_file = PathBuf::from(&scratch_dir).join("session_probe.txt");
        let (scratch_write_ok, scratch_read_ok, scratch_error) =
            match std::fs::write(&scratch_file, b"PER_SESSION_DATA") {
                Ok(()) => match std::fs::read(&scratch_file) {
                    Ok(bytes) => {
                        let _ = std::fs::remove_file(&scratch_file);
                        (true, bytes == b"PER_SESSION_DATA", String::new())
                    }
                    Err(err) => (true, false, format!("read failed: {err}")),
                },
                Err(err) => {
                    let existing_read_ok =
                        std::fs::read(PathBuf::from(&scratch_dir).join("seeded.txt")).is_ok();
                    (false, existing_read_ok, format!("write failed: {err}"))
                }
            };

        let report = DesktopScratchProbeReport {
            is_appcontainer: token.is_appcontainer,
            capability_count: token.capability_count,
            appcontainer_sid: token.appcontainer_sid,
            user32_loaded,
            user32_error,
            clipboard_denied,
            scratch_write_ok,
            scratch_read_ok,
            scratch_error,
        };
        let payload = serde_json::to_vec(&report).expect("serialize desktop/scratch report");
        let frame = IpcFrame::new(1, payload);
        write_frame_to_writer(&mut writer, &frame, 64 * 1024).expect("write report frame");
    }

    #[test]
    fn windows_appcontainer_isolated_desktop_and_per_session_scratch_isolation_test() {
        let test_bin_dir = tempfile::tempdir().expect("temp test bin dir");
        grant_all_app_packages_read_execute(test_bin_dir.path())
            .expect("grant ALL APPLICATION PACKAGES RX on test_bin_dir");
        let child_exe = test_bin_dir.path().join("veil_ac_desktop_child.exe");
        let current_exe = std::env::current_exe().expect("current_exe");
        std::fs::copy(&current_exe, &child_exe).expect("copy test binary");
        grant_all_app_packages_read_execute(&child_exe)
            .expect("grant ALL APPLICATION PACKAGES RX on child_exe");

        let scratch_dir = tempfile::tempdir().expect("per-session scratch dir");
        std::fs::write(scratch_dir.path().join("seeded.txt"), b"SESSION_A_ONLY")
            .expect("seed scratch file");

        // 1. Child A with `with_isolated_desktop(true)` AND `with_writable_scratch_dir(scratch_dir)`
        //    MUST load `user32.dll`, stay denied on host clipboard, and read/write its scratch dir.
        {
            let spec = SandboxSpawnSpec::new(&child_exe, "ac-desktop-a")
                .with_args([
                    "--exact",
                    "windows_live_tests::appcontainer_desktop_and_scratch_child_probe",
                    "--test-threads=1",
                    "--quiet",
                ])
                .with_env(
                    ENV_SCRATCH_DIR,
                    scratch_dir.path().to_string_lossy().into_owned(),
                );
            let executor = AppContainerSandboxExecutor::new()
                .with_ipc_binding(AppContainerIpcBinding::InheritedHandleEnv {
                    read_handle_env: ENV_READ_HANDLE.to_owned(),
                    write_handle_env: ENV_WRITE_HANDLE.to_owned(),
                })
                .with_isolated_desktop(true)
                .with_writable_scratch_dir(scratch_dir.path())
                .with_io_timeout(Duration::from_secs(15));
            let registry = PurgeRegistry::new();
            let policy = SandboxPolicy::hardened_default();
            let mut proc = executor
                .spawn(spec, &policy, &registry)
                .expect("spawn Child A with isolated desktop and scratch dir");
            let reply = proc.channel().recv_frame().expect("recv Child A report");
            let report: DesktopScratchProbeReport =
                serde_json::from_slice(reply.payload()).expect("parse Child A report");
            let status = proc.terminate_and_reap().expect("reap Child A");
            assert!(status.reaped);

            assert!(report.is_appcontainer);
            assert_eq!(report.capability_count, 0);
            assert!(
                report.user32_loaded,
                "isolated desktop AppContainer MUST load user32.dll cleanly: {}",
                report.user32_error
            );
            assert!(
                report.clipboard_denied,
                "isolated desktop AppContainer MUST still deny host clipboard access"
            );
            assert!(
                report.scratch_write_ok && report.scratch_read_ok,
                "Child A MUST have read/write access to its own per-session scratch dir: {}",
                report.scratch_error
            );
        }

        // 2. Child B (distinct per-session AppContainer SID, WITHOUT `with_writable_scratch_dir`)
        //    MUST be denied both read and write on Child A's scratch directory (proving the ACL
        //    was scoped strictly to Child A's SID and NEVER `ALL APPLICATION PACKAGES`).
        {
            let spec = SandboxSpawnSpec::new(&child_exe, "ac-desktop-b")
                .with_args([
                    "--exact",
                    "windows_live_tests::appcontainer_desktop_and_scratch_child_probe",
                    "--test-threads=1",
                    "--quiet",
                ])
                .with_env(
                    ENV_SCRATCH_DIR,
                    scratch_dir.path().to_string_lossy().into_owned(),
                );
            let executor = AppContainerSandboxExecutor::new()
                .with_ipc_binding(AppContainerIpcBinding::InheritedHandleEnv {
                    read_handle_env: ENV_READ_HANDLE.to_owned(),
                    write_handle_env: ENV_WRITE_HANDLE.to_owned(),
                })
                .with_isolated_desktop(true)
                .with_io_timeout(Duration::from_secs(15));
            let registry = PurgeRegistry::new();
            let policy = SandboxPolicy::hardened_default();
            let mut proc = executor
                .spawn(spec, &policy, &registry)
                .expect("spawn Child B without scratch grant");
            let reply = proc.channel().recv_frame().expect("recv Child B report");
            let report: DesktopScratchProbeReport =
                serde_json::from_slice(reply.payload()).expect("parse Child B report");
            let status = proc.terminate_and_reap().expect("reap Child B");
            assert!(status.reaped);

            assert!(report.is_appcontainer);
            assert_eq!(report.capability_count, 0);
            assert!(report.user32_loaded);
            assert!(
                !report.scratch_write_ok,
                "distinct AppContainer SID (Child B) MUST NOT be able to write to Child A's scratch dir"
            );
            assert!(
                !report.scratch_read_ok,
                "distinct AppContainer SID (Child B) MUST NOT be able to read Child A's scratch dir"
            );
        }
    }

    #[test]
    fn windows_appcontainer_scratch_dacl_is_protected_and_excludes_broad_principals() {
        use std::collections::BTreeSet;
        use veil_sandbox::windows::{
            apply_protected_owner_only_dacl, current_process_user_sid_string, inspect_path_dacl,
        };

        let host_user_sid =
            current_process_user_sid_string().expect("query current process user SID");
        let owner_dir = tempfile::tempdir().expect("temp owner-only dir");
        apply_protected_owner_only_dacl(owner_dir.path()).expect("apply protected owner-only DACL");
        let owner_dacl = inspect_path_dacl(owner_dir.path()).expect("inspect owner-only DACL");
        assert!(
            owner_dacl.dacl_protected,
            "owner-only scratch parent MUST have SE_DACL_PROTECTED set"
        );
        assert!(
            !owner_dacl.has_inherited_ace,
            "owner-only scratch parent MUST NOT carry inherited ACEs"
        );
        let owner_sids: BTreeSet<String> = owner_dacl.ace_sids.iter().cloned().collect();
        let expected_owner_sids: BTreeSet<String> = [
            host_user_sid.clone(),
            "S-1-5-18".to_owned(),
            "S-1-5-32-544".to_owned(),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            owner_sids, expected_owner_sids,
            "owner-only protected DACL must grant access strictly to host user, SYSTEM, and Administrators"
        );

        let test_bin_dir = tempfile::tempdir().expect("temp test bin dir");
        grant_all_app_packages_read_execute(test_bin_dir.path())
            .expect("grant ALL APPLICATION PACKAGES RX on test_bin_dir");
        let child_exe = test_bin_dir.path().join("veil_ac_dacl_child.exe");
        let current_exe = std::env::current_exe().expect("current_exe");
        std::fs::copy(&current_exe, &child_exe).expect("copy test binary");
        grant_all_app_packages_read_execute(&child_exe)
            .expect("grant ALL APPLICATION PACKAGES RX on child_exe");

        let scratch_dir = tempfile::tempdir().expect("per-session scratch dir");
        let spec = SandboxSpawnSpec::new(&child_exe, "ac-dacl-check")
            .with_args([
                "--exact",
                "windows_live_tests::appcontainer_desktop_and_scratch_child_probe",
                "--test-threads=1",
                "--quiet",
            ])
            .with_env(
                ENV_SCRATCH_DIR,
                scratch_dir.path().to_string_lossy().into_owned(),
            );
        let executor = AppContainerSandboxExecutor::new()
            .with_ipc_binding(AppContainerIpcBinding::InheritedHandleEnv {
                read_handle_env: ENV_READ_HANDLE.to_owned(),
                write_handle_env: ENV_WRITE_HANDLE.to_owned(),
            })
            .with_isolated_desktop(true)
            .with_writable_scratch_dir(scratch_dir.path())
            .with_io_timeout(Duration::from_secs(15));
        let registry = PurgeRegistry::new();
        let policy = SandboxPolicy::hardened_default();
        let mut proc = executor
            .spawn(spec, &policy, &registry)
            .expect("spawn AppContainer child for DACL inspection");
        let reply = proc.channel().recv_frame().expect("recv DACL probe report");
        let report: DesktopScratchProbeReport =
            serde_json::from_slice(reply.payload()).expect("parse DACL probe report");
        let child_sid = report
            .appcontainer_sid
            .clone()
            .expect("child must report AppContainer package SID");

        let scratch_dacl = inspect_path_dacl(scratch_dir.path()).expect("inspect scratch DACL");
        let status = proc.terminate_and_reap().expect("reap DACL probe child");
        assert!(status.reaped);

        assert!(
            scratch_dacl.dacl_protected,
            "AppContainer scratch dir MUST have SE_DACL_PROTECTED set"
        );
        assert!(
            !scratch_dacl.has_inherited_ace,
            "AppContainer scratch dir MUST NOT retain inherited parent ACEs"
        );
        let scratch_sids: BTreeSet<String> = scratch_dacl.ace_sids.iter().cloned().collect();
        let expected_scratch_sids: BTreeSet<String> = [
            host_user_sid,
            "S-1-5-18".to_owned(),
            "S-1-5-32-544".to_owned(),
            child_sid,
        ]
        .into_iter()
        .collect();
        assert_eq!(
            scratch_sids, expected_scratch_sids,
            "AppContainer scratch DACL must grant access strictly to host user, SYSTEM, Administrators, and target AppContainer SID"
        );
        for forbidden_sid in ["S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-15-2-1"] {
            assert!(
                !scratch_sids.contains(forbidden_sid),
                "AppContainer scratch DACL must NOT include broad SID {forbidden_sid}"
            );
        }
    }

    #[test]
    fn windows_live_vbs_and_wsb_probes_execute_cleanly() {
        let vbs_probe = probe_vbs_enclave_support();
        assert_eq!(vbs_probe.enclave_type, 16);
        assert_ne!(vbs_probe.details, "");

        let wsb_avail = OsWsbHostProbe::new().probe();
        let _ = wsb_avail.is_available();
    }
}

// ---------------------------------------------------------------------------
// Hardware-Only Verification Tests (Documented in docs/sandbox/windows-sandbox-and-vbs.md)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires VBS/VSM-enabled Windows host and signed VBS enclave DLL"]
fn hardware_vbs_enclave_probe_and_initialization() {
    let probe = probe_vbs_enclave_support();
    assert!(
        probe.supported,
        "VBS enclave support not active on this host: {}",
        probe.details
    );

    if let Ok(dll_path) = std::env::var("VEIL_VBS_ENCLAVE_DLL") {
        let cfg = VbsEnclaveConfig {
            enclave_image_path: Some(PathBuf::from(dll_path)),
            ..VbsEnclaveConfig::default()
        };
        let backend = Win32VbsEnclaveBackend::with_config(cfg);
        backend
            .initialize_enclave()
            .expect("initialize signed Veil VBS enclave DLL");
        assert!(backend.is_enclave_loaded());
        backend.purge_all_keys();
    }
}

#[test]
#[ignore = "requires Windows Pro/Enterprise host with Containers-DisposableClientVM feature enabled"]
fn hardware_windows_sandbox_feature_available() {
    let availability = OsWsbHostProbe::new().probe();
    assert!(
        matches!(availability, WsbAvailability::Available { .. }),
        "Windows Sandbox feature unavailable: {availability:?}"
    );
}
