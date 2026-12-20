//! End-to-end real `veil-server` + real `veil-crypto` integration tests for Story #174
//! ("Zero-Knowledge Document Share Modal in Veil Desktop"):
//! - Non-global-admin Workspace Owner (`AccountRole::User`) shares a restricted document with
//!   a recipient who holds BOTH a PQ-hybrid v2 device (`x25519-mlkem768`) AND a legacy
//!   classical v1 device (`x25519`) and initially holds NO workspace role (exercising
//!   `veil-server`'s `ensure_target_in_workspace` guard).
//! - Verifies persisted `InMemoryKeyVaultStore` envelopes (1,088-byte `kem_ciphertext` on the
//!   PQ device, `None` on the classical device) and unwraps BOTH envelopes using Bob's real
//!   unlocked `UnlockedDeviceKeypair`s to confirm exact 32-byte DEK recovery.
//! - Verifies `list_document_access` cleanly separates `document_grants` vs `workspace_members`.
//! - Verifies role upgrade (`viewer` -> `editor`) handles `409 ENVELOPE_VERSION_CONFLICT`
//!   idempotently and updates the direct role binding.
//! - Verifies `revoke_document_access` cascade-revokes envelopes and accurately detects
//!   inherited workspace-level roles (`has_inherited_workspace_role` / `inherited_workspace_role`).
//! - Verifies non-owner/non-admin callers receive HTTP `403` from `list_document_access`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::Utc;
use clap::Parser as _;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use totp_rs::{Algorithm, Secret, TOTP};
use veil_cli::envelope_codec::{find_active_device_envelope, unwrap_file_dek_from_server};
use veil_cli::{
    Cli, CliClock, EncryptedDeviceKeystore, ScriptedSecretInput, SecretText, SessionStore,
    WrappedKeyEnvelopeDto, run_cli_with_io_and_clock,
};
use veil_core::{DeviceId, ResourceId, WorkspaceId};
use veil_crypto::{KdfParams, ML_KEM_768_CIPHERTEXT_LEN, MemoryLockPolicy, PurgeRegistry};
use veil_desktop::{
    DesktopAppState, DesktopError, DesktopRuntimeConfig, ListDocumentAccessRequest, LoginRequest,
    RevokeDocumentAccessRequest, SessionLifecycleStatus, ShareDocumentWithUserRequest,
    UnlockVaultRequest, VerifyTotpRequest,
};
use veil_server::{
    AppState, Argon2Config, BOOTSTRAP_TOKEN_HEADER, Clock as _, InMemoryAuditStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemoryPolicyStore, KeyVaultStore as _,
    STEP_UP_HEADER, SecretBytes32, SecretString, ServerConfig, TestClock, build_router,
};

const BOOTSTRAP_SECRET: &str = "veil-story174-sharing-bootstrap-2026";

struct AdminActor {
    access_token: String,
    step_up_token: String,
    totp_secret: String,
}

struct ProvisionedUser {
    user_id: String,
    email: String,
    password: String,
    device_id: String,
    totp_secret: String,
    passphrase: String,
    config_dir: PathBuf,
}

struct SharingDesktopHarness {
    server_url: String,
    clock: Arc<TestClock>,
    key_vault: Arc<InMemoryKeyVaultStore>,
    http: Client,
    sync_root: TempDir,
    work_dir: TempDir,
    _server_handle: tokio::task::JoinHandle<()>,
}

impl SharingDesktopHarness {
    async fn spawn() -> Self {
        let initial_time = Utc::now();
        let clock = Arc::new(TestClock::new(initial_time));
        let identity_store = Arc::new(InMemoryIdentityStore::new());
        let policy_store = Arc::new(InMemoryPolicyStore::new());
        let key_vault = Arc::new(InMemoryKeyVaultStore::new());
        let audit_store = Arc::new(InMemoryAuditStore::new());

        let totp_key_hex = "5c".repeat(32);
        let mut config = ServerConfig::from_lookup(|key| {
            (key == "VEIL_TOTP_ENCRYPTION_KEY").then(|| totp_key_hex.clone())
        })
        .unwrap();
        config.argon2 = Argon2Config::fast_for_tests();
        config.totp_encryption_key = SecretBytes32::new([0x5c; 32]);
        config.using_dev_totp_key = false;
        config.admin_bootstrap_token = Some(SecretString::new(BOOTSTRAP_SECRET.to_owned()));
        config.access_token_ttl_secs = 3600;
        config.refresh_token_ttl_secs = 7200;
        config.step_up_ttl_secs = 300;
        config.capability_claim_ttl_secs = 120;
        config.totp_max_attempts = 10;
        config.totp_rate_limit_window_secs = 180;

        let state = AppState::with_stores(
            Arc::new(config),
            identity_store,
            policy_store,
            Arc::clone(&key_vault) as Arc<dyn veil_server::KeyVaultStore>,
            audit_store,
            Arc::clone(&clock) as Arc<dyn veil_server::Clock>,
        )
        .unwrap();

        let router = build_router(state);
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Self {
            server_url: format!("http://{addr}"),
            clock,
            key_vault,
            http: Client::new(),
            sync_root: tempfile::tempdir().unwrap(),
            work_dir: tempfile::tempdir().unwrap(),
            _server_handle: server_handle,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.server_url)
    }

    fn cli_clock(&self) -> CliClock {
        let clock = Arc::clone(&self.clock);
        Arc::new(move || clock.now())
    }

    fn advance_totp_window(&self) {
        self.clock.advance_secs(31);
    }

    fn generate_totp_code(&self, base32_secret: &str) -> String {
        let secret_bytes = Secret::Encoded(base32_secret.to_owned())
            .to_bytes()
            .unwrap();
        let totp = TOTP::new_unchecked(
            Algorithm::SHA1,
            6,
            1,
            30,
            secret_bytes,
            Some("Veil".to_owned()),
            "sharing-desktop@veil.test".to_owned(),
        );
        let now_u64 = u64::try_from(self.clock.now().timestamp()).unwrap();
        totp.generate(now_u64)
    }

    async fn run_cli(
        &self,
        config_dir: &Path,
        subargs: &[&str],
        input: &mut ScriptedSecretInput,
    ) -> Value {
        let mut argv = vec![
            "veil".to_owned(),
            "--json".to_owned(),
            "--server-url".to_owned(),
            self.server_url.clone(),
            "--config-dir".to_owned(),
            config_dir.display().to_string(),
            "--sync-root".to_owned(),
            self.sync_root.path().display().to_string(),
        ];
        argv.extend(subargs.iter().map(|s| (*s).to_owned()));

        let cli = Cli::parse_from(argv);
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        run_cli_with_io_and_clock(
            cli,
            KdfParams::new(1024, 1, 1).unwrap(),
            self.cli_clock(),
            input,
            &mut stdout_buf,
            &mut stderr_buf,
        )
        .await
        .unwrap();
        serde_json::from_slice(&stdout_buf).unwrap()
    }

    async fn bootstrap_admin(&self) -> AdminActor {
        let resp = self
            .http
            .post(self.url("/v1/admin/bootstrap"))
            .header(BOOTSTRAP_TOKEN_HEADER, BOOTSTRAP_SECRET)
            .json(&json!({
                "username": "share_admin@veil.test",
                "password": "AdminShare!2026"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let login: Value = self
            .http
            .post(self.url("/v1/auth/login"))
            .json(&json!({
                "username": "share_admin@veil.test",
                "password": "AdminShare!2026"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let access_token = login["access_token"].as_str().unwrap().to_owned();

        let enroll: Value = self
            .http
            .post(self.url("/v1/auth/totp/enroll"))
            .bearer_auth(&access_token)
            .json(&json!({ "current_password": "AdminShare!2026" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let totp_secret = enroll["secret_base32"].as_str().unwrap().to_owned();
        let code = self.generate_totp_code(&totp_secret);
        let confirm: Value = self
            .http
            .post(self.url("/v1/auth/totp/confirm"))
            .bearer_auth(&access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let step_up_token = confirm["step_up_token"].as_str().unwrap().to_owned();

        AdminActor {
            access_token,
            step_up_token,
            totp_secret,
        }
    }

    async fn assign_workspace_role(
        &self,
        admin: &mut AdminActor,
        workspace_id: &str,
        user_id: &str,
        role: &str,
    ) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&admin.totp_secret);
        let step_up: Value = self
            .http
            .post(self.url("/v1/auth/totp/verify"))
            .bearer_auth(&admin.access_token)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        step_up["step_up_token"]
            .as_str()
            .unwrap()
            .clone_into(&mut admin.step_up_token);

        let resp = self
            .http
            .post(self.url(&format!("/v1/policies/{workspace_id}/roles")))
            .bearer_auth(&admin.access_token)
            .header(STEP_UP_HEADER, &admin.step_up_token)
            .json(&json!({
                "user_id": user_id,
                "role": role
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    async fn provision_user(
        &self,
        label: &str,
        email: &str,
        password: &str,
        device_id: &str,
        passphrase: &str,
        classical_only: bool,
    ) -> ProvisionedUser {
        let config_dir = self.work_dir.path().join(format!("desk_share_{label}"));
        fs::create_dir_all(&config_dir).unwrap();

        let mut reg_in = ScriptedSecretInput::from_stdin_lines([password]);
        let reg = self
            .run_cli(
                &config_dir,
                &["register", "--email", email, "--password-stdin"],
                &mut reg_in,
            )
            .await;
        let user_id = reg["user_id"].as_str().unwrap().to_owned();

        let mut login_in = ScriptedSecretInput::from_stdin_lines([password]);
        let _ = self
            .run_cli(
                &config_dir,
                &["login", "--email", email, "--password-stdin"],
                &mut login_in,
            )
            .await;

        let mut totp_pw_in = ScriptedSecretInput::from_stdin_lines([password]);
        let enroll = self
            .run_cli(
                &config_dir,
                &["totp", "enroll", "--password-stdin"],
                &mut totp_pw_in,
            )
            .await;
        let totp_secret = enroll["secret_base32"].as_str().unwrap().to_owned();

        let code = self.generate_totp_code(&totp_secret);
        let mut confirm_in = ScriptedSecretInput::from_stdin_lines([code]);
        let _ = self
            .run_cli(
                &config_dir,
                &["totp", "confirm", "--code-stdin"],
                &mut confirm_in,
            )
            .await;

        self.enroll_additional_device(
            &config_dir,
            &totp_secret,
            device_id,
            passphrase,
            classical_only,
        )
        .await;

        ProvisionedUser {
            user_id,
            email: email.to_owned(),
            password: password.to_owned(),
            device_id: device_id.to_owned(),
            totp_secret,
            passphrase: passphrase.to_owned(),
            config_dir,
        }
    }

    async fn enroll_additional_device(
        &self,
        config_dir: &Path,
        totp_secret: &str,
        device_id: &str,
        passphrase: &str,
        classical_only: bool,
    ) {
        self.advance_totp_window();
        let dev_code = self.generate_totp_code(totp_secret);
        let mut dev_in = ScriptedSecretInput::from_stdin_lines([passphrase.to_owned(), dev_code]);
        let mut enroll_args = vec![
            "device",
            "enroll",
            "--device-id",
            device_id,
            "--totp-stdin",
            "--passphrase-stdin",
        ];
        if classical_only {
            enroll_args.push("--classical-only");
        }
        let _ = self.run_cli(config_dir, &enroll_args, &mut dev_in).await;
    }

    fn desktop_state(&self, config_dir: &Path) -> Arc<DesktopAppState> {
        self.desktop_state_for_url(config_dir, &self.server_url)
    }

    fn desktop_state_for_url(&self, config_dir: &Path, server_url: &str) -> Arc<DesktopAppState> {
        Arc::new(
            DesktopAppState::with_clock(
                DesktopRuntimeConfig {
                    server_url: server_url.to_owned(),
                    nextcloud_url: "http://127.0.0.1:8088".to_owned(),
                    config_dir: config_dir.to_path_buf(),
                    sync_root: Some(self.sync_root.path().to_path_buf()),
                    storage_backend: veil_desktop::StorageBackendConfig::NextcloudLocal {
                        sync_root: None,
                    },
                    sandbox_enforcement: veil_sandbox::SandboxEnforcementMode::PlatformAdaptive,
                    keystore_memory_lock_policy: MemoryLockPolicy::Required,
                    pinned_capability_key_fingerprint: None,
                    kdf_params: KdfParams::new(1024, 1, 1).unwrap(),
                    require_blob_commitments: false,
                },
                self.cli_clock(),
            )
            .unwrap(),
        )
    }

    async fn login_and_unlock_desktop(
        &self,
        state: &DesktopAppState,
        user: &ProvisionedUser,
        unlock_vault: bool,
    ) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&user.totp_secret);
        let dto = state
            .login(LoginRequest {
                email: user.email.clone(),
                password: SecretText::new(user.password.clone()),
                totp_code: Some(SecretText::new(code)),
            })
            .await
            .unwrap();
        assert_eq!(dto.status, SessionLifecycleStatus::Authenticated);

        if unlock_vault {
            let unlocked = state
                .unlock_vault(UnlockVaultRequest {
                    passphrase: SecretText::new(user.passphrase.clone()),
                    device_id: Some(user.device_id.clone()),
                })
                .await
                .unwrap();
            assert!(unlocked.vault_unlocked);
        }
    }

    async fn refresh_step_up(&self, state: &DesktopAppState, user: &ProvisionedUser) {
        self.advance_totp_window();
        let code = self.generate_totp_code(&user.totp_secret);
        let _ = state
            .verify_totp(VerifyTotpRequest {
                code: SecretText::new(code),
            })
            .await
            .unwrap();
    }
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(TABLE[((n >> 6) & 0x3f) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(TABLE[(n & 0x3f) as usize])
        } else {
            '='
        });
    }
    out
}

fn server_record_to_dto(rec: &veil_server::WrappedKeyEnvelopeRecord) -> WrappedKeyEnvelopeDto {
    WrappedKeyEnvelopeDto {
        envelope_id: rec.envelope_id,
        workspace_id: rec.workspace_id.as_str().to_owned(),
        resource_id: rec.resource_id.as_str().to_owned(),
        recipient_user_id: rec.recipient_user_id.as_str().to_owned(),
        recipient_device_id: rec.recipient_device_id.as_str().to_owned(),
        key_version: rec.key_version,
        wrap_algorithm: rec.wrap_algorithm.as_str().to_owned(),
        payload_cipher_suite: rec.payload_cipher_suite.as_str().to_owned(),
        ephemeral_public_key_b64: b64_encode(&rec.ephemeral_public_key),
        kem_ciphertext_b64: rec.kem_ciphertext.as_ref().map(|c| b64_encode(c)),
        nonce_b64: b64_encode(&rec.nonce),
        wrapped_key_ciphertext_b64: b64_encode(&rec.wrapped_key_ciphertext),
        integrity_tag_b64: b64_encode(&rec.integrity_tag),
        aad_context_b64: b64_encode(&rec.aad_context),
        status: if rec.revoked_at.is_some() {
            "revoked".to_owned()
        } else {
            "active".to_owned()
        },
        created_at: rec.created_at,
        revoked_at: rec.revoked_at,
    }
}

#[tokio::test]
async fn share_document_hybrid_pq_and_classical_end_to_end_unwrap_and_revoke_cascade() {
    let h = SharingDesktopHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    // 1. Provision non-global-admin Workspace Owner Alice (v2 PQ hybrid device),
    //    recipient Bob with BOTH a v2 PQ hybrid device AND a v1 classical device (initially NOT in workspace),
    //    and Carol (who will hold a workspace-level `viewer` role).
    let alice = h
        .provision_user(
            "alice_owner",
            "alice@veil.test",
            "AliceOwner!2026",
            "dev_alice_pq",
            "AlicePass!2026",
            false,
        )
        .await;
    let bob_classical_device = "dev_bob_v1";
    let bob_classical_pass = "BobClassic!2026";
    let mut bob = h
        .provision_user(
            "bob_recipient",
            "bob@veil.test",
            "BobRecip!2026",
            bob_classical_device,
            bob_classical_pass,
            true,
        )
        .await;
    h.enroll_additional_device(
        &bob.config_dir,
        &bob.totp_secret,
        "dev_bob_pq",
        "BobPqPass!2026",
        false,
    )
    .await;
    bob.device_id = "dev_bob_pq".to_owned();
    bob.passphrase = "BobPqPass!2026".to_owned();

    let carol = h
        .provision_user(
            "carol_member",
            "carol@veil.test",
            "CarolMember!2026",
            "dev_carol_pq",
            "CarolPass!2026",
            false,
        )
        .await;

    // 2. Alice creates a workspace (without `--require-pq` so both PQ & legacy classical devices
    //    can be wrapped side-by-side) and uploads a restricted per-device document.
    h.advance_totp_window();
    let mut create_ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice.totp_secret),
        alice.passphrase.clone(),
    ]);
    let ws_id = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Story174 Sharing Workspace",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_ws_in,
        )
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_workspace_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;

    h.advance_totp_window();
    let mut mount_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice.totp_secret),
        alice.passphrase.clone(),
    ]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "mount",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut mount_in,
        )
        .await;

    let staging = tempfile::tempdir().unwrap();
    let restricted_path = staging.path().join("board_memo.txt");
    fs::write(&restricted_path, b"Confidential Q4 board memo").unwrap();
    h.advance_totp_window();
    let mut upload_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let res_id = h
        .run_cli(
            &alice.config_dir,
            &[
                "upload",
                "--workspace-id",
                &ws_id,
                "--input",
                &restricted_path.display().to_string(),
                "--virtual-path",
                "/Exec/BoardMemo.txt",
                "--restricted",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut upload_in,
        )
        .await["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Log Alice into DesktopAppState, unlock her RAM vault, and ensure fresh step-up.
    let state_alice = h.desktop_state(&alice.config_dir);
    h.login_and_unlock_desktop(&state_alice, &alice, true).await;
    h.refresh_step_up(&state_alice, &alice).await;

    // 4. Share restricted document with Bob (`viewer`). Bob has NO prior workspace role,
    //    exercising non-admin `ensure_target_in_workspace` pre-assignment + dual PQ/classical wrap!
    let share_bob = state_alice
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            recipient_user_id: bob.user_id.clone(),
            role: "viewer".to_owned(),
            device_id: None,
        })
        .await
        .unwrap();

    assert_eq!(share_bob.workspace_id, ws_id);
    assert_eq!(share_bob.resource_id, res_id);
    assert_eq!(share_bob.recipient_user_id, bob.user_id);
    assert_eq!(share_bob.role, "viewer");
    assert_eq!(share_bob.key_version, 1);
    assert_eq!(share_bob.shared_envelopes, 2);
    assert_eq!(share_bob.pq_protected_devices, 1);
    assert_eq!(share_bob.classical_devices, 1);

    // 5. Inspect persisted server envelopes & verify REAL cryptographic DEK unwrap by BOTH
    //    Alice's device, Bob's PQ-hybrid v2 device, AND Bob's classical v1 device!
    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let core_res = ResourceId::new(&res_id).unwrap();
    let all_envelopes = h
        .key_vault
        .list_wrapped_envelopes(&core_ws, &core_res, None, true)
        .await
        .unwrap();

    let alice_rec = all_envelopes
        .iter()
        .find(|e| e.recipient_device_id.as_str() == alice.device_id && e.revoked_at.is_none())
        .expect("alice active envelope");
    let bob_pq_rec = all_envelopes
        .iter()
        .find(|e| e.recipient_device_id.as_str() == bob.device_id && e.revoked_at.is_none())
        .expect("bob PQ active envelope");
    let bob_v1_rec = all_envelopes
        .iter()
        .find(|e| e.recipient_device_id.as_str() == bob_classical_device && e.revoked_at.is_none())
        .expect("bob classical active envelope");

    // Verify wire algorithms & KEM ciphertext invariants.
    assert!(
        bob_pq_rec
            .wrap_algorithm
            .as_str()
            .starts_with("x25519-mlkem768-hkdf-sha256-")
    );
    assert_eq!(
        bob_pq_rec.kem_ciphertext.as_ref().map(Vec::len),
        Some(ML_KEM_768_CIPHERTEXT_LEN),
        "PQ-hybrid envelope must carry exact 1,088-byte ML-KEM-768 ciphertext"
    );
    assert!(
        bob_v1_rec
            .wrap_algorithm
            .as_str()
            .starts_with("x25519-hkdf-sha256-")
    );
    assert!(bob_v1_rec.kem_ciphertext.is_none());

    // Unlock Alice & both Bob keystores and verify exact 32-byte DEK recovery!
    let registry = PurgeRegistry::new();
    let alice_store = SessionStore::new(alice.config_dir.clone());
    let alice_keystore = EncryptedDeviceKeystore::load(
        &alice_store.device_keystore_path(&DeviceId::new(&alice.device_id).unwrap()),
    )
    .unwrap();
    let alice_keypair = alice_keystore
        .unlock(&SecretText::new(alice.passphrase.clone()), &registry)
        .unwrap();
    let alice_dto = server_record_to_dto(alice_rec);
    let (alice_dek, alice_suite) = unwrap_file_dek_from_server(
        find_active_device_envelope(std::slice::from_ref(&alice_dto), &alice.device_id, 1).unwrap(),
        &alice_keypair,
        &ws_id,
        &res_id,
        &alice.device_id,
        1,
        MemoryLockPolicy::BestEffort,
    )
    .unwrap();

    let bob_store = SessionStore::new(bob.config_dir.clone());
    let bob_pq_keystore = EncryptedDeviceKeystore::load(
        &bob_store.device_keystore_path(&DeviceId::new(&bob.device_id).unwrap()),
    )
    .unwrap();
    let bob_pq_keypair = bob_pq_keystore
        .unlock(&SecretText::new(bob.passphrase.clone()), &registry)
        .unwrap();
    let bob_pq_dto = server_record_to_dto(bob_pq_rec);
    let (bob_pq_dek, bob_pq_suite) = unwrap_file_dek_from_server(
        &bob_pq_dto,
        &bob_pq_keypair,
        &ws_id,
        &res_id,
        &bob.device_id,
        1,
        MemoryLockPolicy::BestEffort,
    )
    .unwrap();
    assert_eq!(bob_pq_suite, alice_suite);
    assert_eq!(
        bob_pq_dek.try_as_slice().unwrap(),
        alice_dek.try_as_slice().unwrap(),
        "Bob's PQ-hybrid device must unwrap the exact 32-byte DEK"
    );

    let bob_v1_keystore = EncryptedDeviceKeystore::load(
        &bob_store.device_keystore_path(&DeviceId::new(bob_classical_device).unwrap()),
    )
    .unwrap();
    let bob_v1_keypair = bob_v1_keystore
        .unlock(&SecretText::new(bob_classical_pass), &registry)
        .unwrap();
    let bob_v1_dto = server_record_to_dto(bob_v1_rec);
    let (bob_v1_dek, bob_v1_suite) = unwrap_file_dek_from_server(
        &bob_v1_dto,
        &bob_v1_keypair,
        &ws_id,
        &res_id,
        bob_classical_device,
        1,
        MemoryLockPolicy::BestEffort,
    )
    .unwrap();
    assert_eq!(bob_v1_suite, alice_suite);
    assert_eq!(
        bob_v1_dek.try_as_slice().unwrap(),
        alice_dek.try_as_slice().unwrap(),
        "Bob's legacy classical device must unwrap the exact 32-byte DEK"
    );
    let _ = registry.on_file_close();

    // 6. Verify `list_document_access` cleanly separates `document_grants` vs `workspace_members`.
    let listed = state_alice
        .list_document_access(ListDocumentAccessRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(listed.document_grants.len(), 1);
    assert_eq!(listed.document_grants[0].user_id, bob.user_id);
    assert_eq!(listed.document_grants[0].role, "viewer");
    assert!(
        listed
            .workspace_members
            .iter()
            .any(|m| m.user_id == alice.user_id && m.role == "owner")
    );
    assert!(
        !listed
            .workspace_members
            .iter()
            .any(|m| m.user_id == bob.user_id)
    );

    // 7. Upgrade Bob from `viewer` -> `editor` (exercises `409 ENVELOPE_VERSION_CONFLICT` idempotency!).
    let upgraded = state_alice
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            recipient_user_id: bob.user_id.clone(),
            role: "editor".to_owned(),
            device_id: None,
        })
        .await
        .unwrap();
    assert_eq!(upgraded.role, "editor");
    assert_eq!(upgraded.shared_envelopes, 0);

    let listed_after_upgrade = state_alice
        .list_document_access(ListDocumentAccessRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
        })
        .await
        .unwrap();
    assert_eq!(listed_after_upgrade.document_grants[0].role, "editor");

    // 8. Revoke Bob's direct access (no inherited workspace role): verifies cascade revocation
    //    of both envelopes and `has_inherited_workspace_role == false`.
    let revoke_bob = state_alice
        .revoke_document_access(RevokeDocumentAccessRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            recipient_user_id: bob.user_id.clone(),
        })
        .await
        .unwrap();
    assert!(revoke_bob.revoked);
    assert_eq!(revoke_bob.revoked_envelopes, 2);
    assert!(!revoke_bob.has_inherited_workspace_role);
    assert!(revoke_bob.inherited_workspace_role.is_none());

    let envs_after_revoke = h
        .key_vault
        .list_wrapped_envelopes(&core_ws, &core_res, None, true)
        .await
        .unwrap();
    assert!(
        envs_after_revoke
            .iter()
            .filter(|e| e.recipient_user_id.as_str() == bob.user_id)
            .all(|e| e.revoked_at.is_some()),
        "all of Bob's envelopes for this resource must be cascade-revoked"
    );

    // 9. Carol has workspace-level `viewer` role + direct `editor` grant on this document.
    //    Revoking Carol's direct grant reports `has_inherited_workspace_role == true` + `Some("viewer")`.
    h.assign_workspace_role(&mut admin, &ws_id, &carol.user_id, "viewer")
        .await;
    h.refresh_step_up(&state_alice, &alice).await;
    let share_carol = state_alice
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            recipient_user_id: carol.user_id.clone(),
            role: "editor".to_owned(),
            device_id: None,
        })
        .await
        .unwrap();
    assert_eq!(share_carol.shared_envelopes, 1);
    assert_eq!(share_carol.pq_protected_devices, 1);

    let revoke_carol = state_alice
        .revoke_document_access(RevokeDocumentAccessRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            recipient_user_id: carol.user_id.clone(),
        })
        .await
        .unwrap();
    assert!(revoke_carol.revoked);
    assert_eq!(revoke_carol.revoked_envelopes, 1);
    assert!(revoke_carol.has_inherited_workspace_role);
    assert_eq!(
        revoke_carol.inherited_workspace_role.as_deref(),
        Some("viewer")
    );

    // 10. Non-owner/non-admin caller (Carol, workspace viewer) calling `list_document_access`
    //     fails closed with HTTP 403.
    let state_carol = h.desktop_state(&carol.config_dir);
    h.login_and_unlock_desktop(&state_carol, &carol, true).await;
    h.refresh_step_up(&state_carol, &carol).await;
    let denied_err = state_carol
        .list_document_access(ListDocumentAccessRequest {
            workspace_id: ws_id,
            resource_id: res_id,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(denied_err, DesktopError::Server { status: 403, .. }),
        "non-owner/non-admin must receive HTTP 403, got {denied_err:?}"
    );
}

async fn spawn_share_fault_proxy(
    upstream_base_url: String,
    fail_share_500: Arc<AtomicBool>,
) -> (String, tokio::task::JoinHandle<()>) {
    use axum::body::{Body, to_bytes};
    use axum::extract::Request;
    use axum::response::{IntoResponse as _, Response};

    let client = Client::new();
    let app = axum::Router::new().fallback(move |req: Request| {
        let upstream = upstream_base_url.clone();
        let fail_flag = Arc::clone(&fail_share_500);
        let client = client.clone();
        async move {
            let method = req.method().clone();
            let uri = req.uri().clone();
            let path = uri.path();
            if method == axum::http::Method::POST
                && path.ends_with("/share")
                && fail_flag.load(Ordering::SeqCst)
            {
                return (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    axum::Json(json!({
                        "error": {
                            "code": "INTERNAL_ERROR",
                            "message": "injected POST /share failure"
                        }
                    })),
                )
                    .into_response();
            }

            let path_and_query = uri.path_and_query().map_or("/", |pq| pq.as_str());
            let target_url = format!("{upstream}{path_and_query}");
            let mut outbound = client.request(
                reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap(),
                target_url,
            );
            for (name, value) in req.headers() {
                if name.as_str().eq_ignore_ascii_case("host")
                    || name.as_str().eq_ignore_ascii_case("content-length")
                {
                    continue;
                }
                outbound = outbound.header(name.as_str(), value.as_bytes());
            }
            let body_bytes = to_bytes(req.into_body(), 8 * 1024 * 1024).await.unwrap();
            if !body_bytes.is_empty() {
                outbound = outbound.body(body_bytes);
            }

            let upstream_resp = outbound.send().await.unwrap();
            let status = axum::http::StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap();
            let upstream_headers = upstream_resp.headers().clone();
            let resp_bytes = upstream_resp.bytes().await.unwrap();

            let mut builder = Response::builder().status(status);
            for (name, value) in &upstream_headers {
                if name.as_str().eq_ignore_ascii_case("transfer-encoding")
                    || name.as_str().eq_ignore_ascii_case("content-length")
                {
                    continue;
                }
                builder = builder.header(name.as_str(), value.as_bytes());
            }
            builder.body(Body::from(resp_bytes)).unwrap()
        }
    });

    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn share_document_failure_preserves_preexisting_envelopes_for_workspace_member_and_owner() {
    let h = SharingDesktopHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let alice = h
        .provision_user(
            "alice_rollback_owner",
            "alice_rb@veil.test",
            "AliceRbOwner!2026",
            "dev_alice_rb_pq",
            "AliceRbPass!2026",
            false,
        )
        .await;
    let dave = h
        .provision_user(
            "dave_rollback_member",
            "dave_rb@veil.test",
            "DaveRbMember!2026",
            "dev_dave_rb_pq",
            "DaveRbPass!2026",
            false,
        )
        .await;

    h.advance_totp_window();
    let mut create_ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice.totp_secret),
        alice.passphrase.clone(),
    ]);
    let ws_id = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Story174 Rollback Safety Workspace",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_ws_in,
        )
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_workspace_role(&mut admin, &ws_id, &alice.user_id, "owner")
        .await;
    h.assign_workspace_role(&mut admin, &ws_id, &dave.user_id, "viewer")
        .await;

    h.advance_totp_window();
    let mut mount_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&alice.totp_secret),
        alice.passphrase.clone(),
    ]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "workspace",
                "mount",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut mount_in,
        )
        .await;

    let staging = tempfile::tempdir().unwrap();
    let restricted_path = staging.path().join("owner_vault_memo.txt");
    fs::write(&restricted_path, b"Owner and member pre-existing access").unwrap();
    h.advance_totp_window();
    let mut upload_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let res_id = h
        .run_cli(
            &alice.config_dir,
            &[
                "upload",
                "--workspace-id",
                &ws_id,
                "--input",
                &restricted_path.display().to_string(),
                "--virtual-path",
                "/Exec/OwnerMemo.txt",
                "--restricted",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut upload_in,
        )
        .await["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Give workspace member Dave a pre-existing active DEK envelope via CLI `veil share`
    // while Dave holds ONLY a workspace-level `viewer` role (`prior_resource_role == None`).
    h.advance_totp_window();
    let mut cli_share_in = ScriptedSecretInput::from_stdin_lines([
        alice.passphrase.clone(),
        h.generate_totp_code(&alice.totp_secret),
    ]);
    let _ = h
        .run_cli(
            &alice.config_dir,
            &[
                "share",
                "--workspace-id",
                &ws_id,
                "--resource-id",
                &res_id,
                "--recipient-user",
                &dave.user_id,
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut cli_share_in,
        )
        .await;

    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let core_res = ResourceId::new(&res_id).unwrap();
    let count_active_for = |envelopes: &[veil_server::WrappedKeyEnvelopeRecord], user_id: &str| {
        envelopes
            .iter()
            .filter(|e| e.recipient_user_id.as_str() == user_id && e.revoked_at.is_none())
            .count()
    };

    let before_envs = h
        .key_vault
        .list_wrapped_envelopes(&core_ws, &core_res, None, true)
        .await
        .unwrap();
    assert_eq!(count_active_for(&before_envs, &alice.user_id), 1);
    assert_eq!(count_active_for(&before_envs, &dave.user_id), 1);

    // Front real veil-server with a fault-injecting proxy that returns HTTP 500 on POST /share.
    let fail_share_500 = Arc::new(AtomicBool::new(true));
    let (proxy_url, proxy_handle) =
        spawn_share_fault_proxy(h.server_url.clone(), Arc::clone(&fail_share_500)).await;

    let state_alice = h.desktop_state_for_url(&alice.config_dir, &proxy_url);
    h.login_and_unlock_desktop(&state_alice, &alice, true).await;
    h.refresh_step_up(&state_alice, &alice).await;

    // (a) Attempt to grant direct `editor` access to existing workspace member Dave -> POST /share
    //     fails with 500. Dave's pre-existing active envelope MUST remain intact (`1 -> 1`)!
    let dave_err = state_alice
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            recipient_user_id: dave.user_id.clone(),
            role: "editor".to_owned(),
            device_id: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(dave_err, DesktopError::Server { status: 500, .. }));

    let after_dave_envs = h
        .key_vault
        .list_wrapped_envelopes(&core_ws, &core_res, None, true)
        .await
        .unwrap();
    assert_eq!(
        count_active_for(&after_dave_envs, &dave.user_id),
        1,
        "failed POST /share must NEVER cascade-revoke existing workspace member's active envelope"
    );

    // (b) Workspace Owner Alice self-shares -> POST /share fails with 500. Alice's own active
    //     owner envelope MUST remain intact (`1 -> 1`)!
    let owner_err = state_alice
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            recipient_user_id: alice.user_id.clone(),
            role: "editor".to_owned(),
            device_id: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        owner_err,
        DesktopError::Server { status: 500, .. }
    ));

    let after_owner_envs = h
        .key_vault
        .list_wrapped_envelopes(&core_ws, &core_res, None, true)
        .await
        .unwrap();
    assert_eq!(
        count_active_for(&after_owner_envs, &alice.user_id),
        1,
        "failed self-share POST /share must NEVER cascade-revoke owner's own active envelope"
    );

    // Verify neither failed attempt left an orphaned direct document grant behind.
    let listed = state_alice
        .list_document_access(ListDocumentAccessRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
        })
        .await
        .unwrap();
    assert!(
        listed.document_grants.is_empty(),
        "failed POST /share for existing workspace members must not leave orphaned direct grants"
    );

    // Disable fault injection and verify Dave can cleanly be upgraded to direct `editor`
    // (proving `key_version = 1` was NOT poisoned with `ENVELOPE_REVOKED_AT_VERSION`).
    fail_share_500.store(false, Ordering::SeqCst);
    let dave_ok = state_alice
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id,
            resource_id: res_id,
            recipient_user_id: dave.user_id,
            role: "editor".to_owned(),
            device_id: None,
        })
        .await
        .unwrap();
    assert_eq!(dave_ok.role, "editor");
    assert_eq!(dave_ok.key_version, 1);

    proxy_handle.abort();
}

#[tokio::test]
async fn workspace_admin_sharing_with_workspace_owner_succeeds_under_daybreak_rbac() {
    let h = SharingDesktopHarness::spawn().await;
    let mut admin = h.bootstrap_admin().await;

    let owner = h
        .provision_user(
            "ws_owner_179",
            "owner179@veil.test",
            "Owner179!2026",
            "dev_owner_179",
            "Owner179Pass!2026",
            false,
        )
        .await;
    let ws_admin = h
        .provision_user(
            "ws_admin_179",
            "wsadmin179@veil.test",
            "WsAdmin179!2026",
            "dev_wsadmin_179",
            "WsAdmin179Pass!2026",
            false,
        )
        .await;

    h.advance_totp_window();
    let mut create_ws_in = ScriptedSecretInput::from_stdin_lines([
        h.generate_totp_code(&owner.totp_secret),
        owner.passphrase.clone(),
    ]);
    let ws_id = h
        .run_cli(
            &owner.config_dir,
            &[
                "workspace",
                "create",
                "--name",
                "Daybreak 179 RBAC Workspace",
                "--totp-stdin",
                "--passphrase-stdin",
            ],
            &mut create_ws_in,
        )
        .await["workspace_id"]
        .as_str()
        .unwrap()
        .to_owned();
    h.assign_workspace_role(&mut admin, &ws_id, &owner.user_id, "owner")
        .await;
    h.assign_workspace_role(&mut admin, &ws_id, &ws_admin.user_id, "admin")
        .await;

    h.advance_totp_window();
    let mut mount_in =
        ScriptedSecretInput::from_stdin_lines([h.generate_totp_code(&ws_admin.totp_secret)]);
    let _ = h
        .run_cli(
            &ws_admin.config_dir,
            &[
                "workspace",
                "mount",
                "--workspace-id",
                &ws_id,
                "--totp-stdin",
            ],
            &mut mount_in,
        )
        .await;

    // WorkspaceAdmin uploads a restricted document (initially wrapped only for ws_admin).
    let staging = tempfile::tempdir().unwrap();
    let doc_path = staging.path().join("admin_restricted.txt");
    fs::write(&doc_path, b"Restricted admin report for owner review").unwrap();
    h.advance_totp_window();
    let mut upload_in = ScriptedSecretInput::from_stdin_lines([
        ws_admin.passphrase.clone(),
        h.generate_totp_code(&ws_admin.totp_secret),
    ]);
    let res_id = h
        .run_cli(
            &ws_admin.config_dir,
            &[
                "upload",
                "--workspace-id",
                &ws_id,
                "--input",
                &doc_path.display().to_string(),
                "--virtual-path",
                "/Admin/Report.txt",
                "--restricted",
                "--passphrase-stdin",
                "--totp-stdin",
            ],
            &mut upload_in,
        )
        .await["resource_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let state_ws_admin = h.desktop_state(&ws_admin.config_dir);
    h.login_and_unlock_desktop(&state_ws_admin, &ws_admin, true)
        .await;
    h.refresh_step_up(&state_ws_admin, &ws_admin).await;

    // Non-owner WorkspaceAdmin shares the restricted document with WorkspaceOwner:
    // MUST succeed without triggering Daybreak #179 `403 INSUFFICIENT_ROLE_PRIVILEGE`.
    let share_res = state_ws_admin
        .share_document_with_user(ShareDocumentWithUserRequest {
            workspace_id: ws_id.clone(),
            resource_id: res_id.clone(),
            recipient_user_id: owner.user_id.clone(),
            role: "editor".to_owned(),
            device_id: None,
        })
        .await
        .unwrap();
    assert_eq!(share_res.shared_envelopes, 1);
    assert_eq!(share_res.pq_protected_devices, 1);

    // Owner now has an active envelope on the server and no spurious direct resource grant.
    let core_ws = WorkspaceId::new(&ws_id).unwrap();
    let core_res = ResourceId::new(&res_id).unwrap();
    let envs = h
        .key_vault
        .list_wrapped_envelopes(&core_ws, &core_res, None, true)
        .await
        .unwrap();
    assert!(
        envs.iter()
            .any(|e| e.recipient_user_id.as_str() == owner.user_id && e.revoked_at.is_none()),
        "WorkspaceOwner must receive an active wrapped DEK envelope"
    );
    let listed = state_ws_admin
        .list_document_access(ListDocumentAccessRequest {
            workspace_id: ws_id,
            resource_id: res_id,
        })
        .await
        .unwrap();
    assert!(
        listed.document_grants.is_empty(),
        "WorkspaceOwner should not receive a redundant resource-scoped role binding"
    );
}
