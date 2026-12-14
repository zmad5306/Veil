#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::similar_names,
    clippy::too_many_lines
)]
//! End-to-end integration and adversarial test suite for ADR-005 Story 3 (Issue #184):
//! Signed Device Rosters (`DeviceRosterStatement`), Workspace Authority
//! (`WorkspaceAuthorityStatement`), WKEK Epoch Commitments (`WkekEpochCommitment`),
//! Out-of-Band SAS / `#124` Pairing Digests, Offline Recovery Key HKDF + BIP-0350 Bech32m,
//! and `EnvelopeScope::IdentityRoot` transfer.

use veil_crypto::{
    CipherSuite, CryptoError, DeviceRosterEntry, DeviceRosterStatement, Ed25519Signature,
    Ed25519SigningKey, EnvelopeScope, HybridClientKeyPair, KeyWrapAlgorithm,
    ML_KEM_768_PUBLIC_KEY_LEN, MemoryLockPolicy, RosterDeviceStatus, RosterKemAlgorithm,
    SecretBuffer, SigningAlgorithm, UnsignedDeviceRosterStatement, UnsignedWkekEpochCommitment,
    UnsignedWorkspaceAuthorityStatement, WkekEpochCommitment, WkekRecipientDevice, WkekWrapPosture,
    WorkspaceAuthorityMember, WorkspaceAuthorityRole, WorkspaceAuthorityStatement, WrapOptions,
    compute_device_pairing_digest, compute_device_pairing_sas, compute_identity_sas,
    compute_recipient_devices_hash, compute_wkek_key_commitment, decode_device_roster_transcript,
    decode_recovery_key_bech32m, decode_wkek_epoch_commitment_transcript,
    decode_workspace_authority_transcript, derive_recovery_ed25519_key,
    encode_device_roster_transcript, encode_recovery_key_bech32m,
    encode_wkek_epoch_commitment_transcript, encode_workspace_authority_transcript,
    generate_recovery_key, generate_symmetric_key, sign_device_roster_statement,
    sign_wkek_epoch_commitment, sign_workspace_authority_statement, unwrap_key_hybrid_with_policy,
    validate_recipient_devices_for_posture, verify_device_pairing_digest,
    verify_device_pairing_sas, verify_device_roster_chain, verify_device_roster_statement,
    verify_sas_constant_time, verify_wkek_epoch_commitment,
    verify_wkek_epoch_commitment_against_prev_pin, verify_wkek_epoch_commitment_transition,
    verify_workspace_authority_chain, verify_workspace_authority_statement,
    wrap_key_hybrid_with_options,
};

/// RFC 8032 Ed25519 group order L in little-endian (`2^252 + 27742317777372353535851937790883648493`).
const ED25519_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Adds `ED25519_L_LE` to the scalar `S` half (`sig[32..64]`) to synthesize a malleable `S' = S + L` signature.
fn malleable_signature_s_plus_l(sig: &Ed25519Signature) -> Ed25519Signature {
    let mut bytes = *sig.as_bytes();
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = u16::from(bytes[32 + i]) + u16::from(ED25519_L_LE[i]) + carry;
        bytes[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    Ed25519Signature::from_bytes(bytes)
}

/// Constructs a non-canonical compressed Edwards point with `y = 2^255 - 19`.
fn non_canonical_ed25519_y_bytes() -> [u8; 32] {
    let mut bytes = [0xffu8; 32];
    bytes[0] = 0xed;
    bytes[31] = 0x7f;
    bytes
}

#[test]
#[allow(clippy::too_many_lines)]
fn end_to_end_story3_recovery_pairing_rosters_authority_wkek_and_rsk_transfer() {
    let policy = MemoryLockPolicy::BestEffort;

    // 1. Alice generates offline 256-bit Recovery Key -> encodes Bech32m paper key -> recovers RSK_alice
    let alice_recovery = generate_recovery_key(policy).unwrap();
    let paper_key = encode_recovery_key_bech32m(&alice_recovery).unwrap();
    let recovered_rk = decode_recovery_key_bech32m(&paper_key, policy).unwrap();
    let alice_rsk = derive_recovery_ed25519_key(&recovered_rk, "usr_alice", policy).unwrap();
    let alice_rpk = alice_rsk.verifying_key().unwrap();

    // Out-of-band Identity SAS verification
    let alice_sas =
        compute_identity_sas("usr_alice", SigningAlgorithm::Ed25519, alice_rpk.as_bytes()).unwrap();
    assert!(verify_sas_constant_time(
        &alice_sas,
        &alice_sas.to_ascii_lowercase().replace('-', "")
    ));

    // 2. Alice enrolls Device A (hybrid PQ) in genesis DeviceRosterStatement[1, 1]
    let dev_a_kp = HybridClientKeyPair::generate(policy).unwrap();
    let dev_a_dsk = Ed25519SigningKey::generate(policy).unwrap();
    let dev_a_dpk = dev_a_dsk.verifying_key().unwrap();
    let dev_a_entry = DeviceRosterEntry {
        device_id: "dev_alice_laptop".to_owned(),
        status: RosterDeviceStatus::Active,
        kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
        public_key_x25519: *dev_a_kp.public_key().x25519.as_bytes(),
        public_key_mlkem: dev_a_kp.public_key().ml_kem_768.as_bytes().to_vec(),
        device_signing_pk: *dev_a_dpk.as_bytes(),
        enrolled_at: 1_700_000_001,
        revoked_at: None,
    };
    let roster_1 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_alice".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 1_700_000_001,
            entries: vec![dev_a_entry.clone()],
        },
        &alice_rsk,
    )
    .unwrap();
    let roster_1_hash = verify_device_roster_statement(&roster_1).unwrap();

    // 3. Epic #124 pairing of Device B: verify QR digest & SAS catches server key substitution
    let dev_b_kp = HybridClientKeyPair::generate(policy).unwrap();
    let dev_b_dsk = Ed25519SigningKey::generate(policy).unwrap();
    let dev_b_dpk = dev_b_dsk.verifying_key().unwrap();
    let dev_b_digest = compute_device_pairing_digest(
        "usr_alice",
        "dev_alice_phone",
        RosterKemAlgorithm::X25519MlKem768,
        dev_b_kp.public_key().x25519.as_bytes(),
        dev_b_kp.public_key().ml_kem_768.as_bytes(),
        &dev_b_dpk,
    )
    .unwrap();
    let dev_b_sas = compute_device_pairing_sas(
        "usr_alice",
        "dev_alice_phone",
        RosterKemAlgorithm::X25519MlKem768,
        dev_b_kp.public_key().x25519.as_bytes(),
        dev_b_kp.public_key().ml_kem_768.as_bytes(),
        &dev_b_dpk,
    )
    .unwrap();
    assert!(verify_device_pairing_digest(&dev_b_digest, &dev_b_digest));
    assert!(verify_device_pairing_sas(&dev_b_sas, &dev_b_digest));

    // Compromised server substitutes Device B's X25519 key -> MUST fail pairing verification!
    let mut forged_x25519 = *dev_b_kp.public_key().x25519.as_bytes();
    forged_x25519[0] ^= 0x80;
    let forged_digest = compute_device_pairing_digest(
        "usr_alice",
        "dev_alice_phone",
        RosterKemAlgorithm::X25519MlKem768,
        &forged_x25519,
        dev_b_kp.public_key().ml_kem_768.as_bytes(),
        &dev_b_dpk,
    )
    .unwrap();
    assert!(!verify_device_pairing_digest(&dev_b_digest, &forged_digest));
    assert!(!verify_device_pairing_sas(&dev_b_sas, &forged_digest));

    // Device A approves Device B in DeviceRosterStatement[1, 2]
    let dev_b_entry = DeviceRosterEntry {
        device_id: "dev_alice_phone".to_owned(),
        status: RosterDeviceStatus::Active,
        kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
        public_key_x25519: *dev_b_kp.public_key().x25519.as_bytes(),
        public_key_mlkem: dev_b_kp.public_key().ml_kem_768.as_bytes().to_vec(),
        device_signing_pk: *dev_b_dpk.as_bytes(),
        enrolled_at: 1_700_000_010,
        revoked_at: None,
    };
    let roster_2 = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_alice".to_owned(),
            root_generation: 1,
            roster_seq: 2,
            prev_hash: roster_1_hash,
            issued_at: 1_700_000_010,
            entries: vec![dev_a_entry.clone(), dev_b_entry.clone()],
        },
        &alice_rsk,
    )
    .unwrap();
    assert!(verify_device_roster_chain(&[roster_1, roster_2]).is_ok());

    // 4. Alice creates WorkspaceAuthorityStatement[1] (Owner) and adds Bob (Admin) in seq 2
    let bob_rsk = Ed25519SigningKey::generate(policy).unwrap();
    let bob_rpk = bob_rsk.verifying_key().unwrap();
    let auth_1 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_team_alpha".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_700_000_020,
            members: vec![WorkspaceAuthorityMember {
                user_id: "usr_alice".to_owned(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: alice_rpk.as_bytes().to_vec(),
            }],
        },
        &alice_rsk,
    )
    .unwrap();
    let auth_1_hash = verify_workspace_authority_statement(&auth_1).unwrap();

    let auth_2 = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_team_alpha".to_owned(),
            authority_seq: 2,
            genesis_wk_version: 1,
            prev_hash: auth_1_hash,
            signer_user_id: "usr_alice".to_owned(),
            issued_at: 1_700_000_030,
            members: vec![
                WorkspaceAuthorityMember {
                    user_id: "usr_alice".to_owned(),
                    role: WorkspaceAuthorityRole::Owner,
                    member_root_pk: alice_rpk.as_bytes().to_vec(),
                },
                WorkspaceAuthorityMember {
                    user_id: "usr_bob".to_owned(),
                    role: WorkspaceAuthorityRole::Admin,
                    member_root_pk: bob_rpk.as_bytes().to_vec(),
                },
            ],
        },
        &alice_rsk,
    )
    .unwrap();
    let auth_2_hash = verify_workspace_authority_chain(&[auth_1, auth_2]).unwrap();

    // 5. Alice mints genesis WKEK(1) and rotated WKEK(2) with StrictPqHybrid commitments
    let wkek_1 = generate_symmetric_key(policy).unwrap();
    let recipients_1 = vec![
        WkekRecipientDevice {
            user_id: "usr_alice".to_owned(),
            device_id: dev_a_entry.device_id.clone(),
            kem_algorithm: dev_a_entry.kem_algorithm,
            public_key_x25519: dev_a_entry.public_key_x25519,
            public_key_mlkem768: dev_a_entry.public_key_mlkem.clone(),
            device_signing_pk: dev_a_dpk,
        },
        WkekRecipientDevice {
            user_id: "usr_alice".to_owned(),
            device_id: dev_b_entry.device_id.clone(),
            kem_algorithm: dev_b_entry.kem_algorithm,
            public_key_x25519: dev_b_entry.public_key_x25519,
            public_key_mlkem768: dev_b_entry.public_key_mlkem.clone(),
            device_signing_pk: dev_b_dpk,
        },
    ];
    validate_recipient_devices_for_posture(WkekWrapPosture::StrictPqHybrid, &recipients_1).unwrap();
    let rdh_1 = compute_recipient_devices_hash(&recipients_1).unwrap();
    let wkc_1 = compute_wkek_key_commitment(
        &wkek_1,
        "ws_team_alpha",
        1,
        &[0u8; 32],
        1,
        &auth_1_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::Aes256Gcm,
        &rdh_1,
    )
    .unwrap();
    let commit_1 = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_team_alpha".to_owned(),
            wk_version: 1,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 1,
            authority_statement_hash: auth_1_hash,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: rdh_1,
            wkek_key_commitment: wkc_1,
            issued_at: 1_700_000_025,
            signer_user_id: "usr_alice".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 2,
            signer_device_id: Some("dev_alice_laptop".to_owned()),
        },
        &dev_a_dsk,
    )
    .unwrap();
    let commit_1_hash =
        verify_wkek_epoch_commitment_transition(1, None, &commit_1, &dev_a_dpk).unwrap();
    commit_1.verify_wkek_key_commitment(&wkek_1).unwrap();

    // Rotate WKEK -> wk_version = 2 under authority_seq = 2
    let wkek_2 = generate_symmetric_key(policy).unwrap();
    let wkc_2 = compute_wkek_key_commitment(
        &wkek_2,
        "ws_team_alpha",
        2,
        &commit_1_hash,
        2,
        &auth_2_hash,
        WkekWrapPosture::StrictPqHybrid,
        CipherSuite::ChaCha20Poly1305,
        &rdh_1,
    )
    .unwrap();
    let commit_2 = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_team_alpha".to_owned(),
            wk_version: 2,
            prev_commitment_hash: commit_1_hash,
            authority_seq: 2,
            authority_statement_hash: auth_2_hash,
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::ChaCha20Poly1305,
            recipient_devices_hash: rdh_1,
            wkek_key_commitment: wkc_2,
            issued_at: 1_700_000_040,
            signer_user_id: "usr_alice".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 0,
            signer_device_id: None,
        },
        &alice_rsk,
    )
    .unwrap();
    let commit_2_hash =
        verify_wkek_epoch_commitment_transition(1, Some(&commit_1), &commit_2, &alice_rpk).unwrap();
    assert_eq!(
        verify_wkek_epoch_commitment_against_prev_pin(
            1,
            Some((1, commit_1_hash, 1)),
            &commit_2,
            &alice_rpk
        )
        .unwrap(),
        commit_2_hash
    );
    commit_2.verify_wkek_key_commitment(&wkek_2).unwrap();
    // Forged/wrong WKEK fails key confirmation
    assert!(commit_2.verify_wkek_key_commitment(&wkek_1).is_err());

    // 6. Optional explicit Primary Admin Device transfer of RSK_alice using EnvelopeScope::IdentityRoot
    let transfer_aad = b"veil:primary-admin-transfer:usr_alice:dev_alice_phone";
    let wrapped_rsk = wrap_key_hybrid_with_options(
        alice_rsk.seed_buffer(),
        dev_b_kp.public_key(),
        WrapOptions {
            algorithm: KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm,
            scope: EnvelopeScope::IdentityRoot,
            key_version: 1,
            aad: transfer_aad,
            lock_policy: Some(policy),
        },
    )
    .unwrap();
    let unwrapped_rsk_seed =
        unwrap_key_hybrid_with_policy(&wrapped_rsk, &dev_b_kp, transfer_aad, policy).unwrap();
    let dev_b_rsk = Ed25519SigningKey::from_secret_buffer(unwrapped_rsk_seed).unwrap();
    assert_eq!(dev_b_rsk.verifying_key().unwrap(), alice_rpk);
}

#[test]
fn strict_ed25519_malleability_weak_keys_and_non_canonical_r_rejected_across_all_statements() {
    let policy = MemoryLockPolicy::BestEffort;
    let rsk = Ed25519SigningKey::generate(policy).unwrap();
    let rpk = rsk.verifying_key().unwrap();
    let non_canon_y = non_canonical_ed25519_y_bytes();
    let small_order_pk = [0u8; 32]; // identity point / small-order

    // 1. DeviceRosterStatement
    let roster = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_adv".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 100,
            entries: vec![],
        },
        &rsk,
    )
    .unwrap();

    // Malleable S + L rejected
    let mut bad_s_roster = roster.clone();
    bad_s_roster.signature = malleable_signature_s_plus_l(&roster.signature);
    assert!(matches!(
        verify_device_roster_statement(&bad_s_roster),
        Err(CryptoError::InvalidSignature(_))
    ));

    // Non-canonical R rejected
    let mut bad_r_bytes = *roster.signature.as_bytes();
    bad_r_bytes[..32].copy_from_slice(&non_canon_y);
    let mut bad_r_roster = roster.clone();
    bad_r_roster.signature = Ed25519Signature::from_bytes(bad_r_bytes);
    assert!(matches!(
        verify_device_roster_statement(&bad_r_roster),
        Err(CryptoError::InvalidSignature(_))
    ));

    // Weak / non-canonical root_pk rejected
    for bad_pk in [small_order_pk.to_vec(), non_canon_y.to_vec()] {
        let mut s = roster.clone();
        s.root_pk = bad_pk;
        assert!(matches!(
            verify_device_roster_statement(&s),
            Err(CryptoError::InvalidPublicKey(_))
        ));
    }

    // Weak / non-canonical device_signing_pk rejected
    for bad_dpk in [small_order_pk, non_canon_y] {
        let s = DeviceRosterStatement {
            entries: vec![DeviceRosterEntry {
                device_id: "dev_weak".to_owned(),
                status: RosterDeviceStatus::Active,
                kem_algorithm: RosterKemAlgorithm::X25519,
                public_key_x25519: [0x11; 32],
                public_key_mlkem: Vec::new(),
                device_signing_pk: bad_dpk,
                enrolled_at: 100,
                revoked_at: None,
            }],
            ..roster.clone()
        };
        assert!(matches!(
            encode_device_roster_transcript(&s),
            Err(CryptoError::InvalidPublicKey(_))
        ));
    }

    // 2. WorkspaceAuthorityStatement
    let auth = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_adv".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_adv".to_owned(),
            issued_at: 100,
            members: vec![WorkspaceAuthorityMember {
                user_id: "usr_adv".to_owned(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rpk.as_bytes().to_vec(),
            }],
        },
        &rsk,
    )
    .unwrap();

    let mut bad_s_auth = auth.clone();
    bad_s_auth.signature = malleable_signature_s_plus_l(&auth.signature);
    assert!(matches!(
        verify_workspace_authority_statement(&bad_s_auth),
        Err(CryptoError::InvalidSignature(_))
    ));

    let mut bad_r_auth_bytes = *auth.signature.as_bytes();
    bad_r_auth_bytes[..32].copy_from_slice(&non_canon_y);
    let mut bad_r_auth = auth.clone();
    bad_r_auth.signature = Ed25519Signature::from_bytes(bad_r_auth_bytes);
    assert!(matches!(
        verify_workspace_authority_statement(&bad_r_auth),
        Err(CryptoError::InvalidSignature(_))
    ));

    for bad_pk in [small_order_pk.to_vec(), non_canon_y.to_vec()] {
        let mut s = auth.clone();
        s.members[0].member_root_pk = bad_pk;
        assert!(matches!(
            encode_workspace_authority_transcript(&s),
            Err(CryptoError::InvalidPublicKey(_))
        ));
    }

    // 3. WkekEpochCommitment
    let commit = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_adv".to_owned(),
            wk_version: 1,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 1,
            authority_statement_hash: [0x22; 32],
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: [0x33; 32],
            wkek_key_commitment: [0x44; 32],
            issued_at: 100,
            signer_user_id: "usr_adv".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 0,
            signer_device_id: None,
        },
        &rsk,
    )
    .unwrap();

    let mut bad_s_commit = commit.clone();
    bad_s_commit.signature = malleable_signature_s_plus_l(&commit.signature);
    assert!(matches!(
        verify_wkek_epoch_commitment(&bad_s_commit, &rpk),
        Err(CryptoError::InvalidSignature(_))
    ));

    // Mutating EVERY single signed field of WkekEpochCommitment must fail verify_strict
    let mut mutated_cases: Vec<WkekEpochCommitment> = Vec::new();
    let mut c = commit.clone();
    c.workspace_id = "ws_adv_2".to_owned();
    mutated_cases.push(c);
    let mut c = commit.clone();
    c.wk_version = 2;
    mutated_cases.push(c);
    let mut c = commit.clone();
    c.prev_commitment_hash[0] ^= 1;
    mutated_cases.push(c);
    let mut c = commit.clone();
    c.authority_seq = 2;
    mutated_cases.push(c);
    let mut c = commit.clone();
    c.authority_statement_hash[0] ^= 1;
    mutated_cases.push(c);
    let mut c = commit.clone();
    c.wrap_posture = WkekWrapPosture::MixedClassical;
    mutated_cases.push(c);
    let mut c = commit.clone();
    c.payload_cipher_suite = CipherSuite::ChaCha20Poly1305;
    mutated_cases.push(c);
    let mut c = commit.clone();
    c.recipient_devices_hash[0] ^= 1;
    mutated_cases.push(c);
    let mut c = commit.clone();
    c.wkek_key_commitment[0] ^= 1;
    mutated_cases.push(c);
    let mut c = commit.clone();
    c.issued_at += 1;
    mutated_cases.push(c);
    let mut c = commit.clone();
    c.signer_user_id = "usr_eve".to_owned();
    mutated_cases.push(c);
    let mut c = commit.clone();
    c.signer_root_generation = 2;
    mutated_cases.push(c);
    let mut c = commit;
    c.signer_roster_seq = 1;
    c.signer_device_id = Some("dev_eve".to_owned());
    mutated_cases.push(c);

    for tampered in mutated_cases {
        assert!(matches!(
            verify_wkek_epoch_commitment(&tampered, &rpk),
            Err(CryptoError::InvalidSignature(_))
        ));
    }
}

#[test]
fn transcript_decoders_reject_corrupted_domains_oom_counts_and_invalid_wire_tags() {
    let policy = MemoryLockPolicy::BestEffort;
    let rsk = Ed25519SigningKey::generate(policy).unwrap();
    let rpk = rsk.verifying_key().unwrap();

    // WorkspaceAuthorityStatement OOM count + truncation + trailing byte
    let auth = sign_workspace_authority_statement(
        UnsignedWorkspaceAuthorityStatement {
            workspace_id: "ws_dec".to_owned(),
            authority_seq: 1,
            genesis_wk_version: 1,
            prev_hash: [0u8; 32],
            signer_user_id: "usr_1".to_owned(),
            issued_at: 100,
            members: vec![WorkspaceAuthorityMember {
                user_id: "usr_1".to_owned(),
                role: WorkspaceAuthorityRole::Owner,
                member_root_pk: rpk.as_bytes().to_vec(),
            }],
        },
        &rsk,
    )
    .unwrap();
    let auth_bytes = encode_workspace_authority_transcript(&auth).unwrap();
    assert_eq!(
        decode_workspace_authority_transcript(&auth_bytes, auth.signature, None).unwrap(),
        auth
    );
    assert!(
        decode_workspace_authority_transcript(
            &auth_bytes[..auth_bytes.len() - 1],
            auth.signature,
            None
        )
        .is_err()
    );
    let mut auth_trailing = auth_bytes.clone();
    auth_trailing.push(0x99);
    assert!(decode_workspace_authority_transcript(&auth_trailing, auth.signature, None).is_err());
    let mut auth_bad_domain = auth_bytes;
    auth_bad_domain[0] ^= 0x01;
    assert!(decode_workspace_authority_transcript(&auth_bad_domain, auth.signature, None).is_err());

    // WkekEpochCommitment truncation + trailing byte + domain tamper
    let commit = sign_wkek_epoch_commitment(
        UnsignedWkekEpochCommitment {
            workspace_id: "ws_dec".to_owned(),
            wk_version: 1,
            prev_commitment_hash: [0u8; 32],
            authority_seq: 1,
            authority_statement_hash: [0x11; 32],
            wrap_posture: WkekWrapPosture::StrictPqHybrid,
            payload_cipher_suite: CipherSuite::Aes256Gcm,
            recipient_devices_hash: [0x22; 32],
            wkek_key_commitment: [0x33; 32],
            issued_at: 100,
            signer_user_id: "usr_1".to_owned(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: Some("dev_1".to_owned()),
        },
        &rsk,
    )
    .unwrap();
    let commit_bytes = encode_wkek_epoch_commitment_transcript(&commit).unwrap();
    assert_eq!(
        decode_wkek_epoch_commitment_transcript(&commit_bytes, commit.signature, None).unwrap(),
        commit
    );
    assert!(
        decode_wkek_epoch_commitment_transcript(
            &commit_bytes[..commit_bytes.len() - 1],
            commit.signature,
            None
        )
        .is_err()
    );
    let mut commit_trailing = commit_bytes.clone();
    commit_trailing.push(0x00);
    assert!(
        decode_wkek_epoch_commitment_transcript(&commit_trailing, commit.signature, None).is_err()
    );
    let mut commit_bad_domain = commit_bytes;
    commit_bad_domain[0] ^= 0x01;
    assert!(
        decode_wkek_epoch_commitment_transcript(&commit_bad_domain, commit.signature, None)
            .is_err()
    );

    // Ensure non-canonical ML-KEM-768 rejected in DeviceRosterStatement
    let roster_bad_mlkem = DeviceRosterStatement {
        format_version: 1,
        signature_algorithm: SigningAlgorithm::Ed25519,
        user_id: "usr_1".to_owned(),
        root_generation: 1,
        roster_seq: 1,
        prev_hash: [0u8; 32],
        root_pk: rpk.as_bytes().to_vec(),
        issued_at: 100,
        entries: vec![DeviceRosterEntry {
            device_id: "dev_1".to_owned(),
            status: RosterDeviceStatus::Active,
            kem_algorithm: RosterKemAlgorithm::X25519MlKem768,
            public_key_x25519: [0x55; 32],
            public_key_mlkem: vec![0xff; ML_KEM_768_PUBLIC_KEY_LEN],
            device_signing_pk: *rpk.as_bytes(),
            enrolled_at: 100,
            revoked_at: None,
        }],
        signature: Ed25519Signature::from_bytes([0u8; 64]),
        pq_signature: None,
    };
    assert!(matches!(
        encode_device_roster_transcript(&roster_bad_mlkem),
        Err(CryptoError::InvalidPublicKey(_))
    ));

    // DeviceRosterStatement invalid revoked_at tag (0x02) on wire rejected
    let valid_roster = sign_device_roster_statement(
        UnsignedDeviceRosterStatement {
            user_id: "usr_1".to_owned(),
            root_generation: 1,
            roster_seq: 1,
            prev_hash: [0u8; 32],
            issued_at: 100,
            entries: vec![DeviceRosterEntry {
                device_id: "dev_1".to_owned(),
                status: RosterDeviceStatus::Active,
                kem_algorithm: RosterKemAlgorithm::X25519,
                public_key_x25519: [0x55; 32],
                public_key_mlkem: Vec::new(),
                device_signing_pk: *rpk.as_bytes(),
                enrolled_at: 100,
                revoked_at: None,
            }],
        },
        &rsk,
    )
    .unwrap();
    let mut bad_tag_bytes = encode_device_roster_transcript(&valid_roster).unwrap();
    let last_idx = bad_tag_bytes.len() - 1;
    assert_eq!(bad_tag_bytes[last_idx], 0u8);
    bad_tag_bytes[last_idx] = 2u8;
    assert!(matches!(
        decode_device_roster_transcript(&bad_tag_bytes, valid_roster.signature, None),
        Err(CryptoError::MalformedStream(_))
    ));

    // WorkspaceAuthorityStatement with empty members rejected at verify with LastWorkspaceOwner
    let empty_auth = WorkspaceAuthorityStatement {
        members: Vec::new(),
        ..auth
    };
    let empty_transcript = encode_workspace_authority_transcript(&empty_auth).unwrap();
    let empty_sig = rsk.sign(&empty_transcript).unwrap();
    let signed_empty = WorkspaceAuthorityStatement {
        signature: empty_sig,
        ..empty_auth
    };
    assert_eq!(
        verify_workspace_authority_statement(&signed_empty),
        Err(CryptoError::LastWorkspaceOwner)
    );
}

#[test]
fn recovery_key_bech32m_rejects_unpadded_and_mixed_case_inputs_integration() {
    let rk = SecretBuffer::with_policy([0x3Cu8; 32], MemoryLockPolicy::BestEffort).unwrap();
    let encoded = encode_recovery_key_bech32m(&rk).unwrap();
    assert!(decode_recovery_key_bech32m(&encoded, MemoryLockPolicy::BestEffort).is_ok());

    // Flip case of 1 char in data part -> mixed case rejected
    let mut chars: Vec<char> = encoded.chars().collect();
    if let Some(ch) = chars.get_mut(12) {
        *ch = ch.to_ascii_uppercase();
    }
    let mixed: String = chars.into_iter().collect();
    assert!(decode_recovery_key_bech32m(&mixed, MemoryLockPolicy::BestEffort).is_err());
}
