//! Zero-knowledge domain identifiers and opaque wrapped-key descriptors shared
//! across Veil client and server crates.

use core::fmt;

use veil_crypto::CipherSuite;
use veil_storage::{BlobAddress, BlobId};

use crate::CoreError;

fn validate_opaque_id(kind: &'static str, raw: String) -> Result<String, CoreError> {
    if raw.is_empty()
        || raw.len() > 128
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CoreError::InvalidIdentifier { kind, value: raw });
    }
    Ok(raw)
}

macro_rules! define_opaque_id {
    ($name:ident, $kind:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Creates a validated opaque identifier.
            pub fn new(raw: impl Into<String>) -> Result<Self, CoreError> {
                validate_opaque_id($kind, raw.into()).map(Self)
            }

            /// Returns the identifier as a string slice.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

define_opaque_id!(
    UserId,
    "user_id",
    "Opaque identifier for a Veil user account."
);
define_opaque_id!(
    DeviceId,
    "device_id",
    "Opaque identifier for a registered client device public key."
);
define_opaque_id!(
    WorkspaceId,
    "workspace_id",
    "Opaque identifier for a policy-governed Veil workspace."
);
define_opaque_id!(
    ResourceId,
    "resource_id",
    "Opaque identifier mapping an encrypted document to its wrapped key envelopes."
);

impl WorkspaceId {
    /// Generates a fresh random CSPRNG opaque workspace identifier (`ws_<uuid-v4>`).
    #[must_use]
    pub fn random() -> Self {
        Self(veil_crypto::WorkspaceId::random().as_str().to_owned())
    }

    /// Converts this domain [`WorkspaceId`] into a `veil_storage::WorkspaceId`.
    pub fn to_storage_id(&self) -> Result<veil_storage::WorkspaceId, CoreError> {
        Ok(veil_storage::WorkspaceId::new(&self.0)?)
    }

    /// Converts this domain [`WorkspaceId`] into a strict `veil_crypto::WorkspaceId`
    /// (`ws_<uuid-v4>` or `ws_<64-lowercase-hex>`).
    pub fn to_crypto_id(&self) -> Result<veil_crypto::WorkspaceId, CoreError> {
        Ok(veil_crypto::WorkspaceId::parse(&self.0)?)
    }

    /// Builds a scoped [`BlobAddress`] (`<workspace-id>/<blob-id>`) for `blob_id`.
    pub fn blob_address(&self, blob_id: BlobId) -> Result<BlobAddress, CoreError> {
        Ok(BlobAddress::new(self.to_storage_id()?, blob_id))
    }
}

impl From<veil_storage::WorkspaceId> for WorkspaceId {
    fn from(id: veil_storage::WorkspaceId) -> Self {
        Self(id.into_inner())
    }
}

impl From<veil_crypto::WorkspaceId> for WorkspaceId {
    fn from(id: veil_crypto::WorkspaceId) -> Self {
        Self(String::from(id))
    }
}

/// Server-storable metadata for a client-wrapped document key envelope.
///
/// Contains strictly opaque identifiers, algorithm/version metadata, and wrapped
/// ciphertext — never plaintext filenames, document content, or raw symmetric keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKeyEnvelopeDescriptor {
    /// Opaque workspace partition owning this resource and blob.
    pub workspace_id: WorkspaceId,
    /// Opaque resource identifier protected by this wrapped key.
    pub resource_id: ResourceId,
    /// Corresponding opaque blob identifier stored in the blind storage layer.
    pub blob_id: BlobId,
    /// Target recipient device whose public key wraps the document key.
    pub recipient_device_id: DeviceId,
    /// AEAD suite used to encrypt the underlying opaque blob.
    pub cipher_suite: CipherSuite,
    /// Monotonic key version for rollback detection and key rotation.
    pub key_version: u32,
}

impl WrappedKeyEnvelopeDescriptor {
    /// Returns the workspace-partitioned [`BlobAddress`] (`<workspace-id>/<blob-id>`).
    pub fn blob_address(&self) -> Result<BlobAddress, CoreError> {
        self.workspace_id.blob_address(self.blob_id.clone())
    }
}

/// Canonical resource identifier for a workspace's encrypted manifest (`WKEK` envelope scope).
pub const WORKSPACE_MANIFEST_RESOURCE_ID: &str = "res_workspace_manifest";

/// Legacy/spec alias for a workspace's encrypted manifest resource identifier.
pub const LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID: &str = "__workspace_manifest__";

/// Returns `true` if `resource_id` refers to either the canonical
/// [`WORKSPACE_MANIFEST_RESOURCE_ID`] (`"res_workspace_manifest"`) or the
/// [`LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID`] (`"__workspace_manifest__"`).
#[must_use]
pub fn is_workspace_manifest_resource_id(resource_id: &str) -> bool {
    matches!(
        resource_id,
        WORKSPACE_MANIFEST_RESOURCE_ID | LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID
    )
}

/// Default advisory document edit-lease TTL in seconds (2 minutes).
pub const DEFAULT_EDIT_LEASE_TTL_SECS: u64 = 120;

/// Minimum permitted advisory document edit-lease TTL in seconds (30 seconds).
pub const MIN_EDIT_LEASE_TTL_SECS: u64 = 30;

/// Maximum permitted advisory document edit-lease TTL in seconds (5 minutes).
pub const MAX_EDIT_LEASE_TTL_SECS: u64 = 300;

/// Server-storable metadata for a single `O(1)` `WKEK -> DEK` wrapped team-pool document key.
///
/// Contains strictly opaque identifiers, algorithm/version metadata, and never plaintext
/// filenames, document content, or unwrapped key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceWrappedDekDescriptor {
    /// Opaque workspace partition owning this resource and blob.
    pub workspace_id: WorkspaceId,
    /// Opaque resource identifier protected by this wrapped DEK.
    pub resource_id: ResourceId,
    /// Corresponding opaque blob identifier stored in the blind storage layer.
    pub blob_id: BlobId,
    /// Symmetric AEAD suite used to wrap the per-file DEK under the workspace key (`WKEK`).
    pub wrap_cipher_suite: CipherSuite,
    /// AEAD suite used to encrypt the underlying opaque blob.
    pub payload_cipher_suite: CipherSuite,
    /// Workspace key (`WKEK`) version (`>= 1`) under which this DEK was wrapped.
    pub wk_version: u32,
    /// Monotonic per-document DEK version (`>= 1`).
    pub key_version: u32,
}

impl WorkspaceWrappedDekDescriptor {
    /// Returns the workspace-partitioned [`BlobAddress`] (`<workspace-id>/<blob-id>`).
    pub fn blob_address(&self) -> Result<BlobAddress, CoreError> {
        self.workspace_id.blob_address(self.blob_id.clone())
    }
}

/// Canonical identifier for legacy classical X25519 device public keys.
pub const DEVICE_KEY_ALGORITHM_X25519: &str = "x25519";

/// Canonical identifier for Post-Quantum Hybrid `X25519 + ML-KEM-768` device public keys.
pub const DEVICE_KEY_ALGORITHM_X25519_MLKEM768: &str = "x25519-mlkem768";

/// Asymmetric key algorithm advertised by a registered Veil client device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DeviceKeyAlgorithm {
    /// Legacy classical X25519 device keypair (32-byte public key).
    #[default]
    X25519,
    /// Post-Quantum Hybrid `X25519 + ML-KEM-768` device keypair (32B X25519 + 1,184B ML-KEM-768).
    X25519MlKem768,
}

impl DeviceKeyAlgorithm {
    /// Returns the canonical wire/database identifier string for this device key algorithm.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519 => DEVICE_KEY_ALGORITHM_X25519,
            Self::X25519MlKem768 => DEVICE_KEY_ALGORITHM_X25519_MLKEM768,
        }
    }

    /// Parses a canonical device key algorithm identifier string (case-sensitive).
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        match raw.trim() {
            DEVICE_KEY_ALGORITHM_X25519 => Ok(Self::X25519),
            DEVICE_KEY_ALGORITHM_X25519_MLKEM768 => Ok(Self::X25519MlKem768),
            other => Err(CoreError::InvalidIdentifier {
                kind: "device_key_algorithm",
                value: other.to_owned(),
            }),
        }
    }

    /// Returns `true` if this device key algorithm provides Post-Quantum Hybrid protection.
    #[must_use]
    pub const fn is_post_quantum_hybrid(self) -> bool {
        matches!(self, Self::X25519MlKem768)
    }

    /// Returns `true` iff `wrap_algorithm` matches this device key algorithm without downgrade
    /// or unsupported ML-KEM wrapping:
    /// - Classical `X25519` devices ONLY support classical `x25519-*` wrap algorithms.
    /// - Hybrid `X25519MlKem768` devices ONLY support hybrid `x25519-mlkem768-*` wrap algorithms.
    #[must_use]
    pub const fn supports_wrap_algorithm(
        self,
        wrap_algorithm: veil_crypto::KeyWrapAlgorithm,
    ) -> bool {
        match self {
            Self::X25519 => !wrap_algorithm.is_hybrid(),
            Self::X25519MlKem768 => wrap_algorithm.is_hybrid(),
        }
    }

    /// Converts this domain [`DeviceKeyAlgorithm`] to its canonical
    /// [`veil_crypto::RosterKemAlgorithm`] transcript variant.
    #[must_use]
    pub const fn to_roster_kem_algorithm(self) -> veil_crypto::RosterKemAlgorithm {
        match self {
            Self::X25519 => veil_crypto::RosterKemAlgorithm::X25519,
            Self::X25519MlKem768 => veil_crypto::RosterKemAlgorithm::X25519MlKem768,
        }
    }

    /// Converts a canonical [`veil_crypto::RosterKemAlgorithm`] transcript variant to a
    /// domain [`DeviceKeyAlgorithm`].
    #[must_use]
    pub const fn from_roster_kem_algorithm(alg: veil_crypto::RosterKemAlgorithm) -> Self {
        match alg {
            veil_crypto::RosterKemAlgorithm::X25519 => Self::X25519,
            veil_crypto::RosterKemAlgorithm::X25519MlKem768 => Self::X25519MlKem768,
        }
    }
}

impl From<DeviceKeyAlgorithm> for veil_crypto::RosterKemAlgorithm {
    fn from(value: DeviceKeyAlgorithm) -> Self {
        value.to_roster_kem_algorithm()
    }
}

impl From<veil_crypto::RosterKemAlgorithm> for DeviceKeyAlgorithm {
    fn from(value: veil_crypto::RosterKemAlgorithm) -> Self {
        Self::from_roster_kem_algorithm(value)
    }
}

impl fmt::Display for DeviceKeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;
    use veil_crypto::{
        BlobNamingKey, CryptoError, DocumentMetadata, EncryptedWorkspaceManifest, OpaqueBlobName,
        PayloadKey, SealedBlob, WorkspaceManifest, open_blob_stream,
    };
    use veil_storage::{
        BlobStream, NextcloudSyncBackend, NextcloudSyncConfig, StorageBackend, WriteCondition,
    };

    use super::*;

    fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn opaque_domain_ids_validate_and_reject_unsafe_chars() {
        let user = UserId::new("usr_01JVEIL").unwrap();
        assert_eq!(user.as_str(), "usr_01JVEIL");

        let invalid = ResourceId::new("../etc/passwd");
        assert!(matches!(
            invalid,
            Err(CoreError::InvalidIdentifier {
                kind: "resource_id",
                ..
            })
        ));
    }

    #[test]
    fn device_key_algorithm_parse_and_wrap_compatibility() {
        use veil_crypto::KeyWrapAlgorithm;

        assert_eq!(DeviceKeyAlgorithm::default(), DeviceKeyAlgorithm::X25519);
        assert_eq!(DeviceKeyAlgorithm::X25519.as_str(), "x25519");
        assert_eq!(
            DeviceKeyAlgorithm::X25519MlKem768.as_str(),
            "x25519-mlkem768"
        );
        assert!(!DeviceKeyAlgorithm::X25519.is_post_quantum_hybrid());
        assert!(DeviceKeyAlgorithm::X25519MlKem768.is_post_quantum_hybrid());

        assert_eq!(
            DeviceKeyAlgorithm::parse("x25519").unwrap(),
            DeviceKeyAlgorithm::X25519
        );
        assert_eq!(
            DeviceKeyAlgorithm::parse("x25519-mlkem768").unwrap(),
            DeviceKeyAlgorithm::X25519MlKem768
        );
        assert!(DeviceKeyAlgorithm::parse("mlkem768").is_err());

        assert!(
            DeviceKeyAlgorithm::X25519
                .supports_wrap_algorithm(KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm)
        );
        assert!(
            DeviceKeyAlgorithm::X25519
                .supports_wrap_algorithm(KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305)
        );
        assert!(
            !DeviceKeyAlgorithm::X25519
                .supports_wrap_algorithm(KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm)
        );
        assert!(
            !DeviceKeyAlgorithm::X25519.supports_wrap_algorithm(
                KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305
            )
        );

        assert!(
            !DeviceKeyAlgorithm::X25519MlKem768
                .supports_wrap_algorithm(KeyWrapAlgorithm::X25519HkdfSha256Aes256Gcm)
        );
        assert!(
            !DeviceKeyAlgorithm::X25519MlKem768
                .supports_wrap_algorithm(KeyWrapAlgorithm::X25519HkdfSha256ChaCha20Poly1305)
        );
        assert!(
            DeviceKeyAlgorithm::X25519MlKem768
                .supports_wrap_algorithm(KeyWrapAlgorithm::X25519MlKem768HkdfSha256Aes256Gcm)
        );
        assert!(
            DeviceKeyAlgorithm::X25519MlKem768.supports_wrap_algorithm(
                KeyWrapAlgorithm::X25519MlKem768HkdfSha256ChaCha20Poly1305
            )
        );
    }

    #[test]
    fn wrapped_envelope_descriptor_links_opaque_ids_and_blob_address() {
        let ws = WorkspaceId::random();
        let desc = WrappedKeyEnvelopeDescriptor {
            workspace_id: ws.clone(),
            resource_id: ResourceId::new("res_001").unwrap(),
            blob_id: BlobId::new("blob_001").unwrap(),
            recipient_device_id: DeviceId::new("dev_laptop_01").unwrap(),
            cipher_suite: CipherSuite::Aes256Gcm,
            key_version: 1,
        };
        assert_eq!(desc.key_version, 1);
        assert_eq!(desc.cipher_suite, CipherSuite::Aes256Gcm);
        let addr = desc.blob_address().unwrap();
        assert_eq!(addr.workspace_id.as_str(), ws.as_str());
        assert_eq!(addr.blob_id.as_str(), "blob_001");
    }

    #[test]
    fn workspace_manifest_constants_and_wrapped_dek_descriptor_validate() {
        assert_eq!(WORKSPACE_MANIFEST_RESOURCE_ID, "res_workspace_manifest");
        assert_eq!(
            LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID,
            "__workspace_manifest__"
        );
        assert!(ResourceId::new(WORKSPACE_MANIFEST_RESOURCE_ID).is_ok());
        assert!(ResourceId::new(LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID).is_ok());
        assert!(is_workspace_manifest_resource_id(
            WORKSPACE_MANIFEST_RESOURCE_ID
        ));
        assert!(is_workspace_manifest_resource_id(
            LEGACY_WORKSPACE_MANIFEST_RESOURCE_ID
        ));
        assert!(!is_workspace_manifest_resource_id("res_doc_001"));

        let ws = WorkspaceId::random();
        let desc = WorkspaceWrappedDekDescriptor {
            workspace_id: ws.clone(),
            resource_id: ResourceId::new("res_team_doc_001").unwrap(),
            blob_id: BlobId::new("blob_team_001").unwrap(),
            wrap_cipher_suite: CipherSuite::Aes256Gcm,
            payload_cipher_suite: CipherSuite::ChaCha20Poly1305,
            wk_version: 2,
            key_version: 1,
        };
        assert_eq!(desc.wk_version, 2);
        assert_eq!(desc.key_version, 1);
        assert_eq!(desc.wrap_cipher_suite, CipherSuite::Aes256Gcm);
        assert_eq!(desc.payload_cipher_suite, CipherSuite::ChaCha20Poly1305);
        let addr = desc.blob_address().unwrap();
        assert_eq!(addr.workspace_id.as_str(), ws.as_str());
        assert_eq!(addr.blob_id.as_str(), "blob_team_001");
    }

    fn assert_dir_has_zero_plaintext(dir: &std::path::Path, secrets: &[&str]) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            let bytes = fs::read(entry.path()).unwrap();
            for secret in secrets {
                assert!(
                    !name
                        .to_ascii_lowercase()
                        .contains(&secret.to_ascii_lowercase()),
                    "on-disk filename `{name}` leaked `{secret}`"
                );
                assert!(
                    !contains_subsequence(&bytes, secret.as_bytes()),
                    "on-disk ciphertext file `{name}` leaked `{secret}`"
                );
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn end_to_end_nextcloud_blob_roundtrip_leaks_zero_plaintext_and_rejects_cross_workspace_transplant()
     {
        let tmp = tempdir().unwrap();
        let driver =
            NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(tmp.path()))
                .unwrap();

        let naming_key = BlobNamingKey::generate().unwrap();
        let board_ws =
            veil_crypto::WorkspaceId::derive_for_workspace(&naming_key, "org_acme", "Board_M&A")
                .unwrap();
        let marketing_ws = veil_crypto::WorkspaceId::derive_for_workspace(
            &naming_key,
            "org_acme",
            "Public_Marketing",
        )
        .unwrap();

        let board_storage_ws = veil_storage::WorkspaceId::new(board_ws.as_str()).unwrap();
        let marketing_storage_ws = veil_storage::WorkspaceId::new(marketing_ws.as_str()).unwrap();
        driver.mount_workspace(&board_storage_ws).await.unwrap();
        driver.mount_workspace(&marketing_storage_ws).await.unwrap();

        let key = PayloadKey::generate().unwrap();
        let meta = DocumentMetadata::from_virtual_path(
            "/Board/2026/Acquisition_Term_Sheet.docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            Some(54),
        )
        .unwrap();
        let plaintext = b"STRICTLY CONFIDENTIAL: ACQUISITION OFFER $2.5B USD!!!!";

        let sealed = SealedBlob::seal_keyed(
            board_ws.clone(),
            &naming_key,
            &meta,
            plaintext,
            CipherSuite::Aes256Gcm,
            &key,
            b"tenant:acme",
        )
        .unwrap();

        let blob_id = BlobId::new(sealed.blob_name.as_str()).unwrap();
        let board_addr = BlobAddress::new(board_storage_ws.clone(), blob_id.clone());
        driver
            .put_blob_atomic(
                &board_addr,
                BlobStream::from_bytes(sealed.bytes.clone()),
                WriteCondition::if_not_exists(),
            )
            .await
            .unwrap();

        let board_dir = driver.workspace_dir(&board_storage_ws).unwrap();
        assert_dir_has_zero_plaintext(
            &board_dir,
            &[
                "Board_M&A",
                "Acquisition_Term_Sheet",
                ".docx",
                "STRICTLY CONFIDENTIAL",
                "ACQUISITION OFFER",
            ],
        );

        let (fetched_bytes, _) = driver
            .get_blob(&board_addr)
            .await
            .unwrap()
            .into_bytes()
            .await
            .unwrap();
        let mut decrypted = Vec::new();
        let opened_meta = open_blob_stream(
            &board_ws,
            &sealed.blob_name,
            &key,
            b"tenant:acme",
            std::io::Cursor::new(&fetched_bytes),
            &mut decrypted,
        )
        .unwrap();
        assert_eq!(opened_meta, meta);
        assert_eq!(decrypted, plaintext);

        let marketing_addr = BlobAddress::new(marketing_storage_ws.clone(), blob_id);
        let marketing_dir = driver.workspace_dir(&marketing_storage_ws).unwrap();
        fs::copy(
            driver.blob_path(&board_addr).unwrap(),
            marketing_dir.join(marketing_addr.blob_id.as_str()),
        )
        .unwrap();

        let (transplanted_bytes, _) = driver
            .get_blob(&marketing_addr)
            .await
            .unwrap()
            .into_bytes()
            .await
            .unwrap();
        let mut out_marketing = Vec::new();
        let transplant_err = open_blob_stream(
            &marketing_ws,
            &sealed.blob_name,
            &key,
            b"tenant:acme",
            std::io::Cursor::new(&transplanted_bytes),
            &mut out_marketing,
        )
        .unwrap_err();
        assert_eq!(transplant_err, CryptoError::AuthenticationFailed);
        assert_eq!(out_marketing, Vec::<u8>::new());
    }

    #[tokio::test]
    async fn end_to_end_nextcloud_workspace_manifest_rejects_cross_workspace_transplant() {
        let tmp = tempdir().unwrap();
        let driver =
            NextcloudSyncBackend::new(NextcloudSyncConfig::from_nextcloud_root(tmp.path()))
                .unwrap();

        let board_ws = veil_crypto::WorkspaceId::random();
        let marketing_ws = veil_crypto::WorkspaceId::random();
        let board_storage_ws = veil_storage::WorkspaceId::new(board_ws.as_str()).unwrap();
        driver.mount_workspace(&board_storage_ws).await.unwrap();

        let key = PayloadKey::generate().unwrap();
        let doc_meta = DocumentMetadata::from_virtual_path(
            "/Board/2026/Acquisition_Term_Sheet.docx",
            "application/octet-stream",
            Some(54),
        )
        .unwrap();
        let mut ws_manifest = WorkspaceManifest::new(
            board_ws.clone(),
            "Board M&A Secret War Room",
            1,
            doc_meta.created_at,
            doc_meta.created_at,
        )
        .unwrap();
        ws_manifest
            .record_entry(
                "/Board/2026/Acquisition_Term_Sheet.docx",
                OpaqueBlobName::random(),
            )
            .unwrap();

        let sealed_manifest = EncryptedWorkspaceManifest::seal(
            &board_ws,
            &ws_manifest,
            CipherSuite::Aes256Gcm,
            &key,
            b"manifest:v1",
        )
        .unwrap();
        let manifest_addr = BlobAddress::new(
            board_storage_ws.clone(),
            BlobId::new(OpaqueBlobName::random().as_str()).unwrap(),
        );
        driver
            .put_blob_atomic(
                &manifest_addr,
                BlobStream::from_bytes(sealed_manifest.to_bytes().unwrap()),
                WriteCondition::if_not_exists(),
            )
            .await
            .unwrap();

        let board_dir = driver.workspace_dir(&board_storage_ws).unwrap();
        assert_dir_has_zero_plaintext(&board_dir, &["War Room", "Acquisition_Term_Sheet", ".docx"]);

        let (manifest_wire, _) = driver
            .get_blob(&manifest_addr)
            .await
            .unwrap()
            .into_bytes()
            .await
            .unwrap();
        let parsed = EncryptedWorkspaceManifest::from_bytes(&manifest_wire).unwrap();
        assert_eq!(
            parsed.open(&board_ws, &key, b"manifest:v1").unwrap(),
            ws_manifest
        );
        assert_eq!(
            parsed.open(&marketing_ws, &key, b"manifest:v1"),
            Err(CryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn device_key_algorithm_bridges_roster_kem_algorithm_and_story3_reexports() {
        for (domain_alg, expected_wire_id) in [
            (DeviceKeyAlgorithm::X25519, 1u8),
            (DeviceKeyAlgorithm::X25519MlKem768, 2u8),
        ] {
            let roster_alg: crate::crypto::RosterKemAlgorithm = domain_alg.into();
            assert_eq!(roster_alg, domain_alg.to_roster_kem_algorithm());
            assert_eq!(roster_alg.wire_id(), expected_wire_id);
            assert_eq!(roster_alg.as_str(), domain_alg.as_str());
            assert_eq!(
                roster_alg.is_post_quantum_hybrid(),
                domain_alg.is_post_quantum_hybrid()
            );
            assert_eq!(
                crate::dpop::device_self_pop_kem_alg_id(domain_alg),
                roster_alg.wire_id()
            );

            let roundtrip: DeviceKeyAlgorithm = roster_alg.into();
            assert_eq!(roundtrip, domain_alg);
            assert_eq!(
                DeviceKeyAlgorithm::from_roster_kem_algorithm(roster_alg),
                domain_alg
            );
        }

        // Verify downstream crates (e.g., veil-server) can resolve Story 3 primitives via veil_core::crypto::*.
        assert_eq!(crate::crypto::EnvelopeScope::IdentityRoot.id(), 3);
        assert_eq!(crate::crypto::SigningAlgorithm::Ed25519.wire_id(), 1);
        assert_eq!(crate::crypto::WkekWrapPosture::StrictPqHybrid.wire_id(), 2);
        assert_eq!(crate::crypto::WorkspaceAuthorityRole::Owner.wire_id(), 4);
        assert_eq!(crate::crypto::RosterDeviceStatus::Revoked.wire_id(), 2);
        assert_eq!(crate::crypto::RECOVERY_KEY_BECH32M_HRP, "veilrec");
    }

    #[test]
    fn edit_lease_ttl_constants_have_valid_bounds_and_root_reexports() {
        assert_eq!(MIN_EDIT_LEASE_TTL_SECS, 30);
        assert_eq!(DEFAULT_EDIT_LEASE_TTL_SECS, 120);
        assert_eq!(MAX_EDIT_LEASE_TTL_SECS, 300);
        const {
            assert!(MIN_EDIT_LEASE_TTL_SECS <= DEFAULT_EDIT_LEASE_TTL_SECS);
            assert!(DEFAULT_EDIT_LEASE_TTL_SECS <= MAX_EDIT_LEASE_TTL_SECS);
        }
        assert_eq!(crate::MIN_EDIT_LEASE_TTL_SECS, MIN_EDIT_LEASE_TTL_SECS);
        assert_eq!(
            crate::DEFAULT_EDIT_LEASE_TTL_SECS,
            DEFAULT_EDIT_LEASE_TTL_SECS
        );
        assert_eq!(crate::MAX_EDIT_LEASE_TTL_SECS, MAX_EDIT_LEASE_TTL_SECS);
    }
}
