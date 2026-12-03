//! Zero-knowledge domain identifiers and opaque wrapped-key descriptors shared
//! across Veil client and server crates.

use core::fmt;

use veil_crypto::CipherSuite;
use veil_storage::BlobId;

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

/// Server-storable metadata for a client-wrapped document key envelope.
///
/// Contains strictly opaque identifiers, algorithm/version metadata, and wrapped
/// ciphertext — never plaintext filenames, document content, or raw symmetric keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKeyEnvelopeDescriptor {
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn wrapped_envelope_descriptor_links_opaque_ids() {
        let desc = WrappedKeyEnvelopeDescriptor {
            resource_id: ResourceId::new("res_001").unwrap(),
            blob_id: BlobId::new("blob_001").unwrap(),
            recipient_device_id: DeviceId::new("dev_laptop_01").unwrap(),
            cipher_suite: CipherSuite::Aes256Gcm,
            key_version: 1,
        };
        assert_eq!(desc.key_version, 1);
        assert_eq!(desc.cipher_suite, CipherSuite::Aes256Gcm);
    }
}
