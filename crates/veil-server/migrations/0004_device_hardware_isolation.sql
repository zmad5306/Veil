-- Phase 3 Story #50 (shared ABAC prerequisite for #54 Windows VBS & #57 Apple Secure Enclave):
-- Add server-controlled hardware isolation posture attribute to registered device keys.
--
-- ZERO-KNOWLEDGE INVARIANT:
-- Stores strictly the attested hardware isolation posture tier; never stores raw keys,
-- plaintext filenames, or document payloads.

ALTER TABLE device_public_keys
    ADD COLUMN IF NOT EXISTS hardware_isolation_posture TEXT NOT NULL DEFAULT 'software_only'
    CHECK (
        hardware_isolation_posture IN (
            'software_only',
            'windows_vbs_enclave',
            'apple_secure_enclave',
            'linux_kernel_hardened'
        )
    );
