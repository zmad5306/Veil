-- Phase 6 Story #114: Post-Quantum Hybrid KEM (X25519 + ML-KEM-768, NIST FIPS 203).
--
-- Additive, idempotent migration expanding `device_public_keys` and
-- `wrapped_key_envelopes` to support both legacy classical X25519 and Post-Quantum
-- Hybrid X25519 + ML-KEM-768 devices/envelopes with strict byte-length and
-- algorithm/column consistency CHECK constraints.
--
-- ZERO-KNOWLEDGE INVARIANT:
-- Stores strictly public encapsulation keys (`public_key_mlkem768`, 1,184 bytes)
-- and KEM ciphertexts (`kem_ciphertext`, 1,088 bytes) — never seeds, decapsulation
-- keys, shared secrets, or unwrapped symmetric keys.

ALTER TABLE device_public_keys
    ADD COLUMN IF NOT EXISTS public_key_mlkem768 BYTEA;

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS chk_device_public_keys_mlkem768_len;

ALTER TABLE device_public_keys
    ADD CONSTRAINT chk_device_public_keys_mlkem768_len
    CHECK (public_key_mlkem768 IS NULL OR octet_length(public_key_mlkem768) = 1184);

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS device_public_keys_algorithm_check;

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS chk_device_public_keys_algorithm;

ALTER TABLE device_public_keys
    ADD CONSTRAINT chk_device_public_keys_algorithm
    CHECK (algorithm IN ('x25519', 'x25519-mlkem768'));

ALTER TABLE device_public_keys
    DROP CONSTRAINT IF EXISTS chk_device_public_keys_algorithm_mlkem768_consistency;

ALTER TABLE device_public_keys
    ADD CONSTRAINT chk_device_public_keys_algorithm_mlkem768_consistency
    CHECK (
        (algorithm = 'x25519' AND public_key_mlkem768 IS NULL)
        OR (algorithm = 'x25519-mlkem768' AND public_key_mlkem768 IS NOT NULL)
    );

ALTER TABLE wrapped_key_envelopes
    ADD COLUMN IF NOT EXISTS kem_ciphertext BYTEA;

ALTER TABLE wrapped_key_envelopes
    DROP CONSTRAINT IF EXISTS chk_wrapped_key_envelopes_kem_ciphertext_len;

ALTER TABLE wrapped_key_envelopes
    ADD CONSTRAINT chk_wrapped_key_envelopes_kem_ciphertext_len
    CHECK (kem_ciphertext IS NULL OR octet_length(kem_ciphertext) = 1088);

ALTER TABLE wrapped_key_envelopes
    DROP CONSTRAINT IF EXISTS wrapped_key_envelopes_wrap_algorithm_check;

ALTER TABLE wrapped_key_envelopes
    DROP CONSTRAINT IF EXISTS chk_wrapped_key_envelopes_wrap_algorithm;

ALTER TABLE wrapped_key_envelopes
    ADD CONSTRAINT chk_wrapped_key_envelopes_wrap_algorithm
    CHECK (
        wrap_algorithm IN (
            'x25519-hkdf-sha256-aes-256-gcm',
            'x25519-hkdf-sha256-chacha20-poly1305',
            'x25519-mlkem768-hkdf-sha256-aes-256-gcm',
            'x25519-mlkem768-hkdf-sha256-chacha20-poly1305'
        )
    );

ALTER TABLE wrapped_key_envelopes
    DROP CONSTRAINT IF EXISTS chk_wrapped_key_envelopes_kem_ciphertext_consistency;

ALTER TABLE wrapped_key_envelopes
    ADD CONSTRAINT chk_wrapped_key_envelopes_kem_ciphertext_consistency
    CHECK (
        (
            wrap_algorithm IN (
                'x25519-hkdf-sha256-aes-256-gcm',
                'x25519-hkdf-sha256-chacha20-poly1305'
            )
            AND kem_ciphertext IS NULL
        )
        OR (
            wrap_algorithm IN (
                'x25519-mlkem768-hkdf-sha256-aes-256-gcm',
                'x25519-mlkem768-hkdf-sha256-chacha20-poly1305'
            )
            AND kem_ciphertext IS NOT NULL
        )
    );
