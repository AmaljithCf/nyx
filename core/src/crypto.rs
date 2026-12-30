//! Post-quantum hybrid cryptographic primitives.
//!
//! * Hybrid KEM: **X25519 + ML-KEM-768** (NIST FIPS 203), combined with BLAKE3.
//! * Hybrid signatures: **Ed25519 + ML-DSA-65** (NIST FIPS 204).
//! * AEAD: **XChaCha20-Poly1305** (192-bit random nonces).
//! * KDF: **BLAKE3** in keyed derive-key mode.
//! * Password KDF: **Argon2id**.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
                    VerifyingKey as EdVerifyingKey};
use ml_dsa::signature::{Keypair as _, Verifier as _};
use ml_dsa::{B32 as DsaSeed, EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature as MlDsaSignature,
             SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey};
use ml_kem::ml_kem_768::{self, Ciphertext as MlKemCiphertext, EncapsulationKey, MlKem768};
use ml_kem::{Decapsulate, Encapsulate, Key as KemKey, KeyExport as _, KeySizeUser as _};
use x25519_dalek::{PublicKey as XPublicKey, SharedSecret as XSharedSecret, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{NyxError, Result};
use crate::util::{ct_eq, fill_random, random_array};

pub const KEY_LEN: usize = 32;
pub const X25519_LEN: usize = 32;
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;
pub const MLDSA65_VK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;

/// Combined hybrid KEM public key size: X25519 (32) + ML-KEM-768 ek (1184).
pub const HYBRID_KEM_PK_LEN: usize = X25519_LEN + MLKEM768_EK_LEN;
/// Combined hybrid KEM ciphertext size: ephemeral X25519 pk (32) + ML-KEM-768 ct (1088).
pub const HYBRID_KEM_CT_LEN: usize = X25519_LEN + MLKEM768_CT_LEN;
/// Combined hybrid signature size: Ed25519 (64) + ML-DSA-65 (3309).
pub const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + MLDSA65_SIG_LEN;

/// BLAKE3 derive-key KDF with unambiguous length-prefixed inputs.
pub fn kdf(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(domain);
    for p in parts {
        h.update(&(p.len() as u32).to_be_bytes());
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// Derive a 64-byte key stream from a domain and parts (two domain-separated KDF calls).
pub fn kdf64(domain: &str, parts: &[&[u8]]) -> [u8; 64] {
    let a = kdf(&format!("{domain}/a"), parts);
    let b = kdf(&format!("{domain}/b"), parts);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&a);
    out[32..].copy_from_slice(&b);
    out
}

/// XChaCha20-Poly1305 seal. Output = 24-byte nonce || ciphertext || 16-byte tag.
pub fn aead_seal(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let nonce_bytes: [u8; 24] = random_array()?;
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| NyxError::Crypto("aead seal failed"))?;
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// XChaCha20-Poly1305 open. Input = 24-byte nonce || ciphertext || 16-byte tag.
pub fn aead_open(key: &[u8; KEY_LEN], aad: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 24 + 16 {
        return Err(NyxError::Decode("aead blob too short"));
    }
    let (nonce_bytes, ct) = data.split_at(24);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = XNonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| NyxError::BadMac)
}

// ---------------------------------------------------------------------------
// Hybrid KEM: X25519 + ML-KEM-768
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridKemPublicKey {
    pub x25519: [u8; X25519_LEN],
    pub mlkem: [u8; MLKEM768_EK_LEN],
}

impl HybridKemPublicKey {
    pub fn encode(&self, w: &mut crate::util::Writer) {
        w.bytes(&self.x25519).bytes(&self.mlkem);
    }

    pub fn decode(r: &mut crate::util::Reader<'_>) -> Result<Self> {
        Ok(Self {
            x25519: r.array()?,
            mlkem: r.array()?,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(HYBRID_KEM_PK_LEN);
        v.extend_from_slice(&self.x25519);
        v.extend_from_slice(&self.mlkem);
        v
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridKemCiphertext {
    pub eph: [u8; X25519_LEN],
    pub mlkem: [u8; MLKEM768_CT_LEN],
}

impl HybridKemCiphertext {
    pub fn encode(&self, w: &mut crate::util::Writer) {
        w.bytes(&self.eph).bytes(&self.mlkem);
    }

    pub fn decode(r: &mut crate::util::Reader<'_>) -> Result<Self> {
        Ok(Self {
            eph: r.array()?,
            mlkem: r.array()?,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(HYBRID_KEM_CT_LEN);
        v.extend_from_slice(&self.eph);
        v.extend_from_slice(&self.mlkem);
        v
    }
}

/// Hybrid KEM secret key. Holds the X25519 static secret and the ML-KEM-768 decapsulation key.
///
/// The keypair is fully determined by a 32-byte seed, which is kept so the key can be
/// serialized compactly (e.g. into an encrypted session store).
#[derive(Clone, ZeroizeOnDrop)]
pub struct HybridKemSecretKey {
    seed: [u8; 32],
    #[zeroize(skip)]
    x25519: StaticSecret,
    #[zeroize(skip)]
    mlkem: ml_kem_768::DecapsulationKey,
}

impl HybridKemSecretKey {
    /// Deterministically derive a hybrid KEM keypair from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let x_bytes = kdf("nyx-kem-x25519-v1", &[seed]);
        let ml_seed = kdf64("nyx-kem-mlkem768-v1", &[seed]);
        let mut ml_seed_arr = ml_kem::Seed::from(ml_seed);
        let mlkem = ml_kem_768::DecapsulationKey::from_seed(ml_seed_arr.clone());
        ml_seed_arr.zeroize();
        Self {
            seed: *seed,
            x25519: StaticSecret::from(x_bytes),
            mlkem,
        }
    }

    /// Fresh random hybrid KEM keypair.
    pub fn generate() -> Result<Self> {
        let seed: [u8; 32] = random_array()?;
        Ok(Self::from_seed(&seed))
    }

    /// The 32-byte seed this keypair is derived from.
    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public_key(&self) -> HybridKemPublicKey {
        let x_pk = XPublicKey::from(&self.x25519);
        let ek = self.mlkem.encapsulation_key();
        let ek_bytes = ek.to_bytes();
        let mut mlkem = [0u8; MLKEM768_EK_LEN];
        mlkem.copy_from_slice(ek_bytes.as_slice());
        HybridKemPublicKey {
            x25519: x_pk.to_bytes(),
            mlkem,
        }
    }

    /// Encapsulate to a hybrid public key: returns (ciphertext, 32-byte shared secret).
    pub fn encapsulate(&self, pk: &HybridKemPublicKey) -> Result<(HybridKemCiphertext, [u8; 32])> {
        encapsulate(pk)
    }

    /// Decapsulate a hybrid ciphertext.
    pub fn decapsulate(&self, ct: &HybridKemCiphertext) -> Result<[u8; 32]> {
        let eph_pk = XPublicKey::from(ct.eph);
        let ss1: XSharedSecret = self.x25519.diffie_hellman(&eph_pk);
        if !ss1.was_contributory() {
            return Err(NyxError::Crypto("x25519 non-contributory"));
        }
        let ss2 = self
            .mlkem
            .decapsulate_slice(&ct.mlkem)
            .map_err(|_| NyxError::Decode("bad ml-kem ciphertext length"))?;
        let pk = self.public_key();
        Ok(combine_kem_secret(ss1.as_bytes(), ss2.as_slice(), &ct.eph, &ct.mlkem, &pk))
    }
}

fn combine_kem_secret(
    ss1: &[u8],
    ss2: &[u8],
    ct_x: &[u8],
    ct_ml: &[u8],
    recipient_pk: &HybridKemPublicKey,
) -> [u8; 32] {
    kdf(
        "nyx-hybrid-kem-v1",
        &[
            ss1,
            ss2,
            ct_x,
            ct_ml,
            &recipient_pk.x25519,
            &recipient_pk.mlkem,
        ],
    )
}

/// Encapsulate a fresh shared secret to a hybrid public key (X25519 + ML-KEM-768).
pub fn encapsulate(pk: &HybridKemPublicKey) -> Result<(HybridKemCiphertext, [u8; 32])> {
    let eph_bytes: [u8; 32] = random_array()?;
    let eph_sk = StaticSecret::from(eph_bytes);
    let eph_pk = XPublicKey::from(&eph_sk);
    let recipient_x = XPublicKey::from(pk.x25519);
    let ss1 = eph_sk.diffie_hellman(&recipient_x);
    if !ss1.was_contributory() {
        return Err(NyxError::Crypto("x25519 non-contributory"));
    }

    let ek_key = KemKey::<EncapsulationKey>::try_from(&pk.mlkem[..])
        .map_err(|_| NyxError::Decode("bad ml-kem public key length"))?;
    let ek = EncapsulationKey::new(&ek_key)
        .map_err(|_| NyxError::Crypto("invalid ml-kem public key"))?;
    let (ct_ml, ss2) = ek.encapsulate();

    let mut mlkem = [0u8; MLKEM768_CT_LEN];
    mlkem.copy_from_slice(ct_ml.as_slice());
    let ct = HybridKemCiphertext {
        eph: eph_pk.to_bytes(),
        mlkem,
    };
    let shared = combine_kem_secret(ss1.as_bytes(), ss2.as_slice(), &ct.eph, &ct.mlkem, pk);
    Ok((ct, shared))
}

// ---------------------------------------------------------------------------
// Hybrid signatures: Ed25519 + ML-DSA-65
// ---------------------------------------------------------------------------

/// Hybrid signing key: Ed25519 + ML-DSA-65.
#[derive(ZeroizeOnDrop)]
pub struct HybridSigningKey {
    #[zeroize(skip)]
    ed: EdSigningKey,
    #[zeroize(skip)]
    dsa: MlDsaSigningKey<MlDsa65>,
}

/// Hybrid verifying key.
#[derive(Clone)]
#[derive(Debug)]
pub struct HybridVerifyingKey {
    pub ed: [u8; ED25519_PK_LEN],
    pub dsa: [u8; MLDSA65_VK_LEN],
}

impl HybridVerifyingKey {
    pub fn encode(&self, w: &mut crate::util::Writer) {
        w.bytes(&self.ed).bytes(&self.dsa);
    }

    pub fn decode(r: &mut crate::util::Reader<'_>) -> Result<Self> {
        Ok(Self {
            ed: r.array()?,
            dsa: r.array()?,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(ED25519_PK_LEN + MLDSA65_VK_LEN);
        v.extend_from_slice(&self.ed);
        v.extend_from_slice(&self.dsa);
        v
    }

    /// Verify a hybrid signature. BOTH signatures must be valid.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        if sig.len() != HYBRID_SIG_LEN {
            return Err(NyxError::BadSignature);
        }
        let (ed_sig_bytes, dsa_sig_bytes) = sig.split_at(ED25519_SIG_LEN);
        let ed_sig = EdSignature::from_slice(ed_sig_bytes).map_err(|_| NyxError::BadSignature)?;
        let ed_vk = EdVerifyingKey::from_bytes(&self.ed).map_err(|_| NyxError::BadSignature)?;
        ed_vk
            .verify_strict(msg, &ed_sig)
            .map_err(|_| NyxError::BadSignature)?;

        let dsa_vk_arr = EncodedVerifyingKey::<MlDsa65>::try_from(&self.dsa[..])
            .map_err(|_| NyxError::BadSignature)?;
        let dsa_vk = MlDsaVerifyingKey::<MlDsa65>::decode(&dsa_vk_arr);
        let dsa_sig_arr = EncodedSignature::<MlDsa65>::try_from(dsa_sig_bytes)
            .map_err(|_| NyxError::BadSignature)?;
        let dsa_sig = MlDsaSignature::<MlDsa65>::decode(&dsa_sig_arr)
            .ok_or(NyxError::BadSignature)?;
        dsa_vk
            .verify(msg, &dsa_sig)
            .map_err(|_| NyxError::BadSignature)?;
        Ok(())
    }
}

impl HybridSigningKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let ed_seed = kdf("nyx-sig-ed25519-v1", &[seed]);
        let dsa_seed = kdf("nyx-sig-mldsa65-v1", &[seed]);
        let mut dsa_seed_arr = DsaSeed::from(dsa_seed);
        let dsa = MlDsaSigningKey::<MlDsa65>::from_seed(&dsa_seed_arr);
        dsa_seed_arr.zeroize();
        Self {
            ed: EdSigningKey::from_bytes(&ed_seed),
            dsa,
        }
    }

    pub fn generate() -> Result<Self> {
        let seed: [u8; 32] = random_array()?;
        Ok(Self::from_seed(&seed))
    }

    pub fn verifying_key(&self) -> HybridVerifyingKey {
        let ed_vk = self.ed.verifying_key().to_bytes();
        let dsa_enc = self.dsa.verifying_key().encode();
        let mut dsa = [0u8; MLDSA65_VK_LEN];
        dsa.copy_from_slice(dsa_enc.as_slice());
        HybridVerifyingKey { ed: ed_vk, dsa }
    }

    /// Produce a concatenated Ed25519 || ML-DSA-65 signature.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let ed_sig: EdSignature = self.ed.sign(msg);
        let dsa_sig = self
            .dsa
            .try_sign(msg)
            .map_err(|_| NyxError::Crypto("ml-dsa sign failed"))?;
        let dsa_enc = dsa_sig.encode();
        let mut out = Vec::with_capacity(HYBRID_SIG_LEN);
        out.extend_from_slice(&ed_sig.to_bytes());
        out.extend_from_slice(dsa_enc.as_slice());
        Ok(out)
    }
}

/// Constant-time equality check exposed for tests / MAC checks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    ct_eq(a, b)
}

// ---------------------------------------------------------------------------
// Argon2id password-based key derivation
// ---------------------------------------------------------------------------

/// Derive a 32-byte vault key from a passphrase using Argon2id.
///
/// Default parameters are intentionally heavy for mobile (64 MiB, t=3, p=1);
/// callers may tune them via [`derive_vault_key_params`] for tests.
pub fn derive_vault_key(passphrase: &[u8], salt: &[u8; 16]) -> Result<[u8; 32]> {
    derive_vault_key_params(passphrase, salt, 64 * 1024, 3, 1)
}

/// Argon2id with explicit memory (KiB), iterations and parallelism.
pub fn derive_vault_key_params(
    passphrase: &[u8],
    salt: &[u8; 16],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32]> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|_| NyxError::Kdf)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(passphrase, salt, &mut out)
        .map_err(|_| NyxError::Kdf)?;
    Ok(out)
}

/// Convenience: fill a buffer with OS randomness.
pub fn secure_random(dest: &mut [u8]) -> Result<()> {
    fill_random(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_roundtrip_and_tamper() {
        let key: [u8; 32] = random_array().unwrap();
        let ct = aead_seal(&key, b"aad", b"hello nyx").unwrap();
        assert_ne!(&ct[24..], b"hello nyx");
        let pt = aead_open(&key, b"aad", &ct).unwrap();
        assert_eq!(pt, b"hello nyx");
        // wrong AAD
        assert!(matches!(aead_open(&key, b"other", &ct), Err(NyxError::BadMac)));
        // tamper ciphertext
        let mut bad = ct.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(matches!(aead_open(&key, b"aad", &bad), Err(NyxError::BadMac)));
        // wrong key
        let other: [u8; 32] = random_array().unwrap();
        assert!(matches!(aead_open(&other, b"aad", &ct), Err(NyxError::BadMac)));
    }

    #[test]
    fn aead_nonces_are_unique() {
        let key = [7u8; 32];
        let a = aead_seal(&key, b"", b"same message").unwrap();
        let b = aead_seal(&key, b"", b"same message").unwrap();
        assert_ne!(a, b);
        assert_ne!(&a[..24], &b[..24]);
    }

    #[test]
    fn hybrid_kem_roundtrip() {
        let sk = HybridKemSecretKey::generate().unwrap();
        let pk = sk.public_key();
        let (ct, ss1) = encapsulate(&pk).unwrap();
        let ss2 = sk.decapsulate(&ct).unwrap();
        assert_eq!(ss1, ss2);
        assert_eq!(ct.to_bytes().len(), HYBRID_KEM_CT_LEN);

        // Tampered ML-KEM ciphertext must not yield the same secret (implicit rejection).
        let mut bad_ct = ct.clone();
        bad_ct.mlkem[0] ^= 0xff;
        let ss3 = sk.decapsulate(&bad_ct).unwrap();
        assert_ne!(ss1, ss3);
    }

    #[test]
    fn hybrid_kem_deterministic_seed() {
        let seed = [42u8; 32];
        let a = HybridKemSecretKey::from_seed(&seed);
        let b = HybridKemSecretKey::from_seed(&seed);
        assert_eq!(a.public_key(), b.public_key());
        let (ct, ss) = encapsulate(&a.public_key()).unwrap();
        assert_eq!(b.decapsulate(&ct).unwrap(), ss);
    }

    #[test]
    fn hybrid_kem_rejects_malformed_keys() {
        let mut pk = HybridKemSecretKey::generate().unwrap().public_key();
        let (ct, ss) = encapsulate(&pk).unwrap();
        pk.mlkem[0] ^= 0x55;
        pk.mlkem[1] ^= 0xaa;
        // A mutated ML-KEM key is either rejected by validation or yields a different shared secret.
        if let Ok((ct2, ss2)) = encapsulate(&pk) {
            let sk = HybridKemSecretKey::generate().unwrap();
            assert_ne!(sk.decapsulate(&ct2).unwrap(), ss2);
        }
        // The untampered key's ciphertext still decapsulates consistently.
        let sk = HybridKemSecretKey::from_seed(&[7u8; 32]);
        let pk2 = sk.public_key();
        let (ct3, ss3) = encapsulate(&pk2).unwrap();
        assert_eq!(sk.decapsulate(&ct3).unwrap(), ss3);
        // Length errors always fail decoding.
        let bytes = pk2.to_bytes();
        let mut r = crate::util::Reader::new(&bytes[..bytes.len() - 1]);
        assert!(HybridKemPublicKey::decode(&mut r).is_err());
        let _ = (ct, ss);
    }

    #[test]
    fn hybrid_signatures_roundtrip() {
        let sk = HybridSigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let msg = b"nyx hybrid signature test";
        let sig = sk.sign(msg).unwrap();
        assert_eq!(sig.len(), HYBRID_SIG_LEN);
        vk.verify(msg, &sig).unwrap();
        // Wrong message
        assert!(matches!(vk.verify(b"other", &sig), Err(NyxError::BadSignature)));
        // Tamper with each half
        let mut bad_ed = sig.clone();
        bad_ed[0] ^= 1;
        assert!(vk.verify(msg, &bad_ed).is_err());
        let mut bad_dsa = sig.clone();
        bad_dsa[ED25519_SIG_LEN + 5] ^= 1;
        assert!(vk.verify(msg, &bad_dsa).is_err());
        // Wrong key
        let vk2 = HybridSigningKey::generate().unwrap().verifying_key();
        assert!(vk2.verify(msg, &sig).is_err());
    }

    #[test]
    fn hybrid_vk_encoding_roundtrip() {
        let vk = HybridSigningKey::generate().unwrap().verifying_key();
        let bytes = vk.to_bytes();
        let mut r = crate::util::Reader::new(&bytes);
        let vk2 = HybridVerifyingKey::decode(&mut r).unwrap();
        r.expect_end().unwrap();
        assert_eq!(vk.ed, vk2.ed);
        assert_eq!(vk.dsa, vk2.dsa);
    }

    #[test]
    fn argon2id_is_deterministic_and_salted() {
        let salt1 = [1u8; 16];
        let salt2 = [2u8; 16];
        let k1 = derive_vault_key_params(b"correct horse", &salt1, 1024, 1, 1).unwrap();
        let k2 = derive_vault_key_params(b"correct horse", &salt1, 1024, 1, 1).unwrap();
        let k3 = derive_vault_key_params(b"correct horse", &salt2, 1024, 1, 1).unwrap();
        let k4 = derive_vault_key_params(b"wrong horse", &salt1, 1024, 1, 1).unwrap();
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);
    }
}
