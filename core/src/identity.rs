//! Long-term identity and signed contact cards ("invite codes").
//!
//! An identity is a single 32-byte seed from which all keys are derived:
//! * Ed25519 + ML-DSA-65 signing keys (hybrid signatures)
//! * X25519 + ML-KEM-768 long-term KEM key (hybrid encryption)
//! * deterministic "prekey" KEM key (used to bootstrap the first ratchet chain)
//! * iroh endpoint key seed
//!
//! A [`ContactCard`] is self-signed and exchanged out-of-band as a `nyx1.` invite string.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{
    self, HybridKemPublicKey, HybridKemSecretKey, HybridSigningKey, HybridVerifyingKey,
};
use crate::error::{NyxError, Result};
use crate::util::{hex_encode, random_array, Reader, Writer};

/// Length of a Nyx peer identifier in bytes (128-bit BLAKE3 fingerprint).
pub const PEER_ID_LEN: usize = 16;
pub const CARD_VERSION: u8 = 1;
pub const INVITE_PREFIX: &str = "nyx1.";
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_ADDR_LEN: usize = 128;

const CARD_SIG_DOMAIN: &str = "nyx-contact-card-v1";
const CARD_MAGIC: &[u8; 4] = b"NYXC";

/// 16-byte peer identifier, rendered as 32 lowercase hex characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub [u8; PEER_ID_LEN]);

impl PeerId {
    pub fn from_bytes(b: [u8; PEER_ID_LEN]) -> Self {
        Self(b)
    }

    pub fn from_slice(b: &[u8]) -> Result<Self> {
        if b.len() != PEER_ID_LEN {
            return Err(NyxError::Decode("peer id must be 16 bytes"));
        }
        let mut out = [0u8; PEER_ID_LEN];
        out.copy_from_slice(b);
        Ok(Self(out))
    }

    pub fn as_bytes(&self) -> &[u8; PEER_ID_LEN] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        hex_encode(&self.0)
    }

    /// Short 8-hex-character display form.
    pub fn short(self) -> String {
        self.to_hex()[..8].to_string()
    }

    pub fn parse_hex(s: &str) -> Result<Self> {
        let v = crate::util::hex_decode(s)?;
        Self::from_slice(&v)
    }
}

impl core::fmt::Display for PeerId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Derive the 128-bit peer id from the identity public keys.
pub fn peer_id_from(signing: &HybridVerifyingKey, kem: &HybridKemPublicKey) -> PeerId {
    let pk_bytes = kem.to_bytes();
    let vk_bytes = signing.to_bytes();
    let hash = crypto::kdf("nyx-peer-id-v1", &[&vk_bytes, &pk_bytes]);
    let mut id = [0u8; PEER_ID_LEN];
    id.copy_from_slice(&hash[..PEER_ID_LEN]);
    PeerId(id)
}

/// A Nyx identity: 32-byte seed + derived long-term keys.
#[derive(ZeroizeOnDrop)]
pub struct Identity {
    seed: [u8; 32],
    #[zeroize(skip)]
    signing: HybridSigningKey,
    #[zeroize(skip)]
    kem: HybridKemSecretKey,
    #[zeroize(skip)]
    peer_id: PeerId,
}

impl Identity {
    /// Create a fresh random identity.
    pub fn generate() -> Result<Self> {
        let seed: [u8; 32] = random_array()?;
        Ok(Self::from_seed(seed))
    }

    /// Restore an identity from its 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing = HybridSigningKey::from_seed(&seed);
        let kem = HybridKemSecretKey::from_seed(&seed);
        let verifying = signing.verifying_key();
        let peer_id = peer_id_from(&verifying, &kem.public_key());
        Self {
            seed,
            signing,
            kem,
            peer_id,
        }
    }

    /// The 32-byte identity seed (handle with care; zeroize after use).
    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub fn signing_key(&self) -> &HybridSigningKey {
        &self.signing
    }

    pub fn verifying_key(&self) -> HybridVerifyingKey {
        self.signing.verifying_key()
    }

    pub fn kem_secret(&self) -> &HybridKemSecretKey {
        &self.kem
    }

    pub fn kem_public(&self) -> HybridKemPublicKey {
        self.kem.public_key()
    }

    /// Deterministic initial ratchet prekey secret (derived from the identity seed).
    pub fn prekey_secret(&self) -> HybridKemSecretKey {
        let s = crypto::kdf("nyx-prekey-v1", &[&self.seed]);
        HybridKemSecretKey::from_seed(&s)
    }

    /// Deterministic initial ratchet prekey public key.
    pub fn prekey_public(&self) -> HybridKemPublicKey {
        self.prekey_secret().public_key()
    }

    /// Deterministic iroh endpoint secret key seed (32 bytes).
    pub fn iroh_secret_seed(&self) -> [u8; 32] {
        crypto::kdf("nyx-iroh-node-v1", &[&self.seed])
    }

    /// Deterministic iroh endpoint id (Ed25519 public key of the iroh secret key).
    pub fn iroh_id(&self) -> [u8; 32] {
        // ed25519 public key from the 32-byte seed via ed25519-dalek.
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(&self.iroh_secret_seed());
        sk.verifying_key().to_bytes()
    }

    /// Build a self-signed contact card (invite) with the given display name and optional
    /// reachability hints (iroh home relay URL, onion address).
    pub fn contact_card(
        &self,
        name: &str,
        iroh_relay: Option<&str>,
        onion: Option<&str>,
        created_at: u64,
    ) -> Result<ContactCard> {
        let name = sanitize_name(name)?;
        let relay = iroh_relay.map(sanitize_addr).transpose()?;
        let onion = onion.map(sanitize_addr).transpose()?;
        let mut card = ContactCard {
            version: CARD_VERSION,
            peer_id: self.peer_id,
            name,
            signing_key: self.verifying_key(),
            kem_key: self.kem_public(),
            prekey: self.prekey_public(),
            iroh_id: self.iroh_id(),
            iroh_relay: relay,
            onion,
            created_at,
            signature: Vec::new(),
        };
        let body = card.encode_body();
        let mut msg = Vec::with_capacity(CARD_SIG_DOMAIN.len() + body.len());
        msg.extend_from_slice(CARD_SIG_DOMAIN.as_bytes());
        msg.extend_from_slice(&body);
        card.signature = self.signing.sign(&msg)?;
        Ok(card)
    }
}

fn sanitize_name(name: &str) -> Result<String> {
    let trimmed: String = name.trim().chars().take(MAX_NAME_LEN).collect();
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(NyxError::InvalidInput("name contains control characters".into()));
    }
    Ok(if trimmed.is_empty() {
        "anonymous".to_string()
    } else {
        trimmed
    })
}

fn sanitize_addr(addr: &str) -> Result<String> {
    let a = addr.trim();
    if a.is_empty() || a.len() > MAX_ADDR_LEN {
        return Err(NyxError::InvalidInput("bad address".into()));
    }
    if a.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(NyxError::InvalidInput("address contains whitespace".into()));
    }
    Ok(a.to_string())
}

/// A self-signed contact card / invite.
#[derive(Clone, Debug)]
pub struct ContactCard {
    pub version: u8,
    pub peer_id: PeerId,
    pub name: String,
    /// Hybrid signing public key (Ed25519 + ML-DSA-65).
    pub signing_key: HybridVerifyingKey,
    /// Long-term hybrid KEM public key (X25519 + ML-KEM-768).
    pub kem_key: HybridKemPublicKey,
    /// Deterministic initial ratchet prekey (X25519 + ML-KEM-768).
    pub prekey: HybridKemPublicKey,
    /// iroh endpoint id (Ed25519 public key).
    pub iroh_id: [u8; 32],
    /// Optional iroh home relay URL hint.
    pub iroh_relay: Option<String>,
    /// Optional Tor v3 onion address (with or without `:port`).
    pub onion: Option<String>,
    /// Unix timestamp (seconds) of card creation.
    pub created_at: u64,
    /// Hybrid signature over the canonical body.
    pub signature: Vec<u8>,
}

impl ContactCard {
    fn encode_body(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(4096);
        w.bytes(CARD_MAGIC).u8(self.version).bytes(&self.peer_id.0);
        // short_bytes cannot fail for sanitized names.
        let _ = w.short_bytes(self.name.as_bytes());
        self.signing_key.encode(&mut w);
        self.kem_key.encode(&mut w);
        self.prekey.encode(&mut w);
        w.bytes(&self.iroh_id);
        let mut flags = 0u8;
        if self.iroh_relay.is_some() {
            flags |= 1;
        }
        if self.onion.is_some() {
            flags |= 2;
        }
        w.u8(flags);
        if let Some(r) = &self.iroh_relay {
            let _ = w.short_bytes(r.as_bytes());
        }
        if let Some(o) = &self.onion {
            let _ = w.short_bytes(o.as_bytes());
        }
        w.u64(self.created_at);
        w.finish()
    }

    fn decode_body(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let magic = r.bytes(4)?;
        if magic != CARD_MAGIC {
            return Err(NyxError::Decode("bad card magic"));
        }
        let version = r.u8()?;
        if version != CARD_VERSION {
            return Err(NyxError::Decode("unsupported card version"));
        }
        let peer_id = PeerId(r.array()?);
        let name = String::from_utf8(r.short_bytes()?.to_vec())
            .map_err(|_| NyxError::Decode("card name is not UTF-8"))?;
        let signing_key = HybridVerifyingKey::decode(&mut r)?;
        let kem_key = HybridKemPublicKey::decode(&mut r)?;
        let prekey = HybridKemPublicKey::decode(&mut r)?;
        let iroh_id = r.array()?;
        let flags = r.u8()?;
        if flags & !3 != 0 {
            return Err(NyxError::Decode("unknown card flags"));
        }
        let iroh_relay = if flags & 1 != 0 {
            Some(
                String::from_utf8(r.short_bytes()?.to_vec())
                    .map_err(|_| NyxError::Decode("relay is not UTF-8"))?,
            )
        } else {
            None
        };
        let onion = if flags & 2 != 0 {
            Some(
                String::from_utf8(r.short_bytes()?.to_vec())
                    .map_err(|_| NyxError::Decode("onion is not UTF-8"))?,
            )
        } else {
            None
        };
        let created_at = r.u64()?;
        r.expect_end()?;
        Ok(Self {
            version,
            peer_id,
            name,
            signing_key,
            kem_key,
            prekey,
            iroh_id,
            iroh_relay,
            onion,
            created_at,
            signature: Vec::new(),
        })
    }

    /// Serialize the card (body || signature) into a shareable `nyx1.` invite string.
    pub fn to_invite_string(&self) -> String {
        let mut body = self.encode_body();
        body.extend_from_slice(&self.signature);
        format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(body))
    }

    /// Parse and fully verify an invite string.
    pub fn from_invite_string(s: &str) -> Result<Self> {
        let s = s.trim();
        let b64 = s
            .strip_prefix(INVITE_PREFIX)
            .ok_or(NyxError::Decode("missing nyx1. invite prefix"))?;
        let raw = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| NyxError::Decode("invalid base64 in invite"))?;
        // Signature is the last HYBRID_SIG_LEN bytes.
        if raw.len() <= crypto::HYBRID_SIG_LEN {
            return Err(NyxError::Decode("invite too short"));
        }
        let split = raw.len() - crypto::HYBRID_SIG_LEN;
        let (body, sig) = raw.split_at(split);
        let mut card = Self::decode_body(body)?;
        card.signature = sig.to_vec();
        card.verify()?;
        Ok(card)
    }

    /// Verify the self-signature and internal consistency (peer_id matches keys).
    pub fn verify(&self) -> Result<()> {
        let expected = peer_id_from(&self.signing_key, &self.kem_key);
        if expected != self.peer_id {
            return Err(NyxError::BadSignature);
        }
        if self.version != CARD_VERSION {
            return Err(NyxError::Decode("unsupported card version"));
        }
        let body = self.encode_body();
        let mut msg = Vec::with_capacity(CARD_SIG_DOMAIN.len() + body.len());
        msg.extend_from_slice(CARD_SIG_DOMAIN.as_bytes());
        msg.extend_from_slice(&body);
        self.signing_key.verify(&msg, &self.signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_deterministic() {
        let seed = [9u8; 32];
        let a = Identity::from_seed(seed);
        let b = Identity::from_seed(seed);
        assert_eq!(a.peer_id(), b.peer_id());
        assert_eq!(a.iroh_id(), b.iroh_id());
        assert_eq!(a.prekey_public(), b.prekey_public());
    }

    #[test]
    fn card_invite_roundtrip_and_verify() {
        let id = Identity::generate().unwrap();
        let card = id
            .contact_card("alice", Some("https://relay.example./"), Some("abcdef.onion"), 1700000000)
            .unwrap();
        assert_eq!(card.peer_id, id.peer_id());
        card.verify().unwrap();

        let invite = card.to_invite_string();
        assert!(invite.starts_with("nyx1."));
        let parsed = ContactCard::from_invite_string(&invite).unwrap();
        assert_eq!(parsed.peer_id, card.peer_id);
        assert_eq!(parsed.name, "alice");
        assert_eq!(parsed.iroh_id, id.iroh_id());
        assert_eq!(parsed.iroh_relay.as_deref(), Some("https://relay.example./"));
        assert_eq!(parsed.onion.as_deref(), Some("abcdef.onion"));
        assert_eq!(parsed.created_at, 1700000000);
    }

    #[test]
    fn tampered_invite_is_rejected() {
        let id = Identity::generate().unwrap();
        let card = id.contact_card("bob", None, None, 1).unwrap();
        let invite = card.to_invite_string();
        // Flip one character of the base64 payload.
        let mut chars: Vec<char> = invite.chars().collect();
        let idx = chars.len() - 10;
        chars[idx] = if chars[idx] == 'A' { 'B' } else { 'A' };
        let bad: String = chars.into_iter().collect();
        assert!(ContactCard::from_invite_string(&bad).is_err());
    }

    #[test]
    fn peer_id_binds_both_keys() {
        let a = Identity::generate().unwrap();
        let b = Identity::generate().unwrap();
        assert_ne!(a.peer_id(), b.peer_id());
        assert_ne!(a.kem_public(), b.kem_public());
        // Swapping kem key in a card invalidates peer id.
        let mut card = a.contact_card("a", None, None, 0).unwrap();
        card.kem_key = b.kem_public();
        assert!(card.verify().is_err());
    }

    #[test]
    fn invite_bad_prefix_rejected() {
        assert!(ContactCard::from_invite_string("nyx2.abc").is_err());
        assert!(ContactCard::from_invite_string("").is_err());
    }
}
