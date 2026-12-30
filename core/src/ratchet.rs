//! Hybrid post-quantum Double Ratchet (X25519 + ML-KEM-768 at every DH step).
//!
//! This is a KEM-adapted Signal Double Ratchet:
//!
//! * Every ratchet step rotates a **hybrid KEM keypair** (X25519 + ML-KEM-768).
//! * Session bootstrap is a KEM analogue of X3DH: the initiator encapsulates to the
//!   responder's long-term hybrid KEM key **and** to the responder's prekey, signs the
//!   transcript with Ed25519 + ML-DSA-65, and derives the first root/chain keys.
//! * Each sending chain is seeded by encapsulating to the peer's advertised ratchet key;
//!   the ciphertext travels in the header. The receiver decapsulates with the matching
//!   ratchet secret key. This gives post-quantum forward secrecy for every chain.
//! * AEAD is XChaCha20-Poly1305 with the encoded header as AAD; message keys are
//!   single-use and out-of-order delivery uses a bounded skipped-key store.
//!
//! All state mutations during decryption happen on a clone and are committed only if
//! authentication succeeds, so forged headers cannot corrupt a session.

use std::collections::BTreeMap;

use crate::crypto::{
    self, aead_open, aead_seal, HybridKemCiphertext, HybridKemPublicKey, HybridKemSecretKey,
};
use crate::error::{NyxError, Result};
use crate::identity::{ContactCard, Identity};
use crate::util::{random_array, Reader, Writer};
use zeroize::Zeroize;

pub const RATCHET_VERSION: u8 = 1;
pub const RATCHET_MAGIC: &[u8; 4] = b"NYM1";
/// Maximum messages skipped in a single chain advance.
pub const MAX_SKIP: u32 = 1000;
/// Maximum total skipped message keys retained per session.
pub const MAX_SKIPPED_TOTAL: usize = 2000;

const INIT_DOMAIN: &[u8] = b"nyx-session-init-v1";

/// An initiation blob attached to the first message(s) until the initiator hears back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInit {
    pub sender: [u8; 16],
    pub recipient: [u8; 16],
    /// Hybrid KEM ciphertext to the recipient's long-term identity KEM key.
    pub x3dh_ct: HybridKemCiphertext,
    pub timestamp: u64,
    /// Ed25519 + ML-DSA-65 signature over the init transcript.
    pub signature: Vec<u8>,
}

impl SessionInit {
    fn encode(&self, w: &mut Writer) {
        w.bytes(&self.sender)
            .bytes(&self.recipient);
        self.x3dh_ct.encode(w);
        w.u64(self.timestamp);
        let _ = w.short_bytes(&self.signature);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let sender = r.array()?;
        let recipient = r.array()?;
        let x3dh_ct = HybridKemCiphertext::decode(r)?;
        let timestamp = r.u64()?;
        let signature = r.short_bytes()?.to_vec();
        Ok(Self {
            sender,
            recipient,
            x3dh_ct,
            timestamp,
            signature,
        })
    }
}

/// Ratchet header, authenticated as AAD for each message ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RatchetHeader {
    /// Sender's current ratchet KEM public key (advertised so the peer can encapsulate back).
    pub ratchet_pub: HybridKemPublicKey,
    /// KEM ciphertext that seeds the sender's current sending chain (to peer's ratchet key).
    pub kem_ct: HybridKemCiphertext,
    /// Number of messages in the sender's previous sending chain.
    pub pn: u32,
    /// Message index within the current sending chain.
    pub n: u32,
    /// Present (initiator only) while the session is being established.
    pub init: Option<SessionInit>,
}

impl RatchetHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(2400);
        w.u8(RATCHET_VERSION);
        w.u8(if self.init.is_some() { 1 } else { 0 });
        self.ratchet_pub.encode(&mut w);
        self.kem_ct.encode(&mut w);
        w.u32(self.pn).u32(self.n);
        if let Some(init) = &self.init {
            init.encode(&mut w);
        }
        w.finish()
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let version = r.u8()?;
        if version != RATCHET_VERSION {
            return Err(NyxError::Decode("unsupported ratchet version"));
        }
        let flags = r.u8()?;
        if flags & !1 != 0 {
            return Err(NyxError::Decode("unknown ratchet header flags"));
        }
        let ratchet_pub = HybridKemPublicKey::decode(&mut r)?;
        let kem_ct = HybridKemCiphertext::decode(&mut r)?;
        let pn = r.u32()?;
        let n = r.u32()?;
        let init = if flags & 1 != 0 {
            Some(SessionInit::decode(&mut r)?)
        } else {
            None
        };
        r.expect_end()?;
        Ok(Self {
            ratchet_pub,
            kem_ct,
            pn,
            n,
            init,
        })
    }
}

/// A ratchet-encrypted wire message.
#[derive(Clone, Debug)]
pub struct RatchetMessage {
    pub session_id: [u8; 16],
    pub header: RatchetHeader,
    /// Exact encoded header bytes (used verbatim as AEAD associated data).
    pub header_bytes: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl RatchetMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(64 + self.header_bytes.len() + self.ciphertext.len());
        w.bytes(RATCHET_MAGIC)
            .bytes(&self.session_id)
            .long_bytes(&self.header_bytes)
            .long_bytes(&self.ciphertext);
        w.finish()
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let magic = r.bytes(4)?;
        if magic != RATCHET_MAGIC {
            return Err(NyxError::Decode("bad ratchet message magic"));
        }
        let session_id: [u8; 16] = r.array()?;
        let header_bytes = r.long_bytes()?.to_vec();
        let ciphertext = r.long_bytes()?.to_vec();
        r.expect_end()?;
        let header = RatchetHeader::decode(&header_bytes)?;
        Ok(Self {
            session_id,
            header,
            header_bytes,
            ciphertext,
        })
    }
}

/// Fingerprint of a ratchet public key (for the skipped-key map).
fn key_fp(pk: &HybridKemPublicKey) -> [u8; 16] {
    let h = blake3::hash(&pk.to_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.as_bytes()[..16]);
    out
}

fn kdf_rk(root: &[u8; 32], ss: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let new_root = crypto::kdf("nyx-ratchet-root-v1", &[root, ss]);
    let chain = crypto::kdf("nyx-ratchet-chain-v1", &[root, ss]);
    (new_root, chain)
}

fn chain_step(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mk = crypto::kdf("nyx-ratchet-msg-key-v1", &[ck]);
    let next = crypto::kdf("nyx-ratchet-next-chain-v1", &[ck]);
    (mk, next)
}

fn derive_session_id(
    sender: &[u8; 16],
    recipient: &[u8; 16],
    ratchet_pub: &HybridKemPublicKey,
    kem_ct: &HybridKemCiphertext,
    x3dh_ct: &HybridKemCiphertext,
    timestamp: u64,
) -> [u8; 16] {
    let h = crypto::kdf(
        "nyx-session-id-v1",
        &[
            sender,
            recipient,
            &ratchet_pub.to_bytes(),
            &kem_ct.to_bytes(),
            &x3dh_ct.to_bytes(),
            &timestamp.to_be_bytes(),
        ],
    );
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[..16]);
    out
}

fn init_transcript(
    session_id: &[u8; 16],
    sender: &[u8; 16],
    recipient: &[u8; 16],
    ratchet_pub: &HybridKemPublicKey,
    kem_ct: &HybridKemCiphertext,
    x3dh_ct: &HybridKemCiphertext,
    timestamp: u64,
) -> Vec<u8> {
    let mut t = Vec::with_capacity(INIT_DOMAIN.len() + 16 * 4 + 1216 + 1120 * 2 + 8);
    t.extend_from_slice(INIT_DOMAIN);
    t.extend_from_slice(session_id);
    t.extend_from_slice(sender);
    t.extend_from_slice(recipient);
    t.extend_from_slice(&ratchet_pub.to_bytes());
    t.extend_from_slice(&kem_ct.to_bytes());
    t.extend_from_slice(&x3dh_ct.to_bytes());
    t.extend_from_slice(&timestamp.to_be_bytes());
    t
}

#[allow(clippy::too_many_arguments)]
fn compute_x3dh_root(
    ss_id: &[u8; 32],
    ss_r: &[u8; 32],
    sender: &[u8; 16],
    recipient: &[u8; 16],
    initiator_ratchet_pub: &HybridKemPublicKey,
    recipient_prekey_pub: &HybridKemPublicKey,
    x3dh_ct: &HybridKemCiphertext,
    ratchet_ct: &HybridKemCiphertext,
) -> [u8; 32] {
    crypto::kdf(
        "nyx-x3dh-root-v1",
        &[
            ss_id,
            ss_r,
            sender,
            recipient,
            &initiator_ratchet_pub.to_bytes(),
            &recipient_prekey_pub.to_bytes(),
            &x3dh_ct.to_bytes(),
            &ratchet_ct.to_bytes(),
        ],
    )
}

/// Mutable ratchet state (secret material zeroized on drop).
#[derive(Clone)]
struct RatchetState {
    root_key: [u8; 32],
    /// Our current ratchet KEM keypair (advertised in headers; used to decapsulate peer chains).
    self_kp: Option<HybridKemSecretKey>,
    /// Peer's latest ratchet KEM public key.
    peer_pk: Option<HybridKemPublicKey>,
    /// Current sending chain key + the KEM ciphertext that seeded it.
    send_chain: Option<[u8; 32]>,
    send_ct: Option<HybridKemCiphertext>,
    /// Current receiving chain key.
    recv_chain: Option<[u8; 32]>,
    send_n: u32,
    recv_n: u32,
    prev_send_n: u32,
    /// Skipped message keys: (fingerprint of peer ratchet key, n) -> message key.
    skipped: BTreeMap<([u8; 16], u32), [u8; 32]>,
}

impl Drop for RatchetState {
    fn drop(&mut self) {
        self.root_key.zeroize();
        if let Some(c) = &mut self.send_chain {
            c.zeroize();
        }
        if let Some(c) = &mut self.recv_chain {
            c.zeroize();
        }
        for (_, k) in self.skipped.iter_mut() {
            k.zeroize();
        }
    }
}

impl RatchetState {
    /// Derive and store skipped message keys until `until` in the current receiving chain.
    fn skip_to(&mut self, fp: [u8; 16], until: u32) -> Result<()> {
        if until <= self.recv_n {
            return Ok(());
        }
        if until - self.recv_n > MAX_SKIP {
            return Err(NyxError::InvalidInput("too many skipped messages".into()));
        }
        let mut ck = self
            .recv_chain
            .ok_or(NyxError::Decode("skipping in a non-existent receive chain"))?;
        while self.recv_n < until {
            if self.skipped.len() >= MAX_SKIPPED_TOTAL {
                return Err(NyxError::InvalidInput("skipped key store full".into()));
            }
            let (mk, next) = chain_step(&ck);
            self.skipped.insert((fp, self.recv_n), mk);
            ck = next;
            self.recv_n += 1;
        }
        self.recv_chain = Some(ck);
        Ok(())
    }

    /// Advance the current receive chain to `n` and return its message key.
    fn take_recv_key(&mut self, fp: [u8; 16], n: u32) -> Result<[u8; 32]> {
        if n < self.recv_n {
            return Err(NyxError::Replay);
        }
        self.skip_to(fp, n)?;
        let ck = self
            .recv_chain
            .ok_or(NyxError::Decode("no receive chain"))?;
        let (mk, next) = chain_step(&ck);
        self.recv_chain = Some(next);
        self.recv_n = n + 1;
        Ok(mk)
    }
}

/// An end-to-end encrypted session with one peer.
#[derive(Clone)]
pub struct Session {
    pub session_id: [u8; 16],
    pub peer_id: [u8; 16],
    pub is_initiator: bool,
    state: RatchetState,
    /// Initiator: keep attaching the signed init blob until the peer replies.
    init_pending: bool,
    init_data: Option<SessionInit>,
}

impl Session {
    fn make_init(
        identity: &Identity,
        recipient: [u8; 16],
        ratchet_pub: &HybridKemPublicKey,
        kem_ct: &HybridKemCiphertext,
        x3dh_ct: &HybridKemCiphertext,
        timestamp: u64,
    ) -> Result<(SessionInit, [u8; 16])> {
        let sender = identity.peer_id().0;
        let session_id = derive_session_id(
            &sender, &recipient, ratchet_pub, kem_ct, x3dh_ct, timestamp,
        );
        let transcript = init_transcript(
            &session_id, &sender, &recipient, ratchet_pub, kem_ct, x3dh_ct, timestamp,
        );
        let signature = identity.signing_key().sign(&transcript)?;
        let init = SessionInit {
            sender,
            recipient,
            x3dh_ct: x3dh_ct.clone(),
            timestamp,
            signature,
        };
        Ok((init, session_id))
    }

    /// Start a session as the initiator, using the recipient's signed contact card.
    ///
    /// `timestamp_secs` is embedded in the signed init blob (use current unix time).
    pub fn initiator(identity: &Identity, peer: &ContactCard, timestamp_secs: u64) -> Result<Self> {
        peer.verify()?;
        let self_id = identity.peer_id().0;
        let peer_id = peer.peer_id.0;
        if self_id == peer_id {
            return Err(NyxError::InvalidInput("cannot start a session with yourself".into()));
        }
        // Fresh ratchet keypair A advertised in headers.
        let self_kp = HybridKemSecretKey::generate()?;
        let ratchet_pub = self_kp.public_key();
        // Hybrid X3DH: encapsulate to peer's identity KEM key and to peer's prekey.
        let (x3dh_ct, ss_id) = crypto::encapsulate(&peer.kem_key)?;
        let (ratchet_ct, ss_r) = crypto::encapsulate(&peer.prekey)?;

        let (init, session_id) = Self::make_init(
            identity,
            peer_id,
            &ratchet_pub,
            &ratchet_ct,
            &x3dh_ct,
            timestamp_secs,
        )?;

        let root0 = compute_x3dh_root(
            &ss_id,
            &ss_r,
            &self_id,
            &peer_id,
            &ratchet_pub,
            &peer.prekey,
            &x3dh_ct,
            &ratchet_ct,
        );
        let (root, send_chain) = kdf_rk(&root0, &ss_r);

        let state = RatchetState {
            root_key: root,
            self_kp: Some(self_kp),
            peer_pk: Some(peer.prekey.clone()),
            send_chain: Some(send_chain),
            send_ct: Some(ratchet_ct),
            recv_chain: None,
            send_n: 0,
            recv_n: 0,
            prev_send_n: 0,
            skipped: BTreeMap::new(),
        };
        Ok(Self {
            session_id,
            peer_id,
            is_initiator: true,
            state,
            init_pending: true,
            init_data: Some(init),
        })
    }

    /// Accept an initiation message from a peer. Verifies the init signature against the
    /// sender's contact card and decrypts the first message.
    pub fn accept(
        identity: &Identity,
        peer_card: &ContactCard,
        msg: &RatchetMessage,
    ) -> Result<(Self, Vec<u8>)> {
        peer_card.verify()?;
        let init = msg
            .header
            .init
            .as_ref()
            .ok_or(NyxError::Decode("message does not contain session init"))?;
        let self_id = identity.peer_id().0;
        let sender = peer_card.peer_id.0;
        if init.sender != sender {
            return Err(NyxError::BadSignature);
        }
        if init.recipient != self_id {
            return Err(NyxError::InvalidInput("session init addressed to another peer".into()));
        }
        let expected_sid = derive_session_id(
            &sender,
            &self_id,
            &msg.header.ratchet_pub,
            &msg.header.kem_ct,
            &init.x3dh_ct,
            init.timestamp,
        );
        if expected_sid != msg.session_id {
            return Err(NyxError::Decode("session id does not match init transcript"));
        }
        let transcript = init_transcript(
            &expected_sid,
            &sender,
            &self_id,
            &msg.header.ratchet_pub,
            &msg.header.kem_ct,
            &init.x3dh_ct,
            init.timestamp,
        );
        peer_card.signing_key.verify(&transcript, &init.signature)?;

        // Decapsulate the two bootstrap ciphertexts.
        let ss_id = identity.kem_secret().decapsulate(&init.x3dh_ct)?;
        let prekey_sk = identity.prekey_secret();
        let ss_r = prekey_sk.decapsulate(&msg.header.kem_ct)?;

        let root0 = compute_x3dh_root(
            &ss_id,
            &ss_r,
            &sender,
            &self_id,
            &msg.header.ratchet_pub,
            &identity.prekey_public(),
            &init.x3dh_ct,
            &msg.header.kem_ct,
        );
        let (root, recv_chain) = kdf_rk(&root0, &ss_r);

        let state = RatchetState {
            root_key: root,
            self_kp: None, // we generate our ratchet keypair when we first send
            peer_pk: Some(msg.header.ratchet_pub.clone()),
            send_chain: None,
            send_ct: None,
            recv_chain: Some(recv_chain),
            send_n: 0,
            recv_n: 0,
            prev_send_n: 0,
            skipped: BTreeMap::new(),
        };
        let mut session = Session {
            session_id: expected_sid,
            peer_id: sender,
            is_initiator: false,
            state,
            init_pending: false,
            init_data: None,
        };
        let plaintext = session.decrypt(msg)?;
        Ok((session, plaintext))
    }

    /// Encrypt a plaintext into a ratchet message.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<RatchetMessage> {
        // Lazily start a new sending chain when needed (first send, or after a ratchet step).
        if self.state.send_chain.is_none() {
            let peer_pk = self
                .state
                .peer_pk
                .clone()
                .ok_or(NyxError::UnknownPeer)?;
            let kp = HybridKemSecretKey::generate()?;
            let (ct, ss) = crypto::encapsulate(&peer_pk)?;
            let (root, ck) = kdf_rk(&self.state.root_key, &ss);
            self.state.root_key = root;
            self.state.prev_send_n = self.state.send_n;
            self.state.send_n = 0;
            self.state.send_chain = Some(ck);
            self.state.send_ct = Some(ct);
            self.state.self_kp = Some(kp);
        }

        let self_pub = self
            .state
            .self_kp
            .as_ref()
            .ok_or(NyxError::UnknownPeer)?
            .public_key();
        let kem_ct = self
            .state
            .send_ct
            .clone()
            .ok_or(NyxError::UnknownPeer)?;
        let init = if self.init_pending {
            self.init_data.clone()
        } else {
            None
        };
        let header = RatchetHeader {
            ratchet_pub: self_pub,
            kem_ct,
            pn: self.state.prev_send_n,
            n: self.state.send_n,
            init,
        };
        let header_bytes = header.encode();

        let ck = self
            .state
            .send_chain
            .ok_or(NyxError::UnknownPeer)?;
        let (mk, next_ck) = chain_step(&ck);
        self.state.send_chain = Some(next_ck);
        self.state.send_n = self
            .state
            .send_n
            .checked_add(1)
            .ok_or(NyxError::InvalidInput("send counter overflow".into()))?;

        let ciphertext = aead_seal(&mk, &header_bytes, plaintext)?;
        Ok(RatchetMessage {
            session_id: self.session_id,
            header,
            header_bytes,
            ciphertext,
        })
    }

    /// Decrypt a ratchet message. State is only advanced if authentication succeeds.
    pub fn decrypt(&mut self, msg: &RatchetMessage) -> Result<Vec<u8>> {
        if msg.session_id != self.session_id {
            return Err(NyxError::Decode("message belongs to a different session"));
        }
        let (new_state, plaintext) = self.try_decrypt(&msg.header, &msg.header_bytes, &msg.ciphertext)?;
        self.state = new_state;
        // The initiator stops attaching the init blob once it hears from the peer.
        self.init_pending = false;
        self.init_data = None;
        Ok(plaintext)
    }

    fn try_decrypt(
        &self,
        hdr: &RatchetHeader,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<(RatchetState, Vec<u8>)> {
        let mut st = self.state.clone();
        let fp = key_fp(&hdr.ratchet_pub);

        // 1. Previously skipped message key for this (ratchet key, n)?
        if let Some(mk) = st.skipped.remove(&(fp, hdr.n)) {
            let pt = aead_open(&mk, aad, ciphertext)?;
            return Ok((st, pt));
        }

        // 2. Message from the peer's current ratchet chain?
        if st.peer_pk.as_ref() == Some(&hdr.ratchet_pub) {
            if st.recv_chain.is_none() {
                return Err(NyxError::Decode("no receive chain for current ratchet key"));
            }
            let mk = st.take_recv_key(fp, hdr.n)?;
            let pt = aead_open(&mk, aad, ciphertext)?;
            return Ok((st, pt));
        }

        // 3. New ratchet public key from the peer: perform a ratchet step.
        //    First skip any remaining keys of the old receiving chain (up to hdr.pn).
        if st.recv_chain.is_some() {
            if let Some(old_pk) = st.peer_pk.clone() {
                let old_fp = key_fp(&old_pk);
                st.skip_to(old_fp, hdr.pn)?;
            }
        }
        // Decapsulate the chain-seeding ciphertext with our current ratchet secret key.
        let self_kp = st
            .self_kp
            .clone()
            .ok_or(NyxError::Decode("no self ratchet key to decapsulate with"))?;
        let ss = self_kp.decapsulate(&hdr.kem_ct)?;
        let (root, recv_chain) = kdf_rk(&st.root_key, &ss);
        st.root_key = root;
        st.recv_chain = Some(recv_chain);
        st.recv_n = 0;
        st.peer_pk = Some(hdr.ratchet_pub.clone());
        // Our advertised keypair has been consumed by the peer's ratchet; drop it and
        // abandon the old sending chain. A fresh keypair/chain is created on next encrypt.
        st.self_kp = None;
        st.send_chain = None;
        st.send_ct = None;

        let new_fp = key_fp(&hdr.ratchet_pub);
        let mk = st.take_recv_key(new_fp, hdr.n)?;
        let pt = aead_open(&mk, aad, ciphertext)?;
        Ok((st, pt))
    }

    pub fn init_pending(&self) -> bool {
        self.init_pending
    }

    pub fn skipped_keys(&self) -> usize {
        self.state.skipped.len()
    }

    /// Serialize the full session state (contains secrets!) for encrypted persistence.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(8192);
        w.bytes(b"NYXS")
            .u8(1)
            .bytes(&self.session_id)
            .bytes(&self.peer_id);
        let mut flags = 0u8;
        if self.is_initiator {
            flags |= 1;
        }
        if self.init_pending {
            flags |= 2;
        }
        w.u8(flags);
        w.bytes(&self.state.root_key);
        match &self.state.self_kp {
            Some(kp) => {
                w.u8(1).bytes(kp.seed_bytes());
            }
            None => {
                w.u8(0);
            }
        }
        match &self.state.peer_pk {
            Some(pk) => {
                w.u8(1);
                pk.encode(&mut w);
            }
            None => {
                w.u8(0);
            }
        }
        match &self.state.send_chain {
            Some(c) => {
                w.u8(1).bytes(c);
            }
            None => {
                w.u8(0);
            }
        }
        match &self.state.send_ct {
            Some(ct) => {
                w.u8(1);
                ct.encode(&mut w);
            }
            None => {
                w.u8(0);
            }
        }
        match &self.state.recv_chain {
            Some(c) => {
                w.u8(1).bytes(c);
            }
            None => {
                w.u8(0);
            }
        }
        w.u32(self.state.send_n).u32(self.state.recv_n).u32(self.state.prev_send_n);
        w.u32(self.state.skipped.len() as u32);
        for ((fp, n), key) in &self.state.skipped {
            w.bytes(fp).u32(*n).bytes(key);
        }
        match &self.init_data {
            Some(init) => {
                w.u8(1);
                init.encode(&mut w);
            }
            None => {
                w.u8(0);
            }
        }
        w.finish()
    }

    /// Restore a session serialized with [`Session::to_bytes`].
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let magic = r.bytes(4)?;
        if magic != b"NYXS" {
            return Err(NyxError::Decode("bad session blob magic"));
        }
        let ver = r.u8()?;
        if ver != 1 {
            return Err(NyxError::Decode("unsupported session blob version"));
        }
        let session_id: [u8; 16] = r.array()?;
        let peer_id: [u8; 16] = r.array()?;
        let flags = r.u8()?;
        if flags & !3 != 0 {
            return Err(NyxError::Decode("unknown session flags"));
        }
        let root_key: [u8; 32] = r.array()?;
        let self_kp = if r.u8()? == 1 {
            let seed: [u8; 32] = r.array()?;
            Some(HybridKemSecretKey::from_seed(&seed))
        } else {
            None
        };
        let peer_pk = if r.u8()? == 1 {
            Some(HybridKemPublicKey::decode(&mut r)?)
        } else {
            None
        };
        let send_chain = if r.u8()? == 1 {
            Some(r.array::<32>()?)
        } else {
            None
        };
        let send_ct = if r.u8()? == 1 {
            Some(HybridKemCiphertext::decode(&mut r)?)
        } else {
            None
        };
        let recv_chain = if r.u8()? == 1 {
            Some(r.array::<32>()?)
        } else {
            None
        };
        let send_n = r.u32()?;
        let recv_n = r.u32()?;
        let prev_send_n = r.u32()?;
        let skipped_len = r.u32()? as usize;
        if skipped_len > MAX_SKIPPED_TOTAL {
            return Err(NyxError::Decode("skipped key count too large"));
        }
        let mut skipped = BTreeMap::new();
        for _ in 0..skipped_len {
            let fp: [u8; 16] = r.array()?;
            let n = r.u32()?;
            let key: [u8; 32] = r.array()?;
            skipped.insert((fp, n), key);
        }
        let init_data = if r.u8()? == 1 {
            Some(SessionInit::decode(&mut r)?)
        } else {
            None
        };
        r.expect_end()?;
        let state = RatchetState {
            root_key,
            self_kp,
            peer_pk,
            send_chain,
            send_ct,
            recv_chain,
            send_n,
            recv_n,
            prev_send_n,
            skipped,
        };
        Ok(Self {
            session_id,
            peer_id,
            is_initiator: flags & 1 != 0,
            state,
            init_pending: flags & 2 != 0,
            init_data,
        })
    }
}

/// Convenience: generate an arbitrary test message id.
pub fn random_msg_id() -> [u8; 16] {
    random_array().expect("OS randomness unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Party {
        ident: Identity,
        card: ContactCard,
    }

    fn party(name: &str) -> Party {
        let ident = Identity::generate().unwrap();
        let card = ident.contact_card(name, None, None, 1).unwrap();
        Party { ident, card }
    }

    fn pair() -> (Party, Party, Session, Session) {
        let alice = party("alice");
        let bob = party("bob");
        let mut s_a = Session::initiator(&alice.ident, &bob.card, 1000).unwrap();
        let msg = s_a.encrypt(b"hello bob").unwrap();
        let (s_b, pt) = Session::accept(&bob.ident, &alice.card, &msg).unwrap();
        assert_eq!(pt, b"hello bob");
        (alice, bob, s_a, s_b)
    }

    #[test]
    fn init_encrypt_decrypt_basic() {
        let (alice, bob, mut s_a, mut s_b) = pair();
        let _ = (&alice, &bob);
        for i in 0..10 {
            let m1 = s_a.encrypt(format!("a->b {i}").as_bytes()).unwrap();
            let p1 = s_b.decrypt(&m1).unwrap();
            assert_eq!(p1, format!("a->b {i}").as_bytes());
            let m2 = s_b.encrypt(format!("b->a {i}").as_bytes()).unwrap();
            let p2 = s_a.decrypt(&m2).unwrap();
            assert_eq!(p2, format!("b->a {i}").as_bytes());
        }
    }

    #[test]
    fn init_blob_attached_until_reply_then_dropped() {
        let alice = party("alice");
        let bob = party("bob");
        let mut s_a = Session::initiator(&alice.ident, &bob.card, 42).unwrap();
        let m1 = s_a.encrypt(b"one").unwrap();
        assert!(m1.header.init.is_some());
        let m2 = s_a.encrypt(b"two").unwrap();
        assert!(m2.header.init.is_some());
        // Bob receives only the second message first (first is lost) and can still accept.
        let (mut s_b, pt) = Session::accept(&bob.ident, &alice.card, &m2).unwrap();
        assert_eq!(pt, b"two");
        // Delayed first message decrypts via skipped key.
        assert_eq!(s_b.decrypt(&m1).unwrap(), b"one");
        // Bob replies; Alice can decrypt and then stops attaching init.
        let r = s_b.encrypt(b"reply").unwrap();
        assert!(r.header.init.is_none());
        assert_eq!(s_a.decrypt(&r).unwrap(), b"reply");
        let m3 = s_a.encrypt(b"three").unwrap();
        assert!(m3.header.init.is_none());
        assert_eq!(s_b.decrypt(&m3).unwrap(), b"three");
    }

    #[test]
    fn out_of_order_within_chain() {
        let (_, _, mut s_a, mut s_b) = pair();
        let msgs: Vec<_> = (0..5).map(|i| s_a.encrypt(format!("m{i}").as_bytes()).unwrap()).collect();
        // Deliver 4, 0, 2, then 1, 3.
        assert_eq!(s_b.decrypt(&msgs[4]).unwrap(), b"m4");
        assert_eq!(s_b.decrypt(&msgs[0]).unwrap(), b"m0");
        assert_eq!(s_b.decrypt(&msgs[2]).unwrap(), b"m2");
        assert_eq!(s_b.decrypt(&msgs[1]).unwrap(), b"m1");
        assert_eq!(s_b.decrypt(&msgs[3]).unwrap(), b"m3");
        assert_eq!(s_b.skipped_keys(), 0);
    }

    #[test]
    fn skipped_keys_survive_ratchet_step() {
        let (_, _, mut s_a, mut s_b) = pair();
        // Alice sends 3 in chain 1; Bob receives only #0.
        let m0 = s_a.encrypt(b"c1-0").unwrap();
        let m1 = s_a.encrypt(b"c1-1").unwrap();
        let m2 = s_a.encrypt(b"c1-2").unwrap();
        assert_eq!(s_b.decrypt(&m0).unwrap(), b"c1-0");
        // Bob replies -> ratchet step; Alice receives it.
        let b0 = s_b.encrypt(b"b-0").unwrap();
        assert_eq!(s_a.decrypt(&b0).unwrap(), b"b-0");
        // Alice sends a new chain message (pn = 3); Bob receives it, skipping c1-1, c1-2.
        let m3 = s_a.encrypt(b"c2-0").unwrap();
        assert_eq!(s_b.decrypt(&m3).unwrap(), b"c2-0");
        assert_eq!(s_b.skipped_keys(), 2);
        // Delayed old-chain messages arrive and decrypt via skipped keys.
        assert_eq!(s_b.decrypt(&m1).unwrap(), b"c1-1");
        assert_eq!(s_b.decrypt(&m2).unwrap(), b"c1-2");
        assert_eq!(s_b.skipped_keys(), 0);
    }

    #[test]
    fn many_ratchet_rounds() {
        let (_, _, mut s_a, mut s_b) = pair();
        for round in 0..12 {
            for j in 0..3 {
                let m = s_a.encrypt(format!("a {round}.{j}").as_bytes()).unwrap();
                assert_eq!(s_b.decrypt(&m).unwrap(), format!("a {round}.{j}").as_bytes());
            }
            for j in 0..2 {
                let m = s_b.encrypt(format!("b {round}.{j}").as_bytes()).unwrap();
                assert_eq!(s_a.decrypt(&m).unwrap(), format!("b {round}.{j}").as_bytes());
            }
        }
    }

    #[test]
    fn replay_after_use_fails_and_does_not_break_session() {
        let (_, _, mut s_a, mut s_b) = pair();
        let m = s_a.encrypt(b"once").unwrap();
        assert_eq!(s_b.decrypt(&m).unwrap(), b"once");
        assert!(s_b.decrypt(&m).is_err());
        let m2 = s_a.encrypt(b"twice").unwrap();
        assert_eq!(s_b.decrypt(&m2).unwrap(), b"twice");
    }

    #[test]
    fn tampered_ciphertext_does_not_advance_state() {
        let (_, _, mut s_a, mut s_b) = pair();
        let m = s_a.encrypt(b"authentic").unwrap();
        let mut bad = m.clone();
        let last = bad.ciphertext.len() - 1;
        bad.ciphertext[last] ^= 1;
        assert!(s_b.decrypt(&bad).is_err());
        // The original still decrypts (state was rolled back).
        assert_eq!(s_b.decrypt(&m).unwrap(), b"authentic");
    }

    #[test]
    fn tampered_header_is_rejected() {
        let (_, _, mut s_a, mut s_b) = pair();
        let m = s_a.encrypt(b"hi").unwrap();
        let mut bad = m.clone();
        let last = bad.header_bytes.len() - 1;
        bad.header_bytes[last] ^= 1;
        bad.header.n = 0;
        // If the header still parses, AAD mismatch makes decryption fail.
        assert!(s_b.decrypt(&bad).is_err());
        assert_eq!(s_b.decrypt(&m).unwrap(), b"hi");
    }

    #[test]
    fn forged_init_signature_rejected() {
        let alice = party("alice");
        let bob = party("bob");
        let mallory = party("mallory");
        let mut s_a = Session::initiator(&alice.ident, &bob.card, 77).unwrap();
        let mut m = s_a.encrypt(b"trust me").unwrap();
        // Mallory signs her own init over the same fields; Bob checks against Alice's card.
        let init = m.header.init.as_ref().unwrap();
        let (_bad_init, sid) = Session::make_init(
            &mallory.ident,
            bob.card.peer_id.0,
            &m.header.ratchet_pub,
            &m.header.kem_ct,
            &init.x3dh_ct,
            77,
        )
        .unwrap();
        // Even if session id matches, sender differs from Alice's card.
        m.session_id = sid;
        let res = Session::accept(&bob.ident, &alice.card, &m);
        assert!(res.is_err());
    }

    #[test]
    fn message_for_wrong_recipient_rejected() {
        let alice = party("alice");
        let bob = party("bob");
        let carol = party("carol");
        let mut s_a = Session::initiator(&alice.ident, &bob.card, 1).unwrap();
        let m = s_a.encrypt(b"for bob").unwrap();
        let res = Session::accept(&carol.ident, &alice.card, &m);
        assert!(res.is_err());
    }

    #[test]
    fn session_serialization_roundtrip_and_continuation() {
        let (_, _, mut s_a, mut s_b) = pair();
        let m1 = s_a.encrypt(b"before").unwrap();
        assert_eq!(s_b.decrypt(&m1).unwrap(), b"before");
        // Serialize both sides mid-conversation.
        let mut restored_a = Session::from_bytes(&s_a.to_bytes()).unwrap();
        let mut restored_b = Session::from_bytes(&s_b.to_bytes()).unwrap();
        let m2 = restored_a.encrypt(b"after-a").unwrap();
        assert_eq!(restored_b.decrypt(&m2).unwrap(), b"after-a");
        let m3 = restored_b.encrypt(b"after-b").unwrap();
        assert_eq!(restored_a.decrypt(&m3).unwrap(), b"after-b");
        // Original state objects still work too (same chain counters continue independently).
        let m4 = s_a.encrypt(b"orig-a").unwrap();
        assert_eq!(s_b.decrypt(&m4).unwrap(), b"orig-a");
    }

    #[test]
    fn session_serialization_with_pending_init_and_skipped() {
        let alice = party("alice");
        let bob = party("bob");
        let mut s_a = Session::initiator(&alice.ident, &bob.card, 5).unwrap();
        let m1 = s_a.encrypt(b"first").unwrap();
        let m2 = s_a.encrypt(b"second").unwrap();
        // Restore alice while init is still pending.
        let mut s_a2 = Session::from_bytes(&s_a.to_bytes()).unwrap();
        let m3 = s_a2.encrypt(b"third").unwrap();
        assert!(m3.header.init.is_some());
        let (mut s_b, pt) = Session::accept(&bob.ident, &alice.card, &m1).unwrap();
        assert_eq!(pt, b"first");
        // Bob skips second, gets third; then restore session from bytes and get second.
        assert_eq!(s_b.decrypt(&m3).unwrap(), b"third");
        let mut s_b2 = Session::from_bytes(&s_b.to_bytes()).unwrap();
        assert_eq!(s_b2.decrypt(&m2).unwrap(), b"second");
    }

    #[test]
    fn session_id_is_stable_between_parties() {
        let (alice, bob, s_a, s_b) = pair();
        assert_eq!(s_a.session_id, s_b.session_id);
        assert_eq!(s_a.peer_id, bob.card.peer_id.0);
        assert_eq!(s_b.peer_id, alice.card.peer_id.0);
        assert!(s_a.is_initiator);
        assert!(!s_b.is_initiator);
    }

    #[test]
    fn empty_and_large_payloads() {
        let (_, _, mut s_a, mut s_b) = pair();
        let m = s_a.encrypt(b"").unwrap();
        assert_eq!(s_b.decrypt(&m).unwrap(), b"");
        let big = vec![0xABu8; 40 * 1024];
        let m = s_a.encrypt(&big).unwrap();
        assert_eq!(s_b.decrypt(&m).unwrap(), big);
    }

    #[test]
    fn message_wire_roundtrip() {
        let (_, _, mut s_a, _) = pair();
        let m = s_a.encrypt(b"wire").unwrap();
        let enc = m.encode();
        let dec = RatchetMessage::decode(&enc).unwrap();
        assert_eq!(dec.session_id, m.session_id);
        assert_eq!(dec.header, m.header);
        assert_eq!(dec.ciphertext, m.ciphertext);
    }

    #[test]
    fn init_replay_to_established_session_does_not_reinit() {
        let alice = party("alice");
        let bob = party("bob");
        let mut s_a = Session::initiator(&alice.ident, &bob.card, 3).unwrap();
        let m = s_a.encrypt(b"first").unwrap();
        let (mut s_b, pt) = Session::accept(&bob.ident, &alice.card, &m).unwrap();
        assert_eq!(pt, b"first");
        // Replaying the establishment message must fail and not reset the session.
        assert!(s_b.decrypt(&m).is_err());
        // And the real session continues to work.
        let m2 = s_a.encrypt(b"second").unwrap();
        assert_eq!(s_b.decrypt(&m2).unwrap(), b"second");
    }
}
