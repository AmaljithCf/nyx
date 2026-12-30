//! Message splitting: Reed-Solomon erasure-coded fragmentation + reassembly.
//!
//! A ciphertext is split into `k` data shards (each [`SHARD_DATA_LEN`] bytes) and `m`
//! parity shards. Any `k` of the `k + m` shards suffice to rebuild the message, so a
//! censor or flaky relay dropping shards cannot stop delivery. Each shard travels in
//! its own fixed-size onion packet.
//!
//! Wire layout of a [`ShareEnvelope`] (all big-endian):
//! `magic "NXS1" | msg_id (16) | index u8 | k u8 | m u8 | total_len u32 | hash (16) | data (4096)`

use std::collections::{HashMap, HashSet, VecDeque};

use reed_solomon_erasure::galois_8::ReedSolomon;

use crate::error::{NyxError, Result};
use crate::util::{random_array, Reader, Writer};

pub const SHARE_MAGIC: &[u8; 4] = b"NXS1";
/// Bytes of payload carried in each shard (fixed size for traffic-analysis resistance).
pub const SHARD_DATA_LEN: usize = 4096;
/// Maximum number of shards per message (index is a u8).
pub const MAX_SHARDS: usize = 255;
/// Encoded size of every share envelope.
pub const SHARE_ENVELOPE_LEN: usize = 4 + 16 + 1 + 1 + 1 + 4 + 16 + SHARD_DATA_LEN;

/// Fingerprint of the original payload (first 16 bytes of BLAKE3).
pub fn payload_fingerprint(payload: &[u8]) -> [u8; 16] {
    let h = blake3::hash(payload);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.as_bytes()[..16]);
    out
}

/// A single erasure-coded shard of a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareEnvelope {
    pub msg_id: [u8; 16],
    pub index: u8,
    pub k: u8,
    pub m: u8,
    pub total_len: u32,
    pub hash: [u8; 16],
    pub data: Vec<u8>,
}

impl ShareEnvelope {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(SHARE_ENVELOPE_LEN);
        w.bytes(SHARE_MAGIC);
        w.bytes(&self.msg_id);
        w.u8(self.index).u8(self.k).u8(self.m);
        w.u32(self.total_len);
        w.bytes(&self.hash);
        debug_assert_eq!(self.data.len(), SHARD_DATA_LEN);
        w.bytes(&self.data);
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SHARE_ENVELOPE_LEN {
            return Err(NyxError::Decode("bad share envelope length"));
        }
        let mut r = Reader::new(bytes);
        let magic = r.bytes(4)?;
        if magic != SHARE_MAGIC {
            return Err(NyxError::Decode("bad share envelope magic"));
        }
        let msg_id = r.array()?;
        let index = r.u8()?;
        let k = r.u8()?;
        let m = r.u8()?;
        let total_len = r.u32()?;
        let hash = r.array()?;
        let data = r.bytes(SHARD_DATA_LEN)?.to_vec();
        r.expect_end()?;
        Ok(Self {
            msg_id,
            index,
            k,
            m,
            total_len,
            hash,
            data,
        })
    }
}

/// Split an arbitrary payload into erasure-coded share envelopes.
///
/// * `k = ceil(len / 4096)`, `m = max(1, k / 2)` parity shards (50% redundancy).
/// * A new random `msg_id` is generated.
pub fn split_payload(payload: &[u8]) -> Result<([u8; 16], Vec<ShareEnvelope>)> {
    let msg_id: [u8; 16] = random_array()?;
    let shards = split_payload_with_id(payload, msg_id)?;
    Ok((msg_id, shards))
}

/// Split with a caller-chosen `msg_id` (useful for tests and deterministic flows).
pub fn split_payload_with_id(payload: &[u8], msg_id: [u8; 16]) -> Result<Vec<ShareEnvelope>> {
    if payload.is_empty() {
        return Err(NyxError::InvalidInput("cannot split empty payload".into()));
    }
    let k = payload.len().div_ceil(SHARD_DATA_LEN);
    let m = std::cmp::max(1, k / 2);
    let n = k + m;
    if n > MAX_SHARDS {
        return Err(NyxError::InvalidInput(format!(
            "payload too large: {} shards exceed limit {MAX_SHARDS}",
            n
        )));
    }

    let mut shards: Vec<Vec<u8>> = vec![vec![0u8; SHARD_DATA_LEN]; n];
    for (i, chunk) in payload.chunks(SHARD_DATA_LEN).enumerate() {
        shards[i][..chunk.len()].copy_from_slice(chunk);
    }
    let rs = ReedSolomon::new(k, m).map_err(|_| NyxError::Crypto("reed-solomon init failed"))?;
    rs.encode(&mut shards)
        .map_err(|_| NyxError::Crypto("reed-solomon encode failed"))?;

    let hash = payload_fingerprint(payload);
    let total_len = payload.len() as u32;
    let mut out = Vec::with_capacity(n);
    for (i, data) in shards.into_iter().enumerate() {
        out.push(ShareEnvelope {
            msg_id,
            index: i as u8,
            k: k as u8,
            m: m as u8,
            total_len,
            hash,
            data,
        });
    }
    Ok(out)
}

/// Reconstruct a payload from any `>= k` share envelopes of the same message.
/// Missing entries are `None`.
pub fn reconstruct_payload(k: usize, m: usize, total_len: u32, hash: &[u8; 16], mut shards: Vec<Option<Vec<u8>>>) -> Result<Vec<u8>> {
    let n = k + m;
    if shards.len() != n {
        return Err(NyxError::Decode("shard vector has wrong length"));
    }
    if total_len as usize > k * SHARD_DATA_LEN {
        return Err(NyxError::Decode("total_len exceeds capacity"));
    }
    let have = shards.iter().filter(|s| s.is_some()).count();
    if have < k {
        return Err(NyxError::ReassemblyFailed { got: have, have: n, need: k });
    }
    for s in shards.iter().flatten() {
        if s.len() != SHARD_DATA_LEN {
            return Err(NyxError::Decode("shard has wrong size"));
        }
    }
    let rs = ReedSolomon::new(k, m).map_err(|_| NyxError::Crypto("reed-solomon init failed"))?;
    rs.reconstruct(&mut shards)
        .map_err(|_| NyxError::Crypto("reed-solomon reconstruct failed"))?;
    let mut payload = Vec::with_capacity(k * SHARD_DATA_LEN);
    for s in shards.iter().take(k) {
        let s = s.as_ref().ok_or(NyxError::Decode("missing data shard after reconstruct"))?;
        payload.extend_from_slice(s);
    }
    payload.truncate(total_len as usize);
    if payload_fingerprint(&payload) != *hash {
        return Err(NyxError::BadMac);
    }
    Ok(payload)
}

/// Outcome of feeding one share envelope into the reassembler.
#[derive(Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    /// Shard stored; waiting for more.
    Stored { have: usize, need: usize },
    /// A complete payload was recovered.
    Complete(Vec<u8>),
    /// Shard was already received / a duplicate index arrived (ignored).
    Duplicate,
}

#[derive(Debug)]
struct Partial {
    k: usize,
    m: usize,
    total_len: u32,
    hash: [u8; 16],
    shards: Vec<Option<Vec<u8>>>,
    received: usize,
    created_ms: u64,
}

/// Reassembles fragmented messages, with memory bounds and a TTL for incomplete messages.
pub struct Reassembler {
    partials: HashMap<[u8; 16], Partial>,
    /// Recently completed message ids: late/duplicate shards (e.g. the other half of a
    /// k=1, m=1 message) are reported as duplicates instead of re-completing.
    completed: HashSet<[u8; 16]>,
    completed_order: VecDeque<[u8; 16]>,
    max_messages: usize,
    max_total_bytes: usize,
    ttl_ms: u64,
}

/// Maximum number of completed message ids remembered for duplicate suppression.
const COMPLETED_CACHE: usize = 2048;

impl Default for Reassembler {
    fn default() -> Self {
        Self {
            partials: HashMap::new(),
            completed: HashSet::new(),
            completed_order: VecDeque::new(),
            max_messages: 64,
            max_total_bytes: 16 * 1024 * 1024,
            ttl_ms: 10 * 60 * 1000, // 10 minutes
        }
    }
}

impl Reassembler {
    pub fn new(max_messages: usize, max_total_bytes: usize, ttl_ms: u64) -> Self {
        Self {
            partials: HashMap::new(),
            completed: HashSet::new(),
            completed_order: VecDeque::new(),
            max_messages,
            max_total_bytes,
            ttl_ms,
        }
    }

    pub fn pending_messages(&self) -> usize {
        self.partials.len()
    }

    pub fn total_bytes(&self) -> usize {
        self.partials
            .values()
            .map(|p| p.received * SHARD_DATA_LEN)
            .sum()
    }

    /// Drop incomplete messages older than the TTL.
    pub fn gc(&mut self, now_ms: u64) {
        let ttl = self.ttl_ms;
        self.partials.retain(|_, p| now_ms.saturating_sub(p.created_ms) < ttl);
    }

    /// Insert an encoded share envelope. Returns `Complete(payload)` once enough shards arrived.
    pub fn insert(&mut self, now_ms: u64, envelope: &[u8]) -> Result<InsertOutcome> {
        let env = ShareEnvelope::decode(envelope)?;
        if self.completed.contains(&env.msg_id) {
            return Ok(InsertOutcome::Duplicate);
        }
        self.gc(now_ms);
        self.enforce_limits();

        let k = env.k as usize;
        let m = env.m as usize;
        if k == 0 || m == 0 || k + m > MAX_SHARDS || k + m < 2 {
            return Err(NyxError::Decode("invalid erasure parameters"));
        }
        if env.index as usize >= k + m {
            return Err(NyxError::Decode("shard index out of range"));
        }
        if env.total_len as usize == 0 || env.total_len as usize > k * SHARD_DATA_LEN {
            return Err(NyxError::Decode("invalid total length"));
        }

        // Get or create the partial entry.
        match self.partials.get(&env.msg_id) {
            Some(p) => {
                if p.k != k || p.m != m || p.total_len != env.total_len || p.hash != env.hash {
                    return Err(NyxError::Decode("conflicting shard parameters"));
                }
            }
            None => {
                self.partials.insert(
                    env.msg_id,
                    Partial {
                        k,
                        m,
                        total_len: env.total_len,
                        hash: env.hash,
                        shards: vec![None; k + m],
                        received: 0,
                        created_ms: now_ms,
                    },
                );
            }
        }

        let partial = self.partials.get_mut(&env.msg_id).expect("just inserted");
        let idx = env.index as usize;
        if partial.shards[idx].is_some() {
            return Ok(InsertOutcome::Duplicate);
        }
        partial.shards[idx] = Some(env.data);
        partial.received += 1;
        let have = partial.received;
        let need = partial.k;

        if have < need {
            return Ok(InsertOutcome::Stored { have, need });
        }

        // Complete: reconstruct and verify.
        let partial = self.partials.remove(&env.msg_id).expect("present");
        let payload = reconstruct_payload(
            partial.k,
            partial.m,
            partial.total_len,
            &partial.hash,
            partial.shards,
        )?;
        self.note_completed(env.msg_id);
        Ok(InsertOutcome::Complete(payload))
    }

    fn note_completed(&mut self, msg_id: [u8; 16]) {
        if self.completed.insert(msg_id) {
            self.completed_order.push_back(msg_id);
            while self.completed_order.len() > COMPLETED_CACHE {
                if let Some(old) = self.completed_order.pop_front() {
                    self.completed.remove(&old);
                }
            }
        }
    }

    fn enforce_limits(&mut self) {
        // Drop oldest partials while exceeding message count or byte bounds.
        while self.partials.len() >= self.max_messages
            || (self.total_bytes() >= self.max_total_bytes && !self.partials.is_empty())
        {
            let oldest = self
                .partials
                .iter()
                .min_by_key(|(_, p)| p.created_ms)
                .map(|(id, _)| *id);
            match oldest {
                Some(id) => {
                    self.partials.remove(&id);
                }
                None => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + 7) as u8).collect()
    }

    #[test]
    fn envelope_roundtrip_and_size() {
        let (_, shards) = split_payload(b"hello fragment world").unwrap();
        let enc = shards[0].encode();
        assert_eq!(enc.len(), SHARE_ENVELOPE_LEN);
        let dec = ShareEnvelope::decode(&enc).unwrap();
        assert_eq!(dec, shards[0]);
    }

    #[test]
    fn small_payload_roundtrip() {
        let payload = b"hello nyx".to_vec();
        let (_, shards) = split_payload(&payload).unwrap();
        assert_eq!(shards.len(), 2); // k=1 data, m=1 parity
        let mut r = Reassembler::default();
        let mut done = None;
        for (i, s) in shards.iter().enumerate() {
            match r.insert(1000 + i as u64, &s.encode()).unwrap() {
                InsertOutcome::Complete(p) => done = Some(p),
                _ => {}
            }
        }
        assert_eq!(done.unwrap(), payload);
        assert_eq!(r.pending_messages(), 0);
    }

    #[test]
    fn parity_only_reconstructs() {
        let payload = sample_payload(10000); // k=3, m=1
        let (_, shards) = split_payload(&payload).unwrap();
        assert_eq!((shards[0].k, shards[0].m), (3, 1));
        let rs = ReedSolomon::new(3, 1).unwrap();
        let _ = rs;
        let mut r = Reassembler::default();
        // Deliver only shard #3 (the parity shard).
        let out = r.insert(1, &shards[3].encode()).unwrap();
        assert_eq!(out, InsertOutcome::Stored { have: 1, need: 3 });
        // Ah, we need k shards, so add two more but drop one data shard.
        let out = r.insert(2, &shards[1].encode()).unwrap();
        assert!(matches!(out, InsertOutcome::Stored { .. }));
        match r.insert(3, &shards[2].encode()).unwrap() {
            InsertOutcome::Complete(p) => assert_eq!(p, payload),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn drops_up_to_m_shards_and_still_recovers() {
        let payload = sample_payload(20000); // k=5, m=2
        let (_, shards) = split_payload(&payload).unwrap();
        assert_eq!((shards[0].k, shards[0].m), (5, 2));
        for drop in 0..=2usize {
            let mut r = Reassembler::default();
            let mut got = None;
            for (i, s) in shards.iter().enumerate().skip(drop) {
                if let InsertOutcome::Complete(p) = r.insert(10 + i as u64, &s.encode()).unwrap() {
                    got = Some(p);
                }
            }
            assert_eq!(got.unwrap(), payload, "failed when dropping {drop} shards");
        }
        // Dropping 3 shards (more than m=2) must fail.
        let mut r = Reassembler::default();
        let mut complete = false;
        for (i, s) in shards.iter().enumerate().skip(3) {
            if let InsertOutcome::Complete(_) = r.insert(10 + i as u64, &s.encode()).unwrap() {
                complete = true;
            }
        }
        assert!(!complete);
    }

    #[test]
    fn duplicate_shards_are_ignored() {
        let payload = sample_payload(5000); // k=2, m=1 so the first shard does not complete
        let (_, shards) = split_payload(&payload).unwrap();
        let mut r = Reassembler::default();
        assert!(matches!(r.insert(1, &shards[0].encode()).unwrap(), InsertOutcome::Stored { .. }));
        assert_eq!(r.insert(2, &shards[0].encode()).unwrap(), InsertOutcome::Duplicate);
        assert_eq!(r.pending_messages(), 1);
    }

    #[test]
    fn tampered_payload_fails_hash() {
        let payload = sample_payload(6000); // k=2, m=1
        let (_, mut shards) = split_payload(&payload).unwrap();
        shards[0].data[0] ^= 0xff; // corrupt data shard, parity becomes inconsistent
        let mut r = Reassembler::default();
        r.insert(1, &shards[0].encode()).unwrap();
        // Completing with the corrupted shard yields a hash mismatch.
        let res = r.insert(2, &shards[1].encode());
        assert!(res.is_err());
        // Either error is acceptable: hash mismatch (BadMac) or reconstruction failure.
    }

    #[test]
    fn conflicting_parameters_rejected() {
        let (id, shards) = split_payload(&sample_payload(5000)).unwrap();
        let _ = id;
        let mut r = Reassembler::default();
        r.insert(1, &shards[0].encode()).unwrap();
        let mut bad = shards[1].clone();
        bad.total_len += 1;
        assert!(r.insert(2, &bad.encode()).is_err());
    }

    #[test]
    fn ttl_expiry_drops_partials() {
        let (_, shards) = split_payload(&sample_payload(5000)).unwrap(); // k=2, m=1
        let mut r = Reassembler::new(8, 1 << 20, 1000);
        r.insert(0, &shards[0].encode()).unwrap();
        assert_eq!(r.pending_messages(), 1);
        r.gc(999);
        assert_eq!(r.pending_messages(), 1);
        r.gc(1000);
        assert_eq!(r.pending_messages(), 0);
    }

    #[test]
    fn limits_bound_memory() {
        let mut r = Reassembler::new(2, 1 << 30, 60000);
        for _ in 0..5 {
            let (_, shards) = split_payload(&sample_payload(5000)).unwrap();
            r.insert(1, &shards[0].encode()).unwrap();
        }
        assert!(r.pending_messages() <= 2);
    }

    #[test]
    fn max_size_rejected() {
        let huge = vec![0u8; SHARD_DATA_LEN * 240]; // k=240, m=120 → 360 > 255
        assert!(split_payload(&huge).is_err());
        let ok = vec![0u8; SHARD_DATA_LEN * 10]; // k=10, m=5 → 15 shards
        assert!(split_payload(&ok).is_ok());
    }

    #[test]
    fn empty_payload_rejected() {
        assert!(split_payload(b"").is_err());
    }
}
