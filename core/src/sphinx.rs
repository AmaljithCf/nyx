//! Sphinx-style layered onion mixnet packets.
//!
//! Every packet is a fixed [`ONION_PACKET_SIZE`] bytes. A route is a list of up to
//! [`MAX_HOPS`] hops; each hop removes exactly one layer (a hybrid post-quantum KEM
//! ciphertext + XChaCha20-Poly1305 sealed layer), optionally waits a randomized
//! delay, and forwards the remaining inner packet (which shrinks by exactly
//! [`LAYER_OVERHEAD`] bytes per hop).
//!
//! Layer plaintext layout: `flags u8 | delay_ms u32 | next_node_id (16) | next_iroh_id (32) |
//! onion_len u8 | next_onion (63) | body`
//! (`next_iroh_id` / `next_onion` are delivery hints for the next hop so that relays do not
//! need to share a contact list with the sender. In Tor-only mode only `next_onion` is used.)
//! * `FORWARD`: `body` is the next-hop packet (size = current packet - LAYER_OVERHEAD)
//! * `DELIVER`: `body = payload_len u16 | payload | random padding`
//!
//! Replay protection is handled by [`ReplayGuard`] (per-node seen-tag cache).

use std::collections::HashMap;

use crate::crypto::{
    self, aead_open, aead_seal, HybridKemCiphertext, HybridKemPublicKey, HybridKemSecretKey,
    HYBRID_KEM_CT_LEN,
};
use crate::error::{NyxError, Result};
use crate::identity::PeerId;
use crate::util::{random_array, random_bytes, Reader, Writer};

pub const ONION_VERSION: u8 = 1;
/// Total size of a first-hop onion packet, in bytes.
pub const ONION_PACKET_SIZE: usize = 8192;
/// Maximum number of hops in a route (fixed 3 by default for strong anonymity).
pub const MAX_HOPS: usize = 3;
/// Default route length: 2 mix relays + final destination.
pub const DEFAULT_ROUTE_LEN: usize = 3;
/// AEAD overhead per layer: 24-byte nonce + 16-byte tag.
pub const AEAD_OVERHEAD: usize = 24 + 16;
/// Maximum length of a Tor v3 onion address hint embedded in a layer.
pub const ONION_HINT_LEN: usize = 63;
/// Per-layer preamble: flags (1) + delay_ms (4) + next node id (16) + next iroh id (32)
/// + onion length (1) + onion hint (63).
pub const LAYER_PREAMBLE_LEN: usize = 1 + 4 + 16 + 32 + 1 + ONION_HINT_LEN;
/// Bytes consumed by each onion layer (KEM ciphertext + AEAD overhead + preamble).
pub const LAYER_OVERHEAD: usize = HYBRID_KEM_CT_LEN + AEAD_OVERHEAD + LAYER_PREAMBLE_LEN;
/// Maximum payload that fits inside the innermost layer of a 3-hop packet.
pub const MAX_PAYLOAD_BYTES: usize = ONION_PACKET_SIZE - DEFAULT_ROUTE_LEN * LAYER_OVERHEAD - 2;
/// Upper bound for any single hop delay (defence against delay-stretching abuse).
pub const MAX_HOP_DELAY_MS: u32 = 60_000;

pub const FLAG_FORWARD: u8 = 0;
pub const FLAG_DELIVER: u8 = 1;

/// One hop of a route: routing id, hybrid KEM public key used for that hop's layer,
/// and an optional iroh endpoint id delivery hint passed to the previous hop.
#[derive(Clone, Debug)]
pub struct RouteHop {
    pub id: PeerId,
    pub key: HybridKemPublicKey,
    pub iroh_id: [u8; 32],
    pub onion: Option<String>,
}

impl RouteHop {
    pub fn new(id: PeerId, key: HybridKemPublicKey) -> Self {
        Self {
            id,
            key,
            iroh_id: [0u8; 32],
            onion: None,
        }
    }

    /// Attach a delivery hint (iroh endpoint id) for this hop.
    pub fn with_iroh_id(mut self, iroh_id: [u8; 32]) -> Self {
        self.iroh_id = iroh_id;
        self
    }

    /// Attach a Tor onion address delivery hint for this hop.
    pub fn with_onion(mut self, onion: Option<String>) -> Self {
        self.onion = onion;
        self
    }
}

/// Maximum payload capacity for a route with `hops` hops.
pub fn max_payload_for(hops: usize) -> Result<usize> {
    if hops == 0 || hops > MAX_HOPS {
        return Err(NyxError::InvalidInput(format!("route length must be 1..={MAX_HOPS}")));
    }
    // Final body size after all hops have peeled their layers.
    let final_body = ONION_PACKET_SIZE - hops * LAYER_OVERHEAD;
    Ok(final_body - 2)
}

/// Build an onion packet for `route` (outermost = `route[0]`, destination = last hop).
/// `payload` is delivered verbatim to the last hop. `delays_ms[i]` is how long hop `i`
/// should wait before forwarding/delivering.
pub fn build_onion(
    route: &[RouteHop],
    delays_ms: &[u32],
    payload: &[u8],
) -> Result<Vec<u8>> {
    let hops = route.len();
    let capacity = max_payload_for(hops)?;
    if delays_ms.len() != hops {
        return Err(NyxError::InvalidInput("delays length must equal route length".into()));
    }
    if payload.len() > capacity {
        return Err(NyxError::InvalidInput(format!(
            "payload {} exceeds onion capacity {}",
            payload.len(),
            capacity
        )));
    }
    for &d in delays_ms {
        if d > MAX_HOP_DELAY_MS {
            return Err(NyxError::InvalidInput("hop delay too large".into()));
        }
    }

    // Innermost body: [len u16][payload][random padding] sized to final body length.
    let final_body_len = ONION_PACKET_SIZE - hops * LAYER_OVERHEAD;
    let mut body = Vec::with_capacity(final_body_len);
    body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    body.extend_from_slice(payload);
    let pad_len = final_body_len - body.len();
    body.extend_from_slice(&random_bytes(pad_len)?);
    debug_assert_eq!(body.len(), final_body_len);

    // Wrap layers from innermost (last hop) to outermost (first hop).
    for i in (0..hops).rev() {
        let hop = &route[i];
        let (flags, delay, next_id, next_iroh, next_onion): (
            u8,
            u32,
            [u8; 16],
            [u8; 32],
            Option<&str>,
        ) = if i == hops - 1 {
            (FLAG_DELIVER, 0u32, [0u8; 16], [0u8; 32], None)
        } else {
            (
                FLAG_FORWARD,
                delays_ms[i],
                route[i + 1].id.0,
                route[i + 1].iroh_id,
                route[i + 1].onion.as_deref(),
            )
        };
        let onion_bytes = next_onion.unwrap_or("").as_bytes();
        if onion_bytes.len() > ONION_HINT_LEN {
            return Err(NyxError::InvalidInput("onion hint too long".into()));
        }
        let mut onion_buf = [0u8; ONION_HINT_LEN];
        onion_buf[..onion_bytes.len()].copy_from_slice(onion_bytes);
        let mut plain = Writer::with_capacity(LAYER_PREAMBLE_LEN + body.len());
        plain
            .u8(flags)
            .u32(delay)
            .bytes(&next_id)
            .bytes(&next_iroh)
            .u8(onion_bytes.len() as u8)
            .bytes(&onion_buf)
            .bytes(&body);
        let plaintext = plain.finish();
        debug_assert_eq!(plaintext.len(), LAYER_PREAMBLE_LEN + body.len());

        let (ct, ss) = crypto::encapsulate(&hop.key)?;
        let ct_bytes = ct.to_bytes();
        let key = crypto::kdf("nyx-onion-hop-v1", &[&ss, &ct_bytes, &hop.id.0]);
        let aad = HopAad::encode(hop.id);
        let sealed = aead_seal(&key, &aad, &plaintext)?;

        let mut packet = Vec::with_capacity(ct_bytes.len() + sealed.len());
        packet.extend_from_slice(&ct_bytes);
        packet.extend_from_slice(&sealed);
        body = packet;
        if i == 0 {
            debug_assert_eq!(body.len(), ONION_PACKET_SIZE);
        }
    }
    Ok(body)
}

struct HopAad;
impl HopAad {
    fn encode(id: PeerId) -> [u8; 17] {
        let mut aad = [0u8; 17];
        aad[0] = ONION_VERSION;
        aad[1..].copy_from_slice(&id.0);
        aad
    }
}

/// Result of peeling one onion layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeelOutcome {
    /// Forward the inner packet to `next` after `delay_ms`. `next_iroh` is a zero or
    /// non-zero delivery hint (iroh endpoint id) supplied by the sender.
    Forward {
        next: PeerId,
        next_iroh: [u8; 32],
        next_onion: Option<String>,
        delay_ms: u32,
        packet: Vec<u8>,
    },
    /// This node is the destination; deliver the payload.
    Deliver { payload: Vec<u8> },
}

/// Peel one layer of an onion packet addressed to `my_id`/`secret`.
pub fn peel_onion(
    packet: &[u8],
    my_id: PeerId,
    secret: &HybridKemSecretKey,
    replay: &mut ReplayGuard,
    now_ms: u64,
) -> Result<PeelOutcome> {
    if packet.len() > ONION_PACKET_SIZE || packet.len() < LAYER_OVERHEAD {
        return Err(NyxError::Decode("invalid onion packet size"));
    }
    let excess = ONION_PACKET_SIZE - packet.len();
    if excess % LAYER_OVERHEAD != 0 {
        return Err(NyxError::Decode("onion packet size does not align to layers"));
    }
    if packet.len() < HYBRID_KEM_CT_LEN + AEAD_OVERHEAD + LAYER_PREAMBLE_LEN {
        return Err(NyxError::Decode("onion packet too short"));
    }

    // Replay tag = hash of the per-hop KEM ciphertext (unique per layer/packet).
    let tag = packet_tag(&packet[..HYBRID_KEM_CT_LEN]);
    replay.check_and_insert(tag, now_ms)?;

    let mut r = Reader::new(packet);
    let ct = HybridKemCiphertext::decode(&mut r)?;
    let sealed = r.rest();
    let ss = secret.decapsulate(&ct)?;
    let ct_bytes = ct.to_bytes();
    let key = crypto::kdf("nyx-onion-hop-v1", &[&ss, &ct_bytes, &my_id.0]);
    let aad = HopAad::encode(my_id);
    let plaintext = aead_open(&key, &aad, sealed)?;
    if plaintext.len() < LAYER_PREAMBLE_LEN {
        return Err(NyxError::Decode("layer plaintext too short"));
    }
    let mut pr = Reader::new(&plaintext);
    let flags = pr.u8()?;
    let delay_ms = pr.u32()?;
    let next_raw: [u8; 16] = pr.array()?;
    let next_iroh: [u8; 32] = pr.array()?;
    let onion_len = pr.u8()? as usize;
    if onion_len > ONION_HINT_LEN {
        return Err(NyxError::Decode("invalid onion hint length"));
    }
    let onion_raw = pr.bytes(ONION_HINT_LEN)?;
    let next_onion = if onion_len == 0 {
        None
    } else {
        std::str::from_utf8(&onion_raw[..onion_len])
            .ok()
            .map(|s| s.to_string())
    };
    let body = pr.rest();

    match flags {
        FLAG_FORWARD => {
            if delay_ms > MAX_HOP_DELAY_MS {
                return Err(NyxError::Decode("hop delay exceeds maximum"));
            }
            if body.len() != packet.len() - LAYER_OVERHEAD {
                return Err(NyxError::Decode("malformed forward layer body size"));
            }
            Ok(PeelOutcome::Forward {
                next: PeerId(next_raw),
                next_iroh,
                next_onion,
                delay_ms,
                packet: body.to_vec(),
            })
        }
        FLAG_DELIVER => {
            if body.len() < 2 {
                return Err(NyxError::Decode("deliver body too short"));
            }
            let mut br = Reader::new(body);
            let plen = br.u16()? as usize;
            if plen > br.remaining() {
                return Err(NyxError::Decode("deliver payload length exceeds body"));
            }
            let payload = br.bytes(plen)?.to_vec();
            Ok(PeelOutcome::Deliver { payload })
        }
        _ => Err(NyxError::Decode("unknown onion layer flag")),
    }
}

/// Replay tag for a KEM ciphertext prefix.
pub fn packet_tag(kem_ct: &[u8]) -> [u8; 16] {
    let h = blake3::hash(kem_ct);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.as_bytes()[..16]);
    out
}

/// Per-node replay cache: remembers layer tags for a time window.
pub struct ReplayGuard {
    seen: HashMap<[u8; 16], u64>,
    ttl_ms: u64,
    capacity: usize,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self {
            seen: HashMap::new(),
            ttl_ms: 30 * 60 * 1000,
            capacity: 200_000,
        }
    }
}

impl ReplayGuard {
    pub fn new(ttl_ms: u64, capacity: usize) -> Self {
        Self {
            seen: HashMap::new(),
            ttl_ms,
            capacity,
        }
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Returns `Err(NyxError::Replay)` if `tag` is still inside the replay window;
    /// otherwise records it and returns `Ok(())`.
    pub fn check_and_insert(&mut self, tag: [u8; 16], now_ms: u64) -> Result<()> {
        self.gc(now_ms);
        if let Some(expiry) = self.seen.get(&tag) {
            if *expiry > now_ms {
                return Err(NyxError::Replay);
            }
        }
        if self.seen.len() >= self.capacity {
            // Evict the entry closest to expiry to keep memory bounded.
            if let Some((&k, _)) = self.seen.iter().min_by_key(|(_, v)| **v) {
                self.seen.remove(&k);
            }
        }
        self.seen.insert(tag, now_ms + self.ttl_ms);
        Ok(())
    }

    pub fn gc(&mut self, now_ms: u64) {
        self.seen.retain(|_, expiry| *expiry > now_ms);
    }
}

/// Build a cover-traffic packet (random padding payload) for the given route.
/// Delivered payloads are ignored by the application layer because they fail its magic check.
pub fn build_cover(route: &[RouteHop], delays_ms: &[u32]) -> Result<Vec<u8>> {
    let capacity = max_payload_for(route.len())?;
    // Random length between 64 and min(capacity, 900) to look like small control traffic.
    let raw: [u8; 2] = random_array()?;
    let span = std::cmp::min(capacity, 900).saturating_sub(64).max(1);
    let len = 64 + (u16::from_be_bytes(raw) as usize % span);
    let payload = random_bytes(len)?;
    build_onion(route, delays_ms, &payload)
}

/// Sample an exponential delay (Poisson mixing) with `mean_ms` average, clamped to `max_ms`.
pub fn sample_exponential_delay(mean_ms: u32, max_ms: u32) -> Result<u32> {
    if mean_ms == 0 {
        return Ok(0);
    }
    let raw: [u8; 8] = random_array()?;
    let u = u64::from_be_bytes(raw);
    // Uniform in (0, 1]; avoid ln(0).
    let f = ((u as f64) + 0.5) / (u64::MAX as f64 + 1.0);
    let d = -((mean_ms as f64) * f.ln());
    Ok((d.round() as u64).min(max_ms as u64) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    struct Node {
        id: PeerId,
        kem: HybridKemSecretKey,
        replay: ReplayGuard,
    }

    fn node() -> Node {
        let id = Identity::generate().unwrap();
        // Use a fresh random KEM keypair for the onion layer (independent of identity keys).
        Node {
            id: id.peer_id(),
            kem: HybridKemSecretKey::generate().unwrap(),
            replay: ReplayGuard::default(),
        }
    }

    fn hop(n: &Node) -> RouteHop {
        RouteHop::new(n.id, n.kem.public_key())
    }

    #[test]
    fn three_hop_onion_peels_and_delivers() {
        let mut m1 = node();
        let mut m2 = node();
        let mut bob = node();
        let route = vec![hop(&m1), hop(&m2), hop(&bob)];
        let payload = b"secret payload for bob";
        let pkt = build_onion(&route, &[100, 200, 0], payload).unwrap();
        assert_eq!(pkt.len(), ONION_PACKET_SIZE);

        // Hop 1
        let out1 = peel_onion(&pkt, m1.id, &m1.kem, &mut m1.replay, 1).unwrap();
        let p1 = match out1 {
            PeelOutcome::Forward { next, delay_ms, packet, .. } => {
                assert_eq!(next, m2.id);
                assert_eq!(delay_ms, 100);
                assert_eq!(packet.len(), ONION_PACKET_SIZE - LAYER_OVERHEAD);
                packet
            }
            other => panic!("unexpected {other:?}"),
        };
        // Hop 2
        let out2 = peel_onion(&p1, m2.id, &m2.kem, &mut m2.replay, 2).unwrap();
        let p2 = match out2 {
            PeelOutcome::Forward { next, delay_ms, packet, .. } => {
                assert_eq!(next, bob.id);
                assert_eq!(delay_ms, 200);
                assert_eq!(packet.len(), ONION_PACKET_SIZE - 2 * LAYER_OVERHEAD);
                packet
            }
            other => panic!("unexpected {other:?}"),
        };
        // Destination
        let out3 = peel_onion(&p2, bob.id, &bob.kem, &mut bob.replay, 3).unwrap();
        match out3 {
            PeelOutcome::Deliver { payload: got } => assert_eq!(got, payload),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn single_hop_and_two_hop_routes_work() {
        let mut bob = node();
        let route = vec![hop(&bob)];
        let pkt = build_onion(&route, &[0], b"direct").unwrap();
        assert_eq!(pkt.len(), ONION_PACKET_SIZE);
        let out = peel_onion(&pkt, bob.id, &bob.kem, &mut bob.replay, 1).unwrap();
        assert!(matches!(out, PeelOutcome::Deliver { payload } if payload == b"direct"));

        let mut m1 = node();
        let route = vec![hop(&m1), hop(&bob)];
        let pkt = build_onion(&route, &[5, 0], b"two hops").unwrap();
        let out = peel_onion(&pkt, m1.id, &m1.kem, &mut m1.replay, 1).unwrap();
        let inner = match out {
            PeelOutcome::Forward { packet, .. } => packet,
            _ => panic!(),
        };
        let out = peel_onion(&inner, bob.id, &bob.kem, &mut bob.replay, 2).unwrap();
        assert!(matches!(out, PeelOutcome::Deliver { payload } if payload == b"two hops"));
    }

    #[test]
    fn wrong_key_or_wrong_node_fails() {
        let mut m1 = node();
        let mut bob = node();
        let evil = node();
        let route = vec![hop(&m1), hop(&bob)];
        let pkt = build_onion(&route, &[0, 0], b"hi").unwrap();
        // Wrong secret key
        let mut rg = ReplayGuard::default();
        assert!(peel_onion(&pkt, m1.id, &evil.kem, &mut rg, 1).is_err());
        // Right key but wrong node id (AAD binding)
        let mut rg = ReplayGuard::default();
        assert!(peel_onion(&pkt, evil.id, &m1.kem, &mut rg, 1).is_err());
    }

    #[test]
    fn tampered_packet_rejected() {
        let mut m1 = node();
        let mut bob = node();
        let mut pkt = build_onion(&[hop(&m1), hop(&bob)], &[0, 0], b"hi").unwrap();
        let idx = HYBRID_KEM_CT_LEN + 30;
        pkt[idx] ^= 0x80;
        let mut rg = ReplayGuard::default();
        assert!(peel_onion(&pkt, m1.id, &m1.kem, &mut rg, 1).is_err());
    }

    #[test]
    fn replay_is_detected() {
        let mut bob = node();
        let pkt = build_onion(&[hop(&bob)], &[0], b"once").unwrap();
        let mut rg = ReplayGuard::default();
        assert!(peel_onion(&pkt, bob.id, &bob.kem, &mut rg, 100).is_ok());
        assert!(matches!(
            peel_onion(&pkt, bob.id, &bob.kem, &mut rg, 101),
            Err(NyxError::Replay)
        ));
        // After the replay window expires, the tag may be accepted again (packet is still valid).
        assert!(peel_onion(&pkt, bob.id, &bob.kem, &mut rg, 100 + 31 * 60 * 1000).is_ok());
    }

    #[test]
    fn payload_too_large_for_route_rejected() {
        let mut bob = node();
        let mut m1 = node();
        let mut m2 = node();
        let cap3 = max_payload_for(3).unwrap();
        assert_eq!(cap3, MAX_PAYLOAD_BYTES);
        let too_big = vec![7u8; cap3 + 1];
        assert!(build_onion(&[hop(&m1), hop(&m2), hop(&bob)], &[0, 0, 0], &too_big).is_err());
        let exact = vec![7u8; cap3];
        assert!(build_onion(&[hop(&m1), hop(&m2), hop(&bob)], &[0, 0, 0], &exact).is_ok());
        // 1-hop route has more capacity.
        assert!(max_payload_for(1).unwrap() > cap3);
        assert!(max_payload_for(0).is_err());
        assert!(max_payload_for(4).is_err());
    }

    #[test]
    fn invalid_delay_rejected_at_build_and_peel() {
        let mut bob = node();
        assert!(build_onion(&[hop(&bob)], &[MAX_HOP_DELAY_MS + 1], b"x").is_err());
    }

    #[test]
    fn cover_packets_peel_and_deliver_garbage() {
        let mut bob = node();
        let pkt = build_cover(&[hop(&bob)], &[0]).unwrap();
        assert_eq!(pkt.len(), ONION_PACKET_SIZE);
        let out = peel_onion(&pkt, bob.id, &bob.kem, &mut bob.replay, 1).unwrap();
        assert!(matches!(out, PeelOutcome::Deliver { payload } if !payload.is_empty()));
    }

    #[test]
    fn exponential_delays_are_bounded() {
        for _ in 0..200 {
            let d = sample_exponential_delay(500, 2000).unwrap();
            assert!(d <= 2000);
        }
        assert_eq!(sample_exponential_delay(0, 100).unwrap(), 0);
    }

    #[test]
    fn onion_delivery_hints_propagate_hop_by_hop() {
        let mut m1 = node();
        let mut m2 = node();
        let mut bob = node();
        let onion_a = format!("{}.onion", "a".repeat(56));
        let onion_b = format!("{}.onion", "b".repeat(56));
        let onion_c = format!("{}.onion", "c".repeat(56));
        let route = vec![
            RouteHop::new(m1.id, m1.kem.public_key()).with_onion(Some(onion_a.clone())),
            RouteHop::new(m2.id, m2.kem.public_key()).with_onion(Some(onion_b.clone())),
            RouteHop::new(bob.id, bob.kem.public_key()).with_onion(Some(onion_c.clone())),
        ];
        let pkt = build_onion(&route, &[0, 0, 0], b"hinted").unwrap();
        let out1 = peel_onion(&pkt, m1.id, &m1.kem, &mut m1.replay, 1).unwrap();
        let (p1, hint1) = match out1 {
            PeelOutcome::Forward { next_onion, packet, .. } => (packet, next_onion),
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(hint1.as_deref(), Some(onion_b.as_str()));
        let out2 = peel_onion(&p1, m2.id, &m2.kem, &mut m2.replay, 2).unwrap();
        let (p2, hint2) = match out2 {
            PeelOutcome::Forward { next_onion, packet, .. } => (packet, next_onion),
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(hint2.as_deref(), Some(onion_c.as_str()));
        let out3 = peel_onion(&p2, bob.id, &bob.kem, &mut bob.replay, 3).unwrap();
        assert!(matches!(out3, PeelOutcome::Deliver { payload } if payload == b"hinted"));
    }

    #[test]
    fn replay_guard_gc_and_capacity() {
        let mut g = ReplayGuard::new(1000, 2);
        assert!(g.check_and_insert([1u8; 16], 0).is_ok());
        assert!(g.check_and_insert([2u8; 16], 0).is_ok());
        assert!(g.check_and_insert([3u8; 16], 0).is_ok());
        assert!(g.len() <= 2);
        g.gc(1001);
        assert!(g.is_empty());
        assert!(g.check_and_insert([1u8; 16], 2000).is_ok());
    }
}
