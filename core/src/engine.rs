//! Transport-agnostic Nyx node engine.
//!
//! The engine is a pure state machine: it consumes inbound onion packets and produces
//! outbound packets (with optional per-hop delays) plus an event queue. Networking
//! (iroh / Tor / local simulation) is driven by the caller, which makes the same engine
//! testable end-to-end with an in-memory simulated mixnet and usable behind JNI.
//!
//! Send path:
//!   text -> ChatMessage -> ratchet encrypt -> fragment (Reed-Solomon) -> per-shard
//!   Sphinx onion (source-routed over 1..=3 contacts) -> outbound packet.
//!
//! Receive path:
//!   onion peel (deliver / forward with delay) -> reassembly -> ratchet decrypt/accept
//!   -> ChatMessage -> event.

use std::collections::{BTreeMap, HashSet, VecDeque};

use crate::error::{NyxError, Result};
use crate::fragment::{split_payload, InsertOutcome, Reassembler, SHARE_ENVELOPE_LEN};
use crate::identity::{ContactCard, Identity, PeerId};
use crate::message::ChatMessage;
use crate::ratchet::{RatchetMessage, Session};
use crate::sphinx::{
    build_cover, build_onion, peel_onion, sample_exponential_delay, PeelOutcome, ReplayGuard,
    RouteHop, MAX_HOPS,
};
use crate::util::{random_array, Reader, Writer};

/// Default maximum route length (mix relays + destination).
pub const DEFAULT_MAX_ROUTE_HOPS: usize = 3;
/// Upper bound on retired session ids remembered per engine.
const MAX_RETIRED_SESSIONS: usize = 4096;

/// Engine tuning knobs.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// Maximum onion route length. 1 = direct only; 3 = two mix relays + destination.
    pub max_route_hops: usize,
    /// Mean per-hop mixing delay in milliseconds (exponential distribution).
    pub hop_delay_mean_ms: u32,
    /// Hard cap on per-hop delay.
    pub hop_delay_max_ms: u32,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            max_route_hops: DEFAULT_MAX_ROUTE_HOPS,
            hop_delay_mean_ms: 400,
            hop_delay_max_ms: 5_000,
        }
    }
}

/// One packet the caller must transmit to peer `to`. `delay_ms` is how long to wait
/// before handing it to the transport (mixing delay chosen by the previous hop).
#[derive(Clone, Debug)]
pub struct Outbound {
    pub to: PeerId,
    pub packet: Vec<u8>,
    pub delay_ms: u32,
    /// Optional iroh endpoint id delivery hint for the next hop (from the onion layer or
    /// from the sender's route). Lets relays forward without a shared contact list.
    pub next_iroh: Option<[u8; 32]>,
    /// Optional Tor onion address delivery hint for the next hop (Tor-only/anonymity mode).
    pub next_onion: Option<String>,
}

/// Result of queuing a text message.
#[derive(Clone, Debug)]
pub struct SendReport {
    pub msg_id: [u8; 16],
    pub to: PeerId,
    pub session_id: [u8; 16],
    pub outbound: Vec<Outbound>,
}

/// Events emitted by the engine for the UI / persistence layer (also mirrored over JNI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    MessageSent {
        to: PeerId,
        msg_id: [u8; 16],
        timestamp_ms: u64,
        text: String,
    },
    MessageReceived {
        from: PeerId,
        msg_id: [u8; 16],
        timestamp_ms: u64,
        received_at_ms: u64,
        kind: u8,
        text: String,
    },
    SessionEstablished {
        peer: PeerId,
        session_id: [u8; 16],
    },
    ContactAdded {
        peer: PeerId,
        name: String,
    },
    ContactRemoved {
        peer: PeerId,
    },
}

/// Serializable engine state (contacts + ratchet sessions) for encrypted persistence.
#[derive(Clone, Debug, Default)]
pub struct PersistedState {
    /// Contact cards as `nyx1.` invite strings.
    pub contacts: Vec<String>,
    /// Ratchet sessions serialized with [`Session::to_bytes`].
    pub sessions: Vec<Vec<u8>>,
    /// Retired session ids (replay/replacement protection across restarts).
    pub retired_session_ids: Vec<[u8; 16]>,
}

impl PersistedState {
    /// Encode the state into a compact binary blob for encrypted storage on the device.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(1024);
        w.bytes(b"NYXP").u8(1);
        w.u32(self.contacts.len() as u32);
        for c in &self.contacts {
            let _ = w.long_bytes(c.as_bytes());
        }
        w.u32(self.sessions.len() as u32);
        for s in &self.sessions {
            let _ = w.long_bytes(s);
        }
        w.u32(self.retired_session_ids.len() as u32);
        for id in &self.retired_session_ids {
            w.bytes(id);
        }
        w.finish()
    }

    /// Decode a blob produced by [`PersistedState::encode`].
    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        if r.bytes(4)? != b"NYXP" {
            return Err(NyxError::Decode("bad persisted state magic"));
        }
        if r.u8()? != 1 {
            return Err(NyxError::Decode("unsupported persisted state version"));
        }
        let nc = r.u32()? as usize;
        if nc > 100_000 {
            return Err(NyxError::Decode("too many persisted contacts"));
        }
        let mut contacts = Vec::with_capacity(nc);
        for _ in 0..nc {
            let b = r.long_bytes()?;
            let s = String::from_utf8(b.to_vec())
                .map_err(|_| NyxError::Decode("contact invite is not UTF-8"))?;
            contacts.push(s);
        }
        let ns = r.u32()? as usize;
        if ns > 100_000 {
            return Err(NyxError::Decode("too many persisted sessions"));
        }
        let mut sessions = Vec::with_capacity(ns);
        for _ in 0..ns {
            sessions.push(r.long_bytes()?.to_vec());
        }
        let nr = r.u32()? as usize;
        if nr > 1_000_000 {
            return Err(NyxError::Decode("too many retired session ids"));
        }
        let mut retired_session_ids = Vec::with_capacity(nr);
        for _ in 0..nr {
            retired_session_ids.push(r.array()?);
        }
        r.expect_end()?;
        Ok(Self {
            contacts,
            sessions,
            retired_session_ids,
        })
    }
}

/// A Nyx node: identity, contacts, sessions, mixnet handling and event queue.
pub struct Engine {
    identity: Identity,
    card: ContactCard,
    contacts: BTreeMap<PeerId, ContactCard>,
    sessions: BTreeMap<PeerId, Session>,
    retired_session_ids: HashSet<[u8; 16]>,
    reassembler: Reassembler,
    replay: ReplayGuard,
    events: VecDeque<Event>,
    config: EngineConfig,
}

impl Engine {
    /// Create an engine. `card` must be a valid self-signed card for `identity`.
    pub fn new(identity: Identity, card: ContactCard, config: EngineConfig) -> Result<Self> {
        card.verify()?;
        if card.peer_id != identity.peer_id() {
            return Err(NyxError::InvalidInput(
                "contact card does not belong to this identity".into(),
            ));
        }
        let max = config.max_route_hops.clamp(1, MAX_HOPS);
        let config = EngineConfig {
            max_route_hops: max,
            ..config
        };
        Ok(Self {
            identity,
            card,
            contacts: BTreeMap::new(),
            sessions: BTreeMap::new(),
            retired_session_ids: HashSet::new(),
            reassembler: Reassembler::default(),
            replay: ReplayGuard::default(),
            events: VecDeque::new(),
            config,
        })
    }

    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    pub fn peer_id(&self) -> PeerId {
        self.identity.peer_id()
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn card(&self) -> &ContactCard {
        &self.card
    }

    /// Replace the self-signed contact card (e.g. after a name/relay change).
    pub fn set_card(&mut self, card: ContactCard) -> Result<()> {
        card.verify()?;
        if card.peer_id != self.identity.peer_id() {
            return Err(NyxError::InvalidInput(
                "contact card does not belong to this identity".into(),
            ));
        }
        self.card = card;
        Ok(())
    }

    pub fn contacts(&self) -> impl Iterator<Item = &ContactCard> {
        self.contacts.values()
    }

    pub fn contact(&self, peer: PeerId) -> Option<&ContactCard> {
        self.contacts.get(&peer)
    }

    pub fn contact_count(&self) -> usize {
        self.contacts.len()
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn events_len(&self) -> usize {
        self.events.len()
    }

    /// Add or update a contact from a `nyx1.` invite string.
    pub fn add_contact_invite(&mut self, invite: &str, _now_ms: u64) -> Result<ContactCard> {
        let card = ContactCard::from_invite_string(invite)?;
        self.add_contact(card.clone())?;
        Ok(card)
    }

    /// Add or update a contact from an already-parsed (and verified) card.
    pub fn add_contact(&mut self, card: ContactCard) -> Result<()> {
        card.verify()?;
        if card.peer_id == self.identity.peer_id() {
            return Err(NyxError::InvalidInput("cannot add yourself as a contact".into()));
        }
        let name = card.name.clone();
        let peer = card.peer_id;
        let changed = match self.contacts.get(&peer) {
            Some(old) => old.to_invite_string() != card.to_invite_string(),
            None => true,
        };
        self.contacts.insert(peer, card);
        if changed {
            self.events.push_back(Event::ContactAdded { peer, name });
        }
        Ok(())
    }

    /// Remove a contact and any session with them.
    pub fn remove_contact(&mut self, peer: PeerId) -> bool {
        let removed = self.contacts.remove(&peer).is_some();
        if let Some(s) = self.sessions.remove(&peer) {
            self.retire(s.session_id);
        }
        if removed {
            self.events.push_back(Event::ContactRemoved { peer });
        }
        removed
    }

    /// Pop the next UI/persistence event, if any.
    pub fn pop_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Queue a cover-traffic packet addressed to a random contact over a random route.
    /// Returns an empty vector when there are no contacts.
    pub fn cover_traffic(&mut self, now_ms: u64) -> Result<Vec<Outbound>> {
        let _ = now_ms;
        if self.contacts.is_empty() {
            return Ok(Vec::new());
        }
        let raw: [u8; 8] = random_array()?;
        let idx = (u64::from_be_bytes(raw) as usize) % self.contacts.len();
        let dest = self.contacts.keys().nth(idx).copied().ok_or(NyxError::UnknownPeer)?;
        let route = self.route_to(dest)?;
        let delays = self.delays_for(route.len())?;
        let packet = build_cover(&route, &delays)?;
        Ok(vec![Outbound {
            to: route[0].id,
            packet,
            delay_ms: 0,
            next_iroh: Some(route[0].iroh_id),
            next_onion: route[0].onion.clone(),
        }])
    }

    /// Encrypt and split a text message to `to`, returning packets to transmit.
    pub fn send_text(&mut self, to: PeerId, text: &str, now_ms: u64) -> Result<SendReport> {
        let msg = ChatMessage::text(text, now_ms)?;
        let encoded = msg.encode()?;
        self.send_encoded(to, msg.msg_id, &encoded, now_ms, text.to_string(), true)
    }

    /// Send a raw control payload (still encrypted and fragmented). Used internally / tests.
    pub fn send_control(&mut self, to: PeerId, body: &[u8], now_ms: u64) -> Result<SendReport> {
        let msg = ChatMessage {
            msg_id: random_array()?,
            timestamp_ms: now_ms,
            kind: crate::message::KIND_CONTROL,
            body: body.to_vec(),
        };
        let encoded = msg.encode()?;
        self.send_encoded(
            to,
            msg.msg_id,
            &encoded,
            now_ms,
            format!("[control {} bytes]", body.len()),
            false,
        )
    }

    fn send_encoded(
        &mut self,
        to: PeerId,
        msg_id: [u8; 16],
        encoded: &[u8],
        now_ms: u64,
        display_text: String,
        emit_sent: bool,
    ) -> Result<SendReport> {
        let _ = now_ms;
        if !self.contacts.contains_key(&to) {
            return Err(NyxError::UnknownPeer);
        }
        if to == self.identity.peer_id() {
            return Err(NyxError::InvalidInput("cannot send to yourself".into()));
        }

        // Ratchet encrypt (creating the session lazily as initiator).
        if !self.sessions.contains_key(&to) {
            let card = self.contacts.get(&to).ok_or(NyxError::UnknownPeer)?.clone();
            let secs = now_ms / 1000;
            let session = Session::initiator(&self.identity, &card, secs)?;
            self.sessions.insert(to, session);
        }
        let session = self.sessions.get_mut(&to).ok_or(NyxError::UnknownPeer)?;
        let session_id = session.session_id;
        let ratchet_msg = session.encrypt(encoded)?;
        let blob = ratchet_msg.encode();

        // Fragment with Reed-Solomon erasure coding.
        let (_frag_id, shards) = split_payload(&blob)?;
        let mut outbound = Vec::with_capacity(shards.len());
        for shard in &shards {
            let env = shard.encode();
            debug_assert_eq!(env.len(), SHARE_ENVELOPE_LEN);
            let route = self.route_to(to)?;
            let delays = self.delays_for(route.len())?;
            let packet = build_onion(&route, &delays, &env)?;
            outbound.push(Outbound {
                to: route[0].id,
                packet,
                delay_ms: 0,
                next_iroh: Some(route[0].iroh_id),
                next_onion: route[0].onion.clone(),
            });
        }

        if emit_sent {
            self.events.push_back(Event::MessageSent {
                to,
                msg_id,
                timestamp_ms: self.events_timestamp(now_ms),
                text: display_text,
            });
        }
        Ok(SendReport {
            msg_id,
            to,
            session_id,
            outbound,
        })
    }

    fn events_timestamp(&self, now_ms: u64) -> u64 {
        now_ms
    }

    /// Handle one inbound onion packet. Returns packets to forward (if this node is a
    /// relay) or an empty vector. Garbage/cover payloads are silently dropped.
    pub fn handle_packet(&mut self, packet: &[u8], now_ms: u64) -> Result<Vec<Outbound>> {
        let outcome = peel_onion(
            packet,
            self.identity.peer_id(),
            self.identity.kem_secret(),
            &mut self.replay,
            now_ms,
        )?;
        match outcome {
            PeelOutcome::Forward {
                next,
                next_iroh,
                next_onion,
                delay_ms,
                packet,
            } => {
                if next == self.identity.peer_id() {
                    return Err(NyxError::Decode("onion routes back to this node".into()));
                }
                Ok(vec![Outbound {
                    to: next,
                    packet,
                    delay_ms,
                    next_iroh: if next_iroh == [0u8; 32] {
                        None
                    } else {
                        Some(next_iroh)
                    },
                    next_onion,
                }])
            }
            PeelOutcome::Deliver { payload } => {
                self.handle_delivered_payload(&payload, now_ms)?;
                Ok(Vec::new())
            }
        }
    }

    fn handle_delivered_payload(&mut self, payload: &[u8], now_ms: u64) -> Result<()> {
        match self.reassembler.insert(now_ms, payload) {
            Ok(InsertOutcome::Complete(blob)) => self.process_encrypted_blob(&blob, now_ms),
            // Stored partial, duplicate, or garbage (e.g. cover traffic): nothing to emit.
            Ok(_) | Err(_) => Ok(()),
        }
    }

    fn process_encrypted_blob(&mut self, blob: &[u8], now_ms: u64) -> Result<()> {
        let rm = RatchetMessage::decode(blob)?;

        // Existing session with this id?
        if let Some(peer) = self
            .sessions
            .iter()
            .find(|(_, s)| s.session_id == rm.session_id)
            .map(|(p, _)| *p)
        {
            let plaintext = {
                let session = self.sessions.get_mut(&peer).ok_or(NyxError::UnknownPeer)?;
                session.decrypt(&rm)?
            };
            return self.emit_chat(peer, &plaintext, now_ms);
        }

        // Otherwise it must be a signed session init from a known contact.
        let init = rm
            .header
            .init
            .as_ref()
            .ok_or(NyxError::Decode("message for unknown session without init"))?;
        if self.retired_session_ids.contains(&rm.session_id) {
            return Err(NyxError::Replay);
        }
        let sender = PeerId(init.sender);
        if sender == self.identity.peer_id() {
            return Err(NyxError::InvalidInput("session init from self".into()));
        }
        let card = self
            .contacts
            .get(&sender)
            .ok_or(NyxError::UnknownPeer)?
            .clone();
        let (session, plaintext) = Session::accept(&self.identity, &card, &rm)?;
        let session_id = session.session_id;
        if let Some(old) = self.sessions.insert(sender, session) {
            if old.session_id != session_id {
                self.retire(old.session_id);
            }
        }
        self.events.push_back(Event::SessionEstablished {
            peer: sender,
            session_id,
        });
        self.emit_chat(sender, &plaintext, now_ms)
    }

    fn retire(&mut self, session_id: [u8; 16]) {
        if self.retired_session_ids.len() >= MAX_RETIRED_SESSIONS {
            // Drop an arbitrary old entry to keep memory bounded.
            if let Some(victim) = self.retired_session_ids.iter().next().copied() {
                self.retired_session_ids.remove(&victim);
            }
        }
        self.retired_session_ids.insert(session_id);
    }

    fn emit_chat(&mut self, from: PeerId, plaintext: &[u8], now_ms: u64) -> Result<()> {
        let msg = ChatMessage::decode(plaintext)?;
        let text = match msg.as_text() {
            Some(t) => t,
            None => String::from_utf8_lossy(&msg.body).into_owned(),
        };
        self.events.push_back(Event::MessageReceived {
            from,
            msg_id: msg.msg_id,
            timestamp_ms: msg.timestamp_ms,
            received_at_ms: now_ms,
            kind: msg.kind,
            text,
        });
        Ok(())
    }

    /// Build a source route to `dest`: up to `max_route_hops - 1` random relay contacts
    /// followed by the destination.
    fn route_to(&self, dest: PeerId) -> Result<Vec<RouteHop>> {
        let dest_card = self.contacts.get(&dest).ok_or(NyxError::UnknownPeer)?;
        let mut relays: Vec<&ContactCard> = self
            .contacts
            .values()
            .filter(|c| c.peer_id != dest && c.peer_id != self.identity.peer_id())
            .collect();
        // Fisher-Yates shuffle with OS randomness.
        for i in (1..relays.len()).rev() {
            let raw: [u8; 8] = random_array()?;
            let j = (u64::from_be_bytes(raw) as usize) % (i + 1);
            relays.swap(i, j);
        }
        let max_relays = self.config.max_route_hops.saturating_sub(1);
        let mut route: Vec<RouteHop> = relays
            .into_iter()
            .take(max_relays)
            .map(|c| {
                RouteHop::new(c.peer_id, c.kem_key.clone())
                    .with_iroh_id(c.iroh_id)
                    .with_onion(c.onion.clone())
            })
            .collect();
        route.push(
            RouteHop::new(dest, dest_card.kem_key.clone())
                .with_iroh_id(dest_card.iroh_id)
                .with_onion(dest_card.onion.clone()),
        );
        Ok(route)
    }

    fn delays_for(&self, hops: usize) -> Result<Vec<u32>> {
        let mut delays = Vec::with_capacity(hops);
        for i in 0..hops {
            if i + 1 == hops {
                delays.push(0);
            } else if self.config.hop_delay_mean_ms == 0 {
                delays.push(0);
            } else {
                delays.push(sample_exponential_delay(
                    self.config.hop_delay_mean_ms,
                    self.config.hop_delay_max_ms,
                )?);
            }
        }
        Ok(delays)
    }

    /// Export contacts + sessions for encrypted persistence.
    pub fn persist(&self) -> PersistedState {
        PersistedState {
            contacts: self.contacts.values().map(|c| c.to_invite_string()).collect(),
            sessions: self.sessions.values().map(|s| s.to_bytes()).collect(),
            retired_session_ids: self.retired_session_ids.iter().copied().collect(),
        }
    }

    /// Restore an engine from an identity, contact card, and persisted state.
    pub fn restore(
        identity: Identity,
        card: ContactCard,
        state: &PersistedState,
        config: EngineConfig,
    ) -> Result<Self> {
        let mut engine = Self::new(identity, card, config)?;
        for inv in &state.contacts {
            let c = ContactCard::from_invite_string(inv)?;
            engine.contacts.insert(c.peer_id, c);
        }
        for blob in &state.sessions {
            let s = Session::from_bytes(blob)?;
            let peer = PeerId(s.peer_id);
            if !engine.contacts.contains_key(&peer) {
                return Err(NyxError::Decode("session for unknown contact"));
            }
            engine.sessions.insert(peer, s);
        }
        for id in &state.retired_session_ids {
            engine.retired_session_ids.insert(*id);
        }
        Ok(engine)
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fragment::split_payload_with_id;
    use std::collections::HashMap;

    struct Node {
        engine: Engine,
        card: ContactCard,
    }

    fn make_node(name: &str, config: EngineConfig) -> Node {
        let identity = Identity::generate().unwrap();
        let card = identity.contact_card(name, None, None, 1).unwrap();
        let engine = Engine::new(identity, card.clone(), config).unwrap();
        Node { engine, card }
    }

    fn fast_config() -> EngineConfig {
        EngineConfig {
            max_route_hops: 3,
            hop_delay_mean_ms: 0,
            hop_delay_max_ms: 0,
        }
    }

    struct Sim {
        nodes: HashMap<PeerId, Engine>,
        trace: Vec<PeerId>,
    }

    impl Sim {
        fn new(nodes: Vec<Node>) -> Self {
            let mut map = HashMap::new();
            for n in nodes {
                map.insert(n.engine.peer_id(), n.engine);
            }
            Self {
                nodes: map,
                trace: Vec::new(),
            }
        }

        /// Deliver a list of outbound packets, following forwards until quiescent.
        fn deliver(&mut self, mut queue: VecDeque<Outbound>, now_ms: u64) -> Vec<(PeerId, NyxError)> {
            let mut errors = Vec::new();
            let mut steps = 0usize;
            while let Some(out) = queue.pop_front() {
                steps += 1;
                assert!(steps < 100_000, "routing loop detected");
                self.trace.push(out.to);
                let Some(engine) = self.nodes.get_mut(&out.to) else {
                    errors.push((out.to, NyxError::UnknownPeer));
                    continue;
                };
                match engine.handle_packet(&out.packet, now_ms) {
                    Ok(more) => queue.extend(more),
                    Err(e) => errors.push((out.to, e)),
                }
            }
            errors
        }

        fn drain_events(&mut self) -> Vec<(PeerId, Event)> {
            let mut out = Vec::new();
            for (id, engine) in self.nodes.iter_mut() {
                while let Some(ev) = engine.pop_event() {
                    out.push((*id, ev));
                }
            }
            out
        }

        fn received(&mut self, node: PeerId) -> Vec<(PeerId, String)> {
            let mut out = Vec::new();
            for (id, ev) in self.drain_events() {
                if id != node {
                    continue;
                }
                if let Event::MessageReceived { from, text, .. } = ev {
                    out.push((from, text));
                }
            }
            out
        }

        fn engine(&mut self, id: PeerId) -> &mut Engine {
            self.nodes.get_mut(&id).unwrap()
        }
    }

    fn exchange_cards(nodes: &mut [&mut Node]) {
        let cards: Vec<ContactCard> = nodes.iter().map(|n| n.card.clone()).collect();
        for n in nodes.iter_mut() {
            for c in &cards {
                if c.peer_id != n.card.peer_id {
                    n.engine.add_contact_invite(&c.to_invite_string(), 0).unwrap();
                }
            }
        }
    }

    #[test]
    fn direct_message_roundtrip_between_two_nodes() {
        let mut alice = make_node("alice", fast_config());
        let mut bob = make_node("bob", fast_config());
        exchange_cards(&mut [&mut alice, &mut bob]);
        let bob_id = bob.engine.peer_id();
        let alice_id = alice.engine.peer_id();

        let report = alice.engine.send_text(bob_id, "hello bob", 1000).unwrap();
        // With only the recipient as contact there are no relays: every shard goes direct.
        assert!(!report.outbound.is_empty());
        assert!(report.outbound.iter().all(|o| o.to == bob_id));

        let mut sim = Sim::new(vec![alice, bob]);
        let errors = sim.deliver(report.outbound.into(), 1000);
        assert!(errors.is_empty(), "{errors:?}");
        let got = sim.received(bob_id);
        assert_eq!(got, vec![(alice_id, "hello bob".to_string())]);

        // Bob replies; Alice decrypts in the same session.
        let report = sim.engine(bob_id).send_text(alice_id, "hi alice", 2000).unwrap();
        assert!(report.outbound.iter().all(|o| o.to == alice_id));
        let errors = sim.deliver(report.outbound.into(), 2000);
        assert!(errors.is_empty(), "{errors:?}");
        let got = sim.received(alice_id);
        assert_eq!(got, vec![(bob_id, "hi alice".to_string())]);
    }

    #[test]
    fn three_hop_route_uses_two_mix_relays() {
        let mut alice = make_node("alice", fast_config());
        let mut bob = make_node("bob", fast_config());
        let mut r1 = make_node("r1", fast_config());
        let mut r2 = make_node("r2", fast_config());
        exchange_cards(&mut [&mut alice, &mut bob, &mut r1, &mut r2]);
        let mut sim = Sim::new(vec![alice, bob, r1, r2]);
        let alice_id = sim.nodes.keys().next().copied().unwrap();
        let _ = alice_id;

        // Find alice and bob ids by name.
        let ids: HashMap<String, PeerId> = sim
            .nodes
            .iter()
            .map(|(id, e)| (e.card().name.clone(), *id))
            .collect();
        let alice_id = ids["alice"];
        let bob_id = ids["bob"];
        let r1_id = ids["r1"];
        let r2_id = ids["r2"];

        let report = sim.engine(alice_id).send_text(bob_id, "through the mixnet", 100).unwrap();
        let first_hop = report.outbound[0].to;
        assert!(
            first_hop != bob_id && (first_hop == r1_id || first_hop == r2_id),
            "first hop must be a relay, got {first_hop}"
        );
        assert_eq!(report.outbound[0].packet.len(), crate::sphinx::ONION_PACKET_SIZE);

        sim.trace.clear();
        let errors = sim.deliver(report.outbound.into(), 100);
        assert!(errors.is_empty(), "{errors:?}");
        // Each shard travels relay -> relay -> bob; never fewer than 3 hops.
        assert!(sim.trace.len() >= 3 && sim.trace.len() % 3 == 0, "trace {:?}", sim.trace);
        let per_shard = sim.trace.len() / 3;
        let count = |id: PeerId| sim.trace.iter().filter(|x| **x == id).count();
        // Every shard traverses both relays (in random order) and finishes at Bob.
        assert_eq!(count(bob_id), per_shard);
        assert_eq!(count(r1_id), per_shard);
        assert_eq!(count(r2_id), per_shard);
        assert_eq!(count(alice_id), 0);
        assert_eq!(sim.trace[0], first_hop);
        assert!(first_hop == r1_id || first_hop == r2_id);
        assert_eq!(sim.received(bob_id), vec![(alice_id, "through the mixnet".to_string())]);
    }

    #[test]
    fn large_message_is_fragmented_and_reassembled() {
        let mut alice = make_node("alice", fast_config());
        let mut bob = make_node("bob", fast_config());
        let mut r1 = make_node("r1", fast_config());
        let mut r2 = make_node("r2", fast_config());
        exchange_cards(&mut [&mut alice, &mut bob, &mut r1, &mut r2]);
        let alice_id = alice.engine.peer_id();
        let bob_id = bob.engine.peer_id();
        let text: String = (0..20_000).map(|i| char::from(b'a' + (i % 26) as u8)).collect();
        let report = alice.engine.send_text(bob_id, &text, 5).unwrap();
        assert!(report.outbound.len() > 3, "expected several shards, got {}", report.outbound.len());

        let mut sim = Sim::new(vec![alice, bob, r1, r2]);
        // Deliver shards in reverse order to exercise reassembly ordering.
        let mut out = report.outbound;
        out.reverse();
        let errors = sim.deliver(out.into(), 5);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(sim.received(bob_id), vec![(alice_id, text)]);
    }

    #[test]
    fn some_shards_can_be_lost() {
        let mut alice = make_node("alice", fast_config());
        let mut bob = make_node("bob", fast_config());
        let mut r1 = make_node("r1", fast_config());
        let mut r2 = make_node("r2", fast_config());
        exchange_cards(&mut [&mut alice, &mut bob, &mut r1, &mut r2]);
        let alice_id = alice.engine.peer_id();
        let bob_id = bob.engine.peer_id();
        let text = "x".repeat(12_000);
        let report = alice.engine.send_text(bob_id, &text, 5).unwrap();
        let total = report.outbound.len();
        assert!(total >= 4);
        // Drop the last two shards (within parity budget for k>=4? total = k + max(1,k/2)).
        let drop = total / 4;
        let mut out = report.outbound;
        out.truncate(out.len() - drop);
        let mut sim = Sim::new(vec![alice, bob, r1, r2]);
        let errors = sim.deliver(out.into(), 5);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(sim.received(bob_id), vec![(alice_id, text)]);
    }

    #[test]
    fn tampered_packet_does_not_deliver() {
        let mut alice = make_node("alice", fast_config());
        let mut bob = make_node("bob", fast_config());
        exchange_cards(&mut [&mut alice, &mut bob]);
        let bob_id = bob.engine.peer_id();
        let report = alice.engine.send_text(bob_id, "secret", 1).unwrap();
        let mut bad = report.outbound[0].packet.clone();
        let idx = crate::crypto::HYBRID_KEM_CT_LEN + 10;
        bad[idx] ^= 0x01;
        let mut sim = Sim::new(vec![alice, bob]);
        let errors = sim.deliver(vec![Outbound { to: bob_id, packet: bad, delay_ms: 0, next_iroh: None, next_onion: None }].into(), 1);
        assert!(!errors.is_empty());
        assert!(sim.received(bob_id).is_empty());
    }

    #[test]
    fn replayed_packet_is_rejected_at_first_hop() {
        let mut alice = make_node("alice", fast_config());
        let mut bob = make_node("bob", fast_config());
        exchange_cards(&mut [&mut alice, &mut bob]);
        let bob_id = bob.engine.peer_id();
        let report = alice.engine.send_text(bob_id, "once", 1).unwrap();
        let pkt = report.outbound[0].packet.clone();
        let mut sim = Sim::new(vec![alice, bob]);
        let errors = sim.deliver(report.outbound.into(), 1);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(sim.received(bob_id).len(), 1);
        let errors = sim.deliver(vec![Outbound { to: bob_id, packet: pkt, delay_ms: 0, next_iroh: None, next_onion: None }].into(), 2);
        assert!(matches!(errors.as_slice(), [(_, NyxError::Replay)]), "{errors:?}");
        assert_eq!(sim.received(bob_id).len(), 0);
    }

    #[test]
    fn stranger_cannot_establish_session() {
        let mut bob = make_node("bob", fast_config());
        let mut mallory = make_node("mallory", fast_config());
        // Bob does NOT add Mallory; Mallory does add Bob and initiates.
        let bob_id = bob.engine.peer_id();
        mallory.engine.add_contact(bob.card.clone()).unwrap();
        let report = mallory.engine.send_text(bob_id, "phish", 1).unwrap();
        let mut sim = Sim::new(vec![bob, mallory]);
        let errors = sim.deliver(report.outbound.into(), 1);
        assert!(
            matches!(errors.as_slice(), [(id, NyxError::UnknownPeer)] if *id == bob_id),
            "{errors:?}"
        );
        assert!(sim.received(bob_id).is_empty());
    }

    #[test]
    fn persist_and_restore_with_deterministic_seeds() {
        let alice_identity = Identity::from_seed([11u8; 32]);
        let alice_card = alice_identity.contact_card("alice", None, None, 1).unwrap();
        let alice_id = alice_identity.peer_id();
        let mut alice = Engine::new(alice_identity, alice_card.clone(), fast_config()).unwrap();

        let bob_identity = Identity::from_seed([22u8; 32]);
        let bob_card = bob_identity.contact_card("bob", None, None, 1).unwrap();
        let bob_id = bob_identity.peer_id();
        let mut bob = Engine::new(bob_identity, bob_card.clone(), fast_config()).unwrap();

        alice.add_contact_invite(&bob_card.to_invite_string(), 0).unwrap();
        bob.add_contact_invite(&alice_card.to_invite_string(), 0).unwrap();

        let r1 = alice.send_text(bob_id, "before restart", 10).unwrap();
        let mut q: VecDeque<Outbound> = r1.outbound.into();
        while let Some(o) = q.pop_front() {
            if o.to == bob_id {
                q.extend(bob.handle_packet(&o.packet, 10).unwrap());
            }
        }
        while bob.pop_event().is_some() {}

        let a_state = alice.persist();
        let b_state = bob.persist();
        let mut alice = Engine::restore(
            Identity::from_seed([11u8; 32]),
            alice_card,
            &a_state,
            fast_config(),
        )
        .unwrap();
        let mut bob = Engine::restore(
            Identity::from_seed([22u8; 32]),
            bob_card,
            &b_state,
            fast_config(),
        )
        .unwrap();
        assert_eq!(alice.peer_id(), alice_id);
        assert_eq!(bob.peer_id(), bob_id);

        let r2 = alice.send_text(bob_id, "after restart", 20).unwrap();
        let mut q: VecDeque<Outbound> = r2.outbound.into();
        while let Some(o) = q.pop_front() {
            if o.to == bob_id {
                q.extend(bob.handle_packet(&o.packet, 20).unwrap());
            }
        }
        let mut got = Vec::new();
        while let Some(e) = bob.pop_event() {
            if let Event::MessageReceived { text, .. } = e {
                got.push(text);
            }
        }
        assert_eq!(got, vec!["after restart".to_string()]);
    }

    #[test]
    fn cover_traffic_is_dropped_without_events() {
        let mut alice = make_node("alice", fast_config());
        let mut bob = make_node("bob", fast_config());
        exchange_cards(&mut [&mut alice, &mut bob]);
        let bob_id = bob.engine.peer_id();
        let cover = alice.engine.cover_traffic(1).unwrap();
        assert_eq!(cover.len(), 1);
        let mut sim = Sim::new(vec![alice, bob]);
        let errors = sim.deliver(cover.into(), 1);
        assert!(errors.is_empty(), "{errors:?}");
        assert!(sim.received(bob_id).is_empty());
    }

    #[test]
    fn corrupted_shard_never_yields_wrong_plaintext() {
        let payload: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
        let id = [3u8; 16];
        let shards = split_payload_with_id(&payload, id).unwrap();
        assert_eq!((shards[0].k, shards[0].m), (3, 1));
        let mut envs: Vec<Vec<u8>> = shards.iter().map(|s| s.encode()).collect();
        let idx = SHARE_ENVELOPE_LEN - 1;
        envs[0][idx] ^= 0x42;
        let mut r = Reassembler::default();
        for (i, e) in envs.iter().enumerate() {
            match r.insert(1 + i as u64, e) {
                Ok(InsertOutcome::Complete(p)) => assert_eq!(p, payload),
                Ok(_) => {}
                Err(_) => {}
            }
        }
    }

    #[test]
    fn persisted_state_blob_roundtrip() {
        let st = PersistedState {
            contacts: vec!["nyx1.abc".into(), "nyx1.def".into()],
            sessions: vec![vec![1, 2, 3], vec![4; 5000]],
            retired_session_ids: vec![[9u8; 16]],
        };
        let blob = st.encode();
        let back = PersistedState::decode(&blob).unwrap();
        assert_eq!(back.contacts, st.contacts);
        assert_eq!(back.sessions, st.sessions);
        assert_eq!(back.retired_session_ids, st.retired_session_ids);
        assert!(PersistedState::decode(&blob[..blob.len() - 1]).is_err());
        assert!(PersistedState::decode(b"garbage").is_err());
    }

    #[test]
    fn no_relays_available_falls_back_to_direct_route() {
        let mut alice = make_node("alice", fast_config());
        let mut bob = make_node("bob", fast_config());
        exchange_cards(&mut [&mut alice, &mut bob]);
        let bob_id = bob.engine.peer_id();
        let report = alice.engine.send_text(bob_id, "direct", 1).unwrap();
        assert!(report.outbound.iter().all(|o| o.to == bob_id));
    }
}
