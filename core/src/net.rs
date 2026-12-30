//! Real network transport runtime for Nyx (feature `net`).
//!
//! Drives an [`Engine`] over two independent transports:
//! * **iroh** (QUIC, direct/hole-punched, N0 relays + DNS discovery) for low-latency delivery.
//! * **Tor / Arti** with a v3 onion service for an anonymity-preserving fallback transport.
//!
//! The node is transport-agnostic: the engine produces [`Outbound`] packets addressed to a
//! [`PeerId`], and this module decides how to put them on the wire and how to feed inbound
//! packets back into the engine. All state mutation happens under the engine mutex; UI events
//! are delivered as JSON strings through an internal queue (`next_event`).

use std::collections::{HashMap, VecDeque};
use std::future::IntoFuture;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arti_client::config::onion_service::OnionServiceConfigBuilder;
use arti_client::config::TorClientConfigBuilder;
use arti_client::{DataStream, TorClient};
use futures::StreamExt;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayUrl, SecretKey};
use safelog::DisplayRedacted;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::{handle_rend_requests, HsNickname, RunningOnionService};
use tor_rtcompat::PreferredRuntime;

use crate::engine::{Engine, EngineConfig, Event, Outbound, PersistedState, DEFAULT_MAX_ROUTE_HOPS};
use crate::identity::{Identity, PeerId};

/// ALPN protocol identifier for the Nyx iroh transport.
const ALPN: &[u8] = b"nyx/1";
/// Hard limit on a single frame read from a peer. Onion packets are <= 8192 bytes.
const MAX_FRAME: usize = 16 * 1024;
/// Maximum queued UI events.
const EVENT_BUS_CAP: usize = 4096;
/// Default Tor port clients connect to on our onion service. The service ignores the port.
const TOR_PORT: u16 = 80;

type NetResult<T> = std::result::Result<T, String>;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_secs() -> u64 {
    now_ms() / 1000
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

// ---------------------------------------------------------------------------
// Event bus (blocking pop for JNI polling)
// ---------------------------------------------------------------------------

struct EventBus {
    inner: Mutex<VecDeque<String>>,
    cv: Condvar,
}

impl EventBus {
    fn new() -> Self {
        Self {
            inner: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
        }
    }

    fn push(&self, event: String) {
        let mut q = lock(&self.inner);
        if q.len() >= EVENT_BUS_CAP {
            q.pop_front();
        }
        q.push_back(event);
        self.cv.notify_one();
    }

    fn pop_timeout(&self, timeout: Duration) -> Option<String> {
        let mut q = lock(&self.inner);
        if q.is_empty() {
            let (guard, result) = self
                .cv
                .wait_timeout(q, timeout)
                .unwrap_or_else(|p| p.into_inner());
            q = guard;
            if result.timed_out() && q.is_empty() {
                return None;
            }
        }
        q.pop_front()
    }
}

// ---------------------------------------------------------------------------
// Public parameters
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct OpenParams {
    /// Private app directory for durable Tor state (wiped by "wipe all").
    pub data_dir: PathBuf,
    /// 32-byte root identity seed.
    pub seed: [u8; 32],
    /// Display name published in our contact card.
    pub name: String,
    /// Optional persisted engine state (`PersistedState::encode`).
    pub persisted: Option<Vec<u8>>,
    /// Whether to boot Tor and publish an onion service.
    pub enable_tor: bool,
    /// Cover traffic interval in seconds (minimum 5). 0 disables cover traffic.
    pub cover_interval_secs: u64,
    /// Maximum onion route hops (1 = direct, 3 = two mix relays + destination).
    pub max_route_hops: usize,
    /// Mean mixing delay per hop in ms (0 disables delays).
    pub hop_delay_mean_ms: u32,
}

impl Default for OpenParams {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("."),
            seed: [0u8; 32],
            name: "anonymous".to_string(),
            persisted: None,
            enable_tor: true,
            cover_interval_secs: 45,
            max_route_hops: DEFAULT_MAX_ROUTE_HOPS,
            hop_delay_mean_ms: 400,
        }
    }
}

// ---------------------------------------------------------------------------
// Node
// ---------------------------------------------------------------------------

pub struct Node {
    engine: Mutex<Engine>,
    bus: Arc<EventBus>,
    data_dir: PathBuf,
    out_tx: UnboundedSender<Outbound>,
    runtime: Mutex<Option<tokio::runtime::Runtime>>,
    iroh: tokio::sync::RwLock<Option<Endpoint>>,
    iroh_conns: tokio::sync::Mutex<HashMap<[u8; 32], iroh::endpoint::Connection>>,
    tor: tokio::sync::RwLock<Option<Arc<TorClient<PreferredRuntime>>>>,
    tor_onion: tokio::sync::Mutex<Option<Arc<RunningOnionService>>>,
    tor_conns: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<DataStream>>>>,
    relay: Mutex<Option<String>>,
    onion: Mutex<Option<String>>,
    enable_tor: bool,
    cover_interval_secs: u64,
    stopped: AtomicBool,
}

impl Node {
    /// Create a node and start its networking runtime in the background.
    pub fn start(params: OpenParams) -> NetResult<Arc<Node>> {
        let identity = Identity::from_seed(params.seed);
        let name = {
            let t = params.name.trim();
            if t.is_empty() {
                "anonymous".to_string()
            } else {
                t.to_string()
            }
        };
        let card = identity
            .contact_card(&name, None, None, now_secs())
            .map_err(|e| format!("card: {e}"))?;
        // Anonymity-first tuning: when mixing delays are enabled, allow a wide exponential
        // tail (up to 60 s per hop) rather than capping near the mean.
        let hop_delay_max_ms = if params.hop_delay_mean_ms == 0 {
            0
        } else {
            params
                .hop_delay_mean_ms
                .saturating_mul(5)
                .clamp(5_000, 60_000)
        };
        let config = EngineConfig {
            max_route_hops: params.max_route_hops.clamp(1, DEFAULT_MAX_ROUTE_HOPS),
            hop_delay_mean_ms: params.hop_delay_mean_ms,
            hop_delay_max_ms,
            ..EngineConfig::default()
        };
        let engine = match params.persisted.as_deref() {
            Some(bytes) if !bytes.is_empty() => {
                let state =
                    PersistedState::decode(bytes).map_err(|e| format!("persisted state: {e}"))?;
                Engine::restore(identity, card, &state, config)
            }
            _ => Engine::new(identity, card, config),
        }
        .map_err(|e| format!("engine: {e}"))?;

        let (out_tx, out_rx) = mpsc::unbounded_channel::<Outbound>();
        let node = Arc::new(Node {
            engine: Mutex::new(engine),
            bus: Arc::new(EventBus::new()),
            data_dir: params.data_dir.clone(),
            out_tx,
            runtime: Mutex::new(None),
            iroh: tokio::sync::RwLock::new(None),
            iroh_conns: tokio::sync::Mutex::new(HashMap::new()),
            tor: tokio::sync::RwLock::new(None),
            tor_onion: tokio::sync::Mutex::new(None),
            tor_conns: tokio::sync::Mutex::new(HashMap::new()),
            relay: Mutex::new(None),
            onion: Mutex::new(None),
            enable_tor: params.enable_tor,
            cover_interval_secs: params.cover_interval_secs,
            stopped: AtomicBool::new(false),
        });

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("nyx-net")
            .enable_all()
            .build()
            .map_err(|e| format!("runtime: {e}"))?;
        {
            let node = node.clone();
            runtime.spawn(async move {
                run_node(node, out_rx).await;
            });
        }
        *lock(&node.runtime) = Some(runtime);
        Ok(node)
    }

    // --- engine helpers ----------------------------------------------------

    fn drain_events(&self) {
        let mut events: Vec<Event> = Vec::new();
        {
            let mut e = lock(&self.engine);
            while let Some(ev) = e.pop_event() {
                events.push(ev);
            }
        }
        for ev in events {
            self.bus.push(event_to_json(&ev));
        }
    }

    fn dispatch(&self, outbounds: Vec<Outbound>) {
        for out in outbounds {
            let _ = self.out_tx.send(out);
        }
    }

    fn push_status(&self, stage: &str, message: &str) {
        self.bus
            .push(json!({"type": "status", "stage": stage, "message": message}).to_string());
    }

    fn push_error(&self, message: &str) {
        self.bus
            .push(json!({"type": "error", "message": message}).to_string());
    }

    /// Rebuild our contact card with the current name and relay/onion hints, and announce it.
    fn publish_card(&self) {
        let relay = lock(&self.relay).clone();
        let onion = lock(&self.onion).clone();
        let (name, invite, peer_hex) = {
            let mut e = lock(&self.engine);
            let name = e.card().name.clone();
            let card = match e
                .identity()
                .contact_card(&name, relay.as_deref(), onion.as_deref(), now_secs())
            {
                Ok(c) => c,
                Err(err) => {
                    drop(e);
                    self.push_error(&format!("card: {err}"));
                    return;
                }
            };
            if let Err(err) = e.set_card(card.clone()) {
                drop(e);
                self.push_error(&format!("card: {err}"));
                return;
            }
            let invite = card.to_invite_string();
            let peer_hex = e.peer_id().to_hex();
            (name, invite, peer_hex)
        };
        self.bus.push(
            json!({"type": "card", "peer_id": peer_hex, "name": name, "invite": invite})
                .to_string(),
        );
    }

    // --- public synchronous API (used by JNI and tests) ---------------------

    pub fn peer_id_hex(&self) -> String {
        lock(&self.engine).peer_id().to_hex()
    }

    pub fn my_card(&self) -> String {
        lock(&self.engine).card().to_invite_string()
    }

    pub fn add_contact(&self, invite: &str) -> NetResult<()> {
        let now = now_ms();
        {
            let mut e = lock(&self.engine);
            e.add_contact_invite(invite, now).map_err(|err| err.to_string())?;
        }
        self.drain_events();
        Ok(())
    }

    pub fn remove_contact(&self, peer_hex: &str) -> NetResult<bool> {
        let peer = PeerId::parse_hex(peer_hex).map_err(|e| e.to_string())?;
        let removed = {
            let mut e = lock(&self.engine);
            e.remove_contact(peer)
        };
        self.drain_events();
        Ok(removed)
    }

    pub fn update_name(&self, name: &str) -> NetResult<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err("name is empty".to_string());
        }
        let relay = lock(&self.relay).clone();
        let onion = lock(&self.onion).clone();
        {
            let mut e = lock(&self.engine);
            let card = e
                .identity()
                .contact_card(trimmed, relay.as_deref(), onion.as_deref(), now_secs())
                .map_err(|err| err.to_string())?;
            e.set_card(card).map_err(|err| err.to_string())?;
        }
        self.publish_card();
        Ok(())
    }

    pub fn send_text(&self, peer_hex: &str, text: &str) -> NetResult<String> {
        let peer = PeerId::parse_hex(peer_hex).map_err(|e| e.to_string())?;
        let now = now_ms();
        let report = {
            let mut e = lock(&self.engine);
            e.send_text(peer, text, now).map_err(|err| err.to_string())?
        };
        self.drain_events();
        self.dispatch(report.outbound);
        Ok(hex_encode(&report.msg_id))
    }

    pub fn next_event(&self, timeout_ms: i64) -> Option<String> {
        let d = Duration::from_millis(timeout_ms.clamp(0, 60_000) as u64);
        self.bus.pop_timeout(d)
    }

    pub fn export_state(&self) -> Vec<u8> {
        lock(&self.engine).persist().encode()
    }

    pub fn contacts_json(&self) -> String {
        let e = lock(&self.engine);
        let arr: Vec<Value> = e
            .contacts()
            .map(|c| {
                json!({
                    "peer": c.peer_id.to_hex(),
                    "name": c.name,
                    "iroh_relay": c.iroh_relay,
                    "onion": c.onion,
                })
            })
            .collect();
        Value::Array(arr).to_string()
    }

    pub fn status_json(&self) -> String {
        let e = lock(&self.engine);
        let peer = e.peer_id().to_hex();
        let name = e.card().name.clone();
        let contacts = e.contact_count();
        let sessions = e.session_count();
        drop(e);
        let relay = lock(&self.relay).clone();
        let onion = lock(&self.onion).clone();
        let iroh_ready = self.iroh.try_read().map(|g| g.is_some()).unwrap_or(false);
        let tor_ready = self.tor.try_read().map(|g| g.is_some()).unwrap_or(false);
        json!({
            "peer_id": peer,
            "name": name,
            "contacts": contacts,
            "sessions": sessions,
            "iroh_ready": iroh_ready,
            "iroh_relay": relay,
            "tor_enabled": self.enable_tor,
            "tor_ready": tor_ready,
            "onion": onion,
        })
        .to_string()
    }

    /// Stop networking, drop connections and shut down the async runtime.
    pub fn close(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let runtime = lock(&self.runtime).take();
        if let Some(rt) = runtime {
            rt.block_on(async {
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    if let Some(ep) = self.iroh.write().await.take() {
                        ep.close().await;
                    }
                })
                .await;
            });
            let _ = self.iroh_conns.try_lock().map(|mut m| m.clear());
            let _ = self.tor_conns.try_lock().map(|mut m| m.clear());
            rt.shutdown_timeout(Duration::from_secs(3));
        }
    }

    // --- inbound handling --------------------------------------------------

    fn handle_inbound(&self, data: &[u8]) {
        let now = now_ms();
        let result = {
            let mut e = lock(&self.engine);
            e.handle_packet(data, now)
        };
        match result {
            Ok(outbounds) => {
                self.drain_events();
                self.dispatch(outbounds);
            }
            // Garbage, tampered, replayed, or unknown-peer packets are dropped silently.
            Err(_) => {}
        }
    }

    // --- outbound dispatch -------------------------------------------------

    async fn transmit(self: &Arc<Self>, out: Outbound) {
        // Anonymity mode (`enable_tor`): Tor-only, fail closed. Never fall back to iroh,
        // because a direct iroh connection would reveal our IP address to the next hop.
        if self.enable_tor {
            let hint_onion = match out.next_onion.clone() {
                Some(o) => Some(o),
                None => {
                    let e = lock(&self.engine);
                    e.contact(out.to).and_then(|c| c.onion.clone())
                }
            };
            let Some(onion) = hint_onion else {
                self.push_error(&format!(
                    "tor-only send to {} failed: no onion address (peer must finish Tor bootstrap and share a fresh invite)",
                    out.to.short()
                ));
                return;
            };
            let tor_ready = self.tor.read().await.is_some();
            if !tor_ready {
                self.push_error(&format!(
                    "tor-only send to {} failed: Tor is not ready yet",
                    out.to.short()
                ));
                return;
            }
            if let Err(err) = self.tor_send(&onion, &out.packet).await {
                self.push_error(&format!(
                    "tor-only send to {} failed: {}",
                    out.to.short(),
                    err
                ));
            }
            return;
        }

        // iroh-only mode (`enable_tor == false`): no Tor, direct/relay transport.
        let (hint_iroh, hint_relay) = {
            let e = lock(&self.engine);
            match e.contact(out.to) {
                Some(c) => (Some(c.iroh_id), c.iroh_relay.clone()),
                None => (None, None),
            }
        };
        let Some(target_iroh) = out.next_iroh.or(hint_iroh) else {
            self.push_error(&format!(
                "send to {} failed: no iroh endpoint id",
                out.to.short()
            ));
            return;
        };
        if let Err(err) = self.iroh_send(target_iroh, hint_relay.as_deref(), &out.packet).await {
            self.push_error(&format!("send to {} failed: {}", out.to.short(), err));
        }
    }

    async fn iroh_send(
        &self,
        target: [u8; 32],
        relay_hint: Option<&str>,
        frame: &[u8],
    ) -> NetResult<()> {
        let ep = match self.iroh.read().await.clone() {
            Some(e) => e,
            None => return Err("iroh not ready".to_string()),
        };
        let cached = self.iroh_conns.lock().await.get(&target).cloned();
        if let Some(conn) = cached {
            match iroh_send_frame(&conn, frame).await {
                Ok(()) => return Ok(()),
                Err(_) => {
                    self.iroh_conns.lock().await.remove(&target);
                }
            }
        }
        let pk = PublicKey::from_bytes(&target).map_err(|e| format!("iroh id: {e}"))?;
        let mut addr = EndpointAddr::new(pk);
        if let Some(h) = relay_hint {
            if let Ok(url) = RelayUrl::from_str(h) {
                addr = addr.with_relay_url(url);
            }
        }
        let conn = tokio::time::timeout(Duration::from_secs(25), ep.connect(addr, ALPN))
            .await
            .map_err(|_| "iroh connect timeout".to_string())?
            .map_err(|e| format!("iroh connect: {e}"))?;
        iroh_send_frame(&conn, frame).await?;
        self.iroh_conns.lock().await.insert(target, conn);
        Ok(())
    }

    async fn tor_send(&self, onion: &str, frame: &[u8]) -> NetResult<()> {
        let client = match self.tor.read().await.clone() {
            Some(c) => c,
            None => return Err("tor not ready".to_string()),
        };
        let host = normalize_onion(onion)?;
        let cached = self.tor_conns.lock().await.get(host).cloned();
        if let Some(stream) = cached {
            let mut guard = stream.lock().await;
            match tor_write_frame(&mut guard, frame).await {
                Ok(()) => return Ok(()),
                Err(_) => {
                    drop(guard);
                    self.tor_conns.lock().await.remove(host);
                }
            }
        }
        let ds = tokio::time::timeout(
            Duration::from_secs(45),
            client.connect((host, TOR_PORT)),
        )
        .await
        .map_err(|_| "tor connect timeout".to_string())?
        .map_err(|e| format!("tor connect: {e}"))?;
        let ds = Arc::new(tokio::sync::Mutex::new(ds));
        {
            let mut guard = ds.lock().await;
            tor_write_frame(&mut guard, frame).await?;
        }
        self.tor_conns.lock().await.insert(host.to_string(), ds);
        Ok(())
    }

    async fn serve_tor_stream(&self, mut ds: DataStream) {
        loop {
            let mut len_buf = [0u8; 4];
            match tokio::time::timeout(
                Duration::from_secs(600),
                ds.read_exact(&mut len_buf),
            )
            .await
            {
                Ok(Ok(_)) => {}
                _ => break,
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 || len > MAX_FRAME {
                break;
            }
            let mut buf = vec![0u8; len];
            match tokio::time::timeout(Duration::from_secs(60), ds.read_exact(&mut buf)).await {
                Ok(Ok(_)) => self.handle_inbound(&buf),
                _ => break,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Runtime drivers
// ---------------------------------------------------------------------------

async fn run_node(node: Arc<Node>, mut rx: UnboundedReceiver<Outbound>) {
    // Outbound dispatcher: applies per-hop mixing delay then transmits.
    {
        let node = node.clone();
        tokio::spawn(async move {
            while let Some(out) = rx.recv().await {
                let node = node.clone();
                tokio::spawn(async move {
                    if out.delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(out.delay_ms as u64)).await;
                    }
                    node.transmit(out).await;
                });
            }
        });
    }

    // Cover traffic.
    if node.cover_interval_secs > 0 {
        let node = node.clone();
        tokio::spawn(async move {
            let period = node.cover_interval_secs.max(5);
            let mut ticker = tokio::time::interval(Duration::from_secs(period));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if node.stopped.load(Ordering::SeqCst) {
                    break;
                }
                let now = now_ms();
                let out = {
                    let mut e = lock(&node.engine);
                    e.cover_traffic(now).unwrap_or_default()
                };
                for o in out {
                    let _ = node.out_tx.send(o);
                }
            }
        });
    }

    // Transport selection is exclusive: Tor-only in anonymity mode, iroh-only otherwise.
    #[cfg(feature = "net")]
    if node.enable_tor {
        let node = node.clone();
        tokio::spawn(async move {
            start_tor(node).await;
        });
    } else {
        let node = node.clone();
        tokio::spawn(async move {
            start_iroh(node).await;
        });
    }
}

async fn start_iroh(node: Arc<Node>) {
    node.push_status("iroh_starting", "binding iroh endpoint");
    let iroh_seed = {
        let e = lock(&node.engine);
        e.identity().iroh_secret_seed()
    };
    let sk = SecretKey::from_bytes(&iroh_seed);
    let builder = Endpoint::builder(presets::N0)
        .secret_key(sk)
        .alpns(vec![ALPN.to_vec()]);
    let ep = match tokio::time::timeout(Duration::from_secs(30), builder.bind()).await {
        Ok(Ok(ep)) => ep,
        Ok(Err(e)) => {
            node.push_status("iroh_error", &format!("bind failed: {e}"));
            return;
        }
        Err(_) => {
            node.push_status("iroh_error", "bind timeout");
            return;
        }
    };
    // Wait for the home relay, but don't block the node forever offline.
    let _ = tokio::time::timeout(Duration::from_secs(25), ep.online()).await;

    let relay = ep.addr().relay_urls().next().map(|u| u.to_string());
    {
        *node.iroh.write().await = Some(ep.clone());
        *lock(&node.relay) = relay.clone();
    }
    node.publish_card();
    node.push_status(
        "iroh_online",
        &match &relay {
            Some(r) => format!("iroh online via {r}"),
            None => "iroh online (no relay yet)".to_string(),
        },
    );

    // Accept loop.
    loop {
        let incoming = match ep.accept().await {
            Some(i) => i,
            None => break,
        };
        let node = node.clone();
        tokio::spawn(async move {
            let conn = match tokio::time::timeout(
                Duration::from_secs(20),
                incoming.into_future(),
            )
            .await
            {
                Ok(Ok(c)) => c,
                _ => return,
            };
            let _remote = conn.remote_id();
            loop {
                match conn.accept_uni().await {
                    Ok(mut recv) => match recv.read_to_end(MAX_FRAME).await {
                        Ok(data) if !data.is_empty() => node.handle_inbound(&data),
                        _ => {}
                    },
                    Err(_) => break,
                }
            }
        });
    }
}

async fn start_tor(node: Arc<Node>) {
    node.push_status("tor_starting", "bootstrapping Tor");
    let state_dir = node.data_dir.join("tor").join("state");
    let cache_dir = node.data_dir.join("tor").join("cache");
    if let Err(e) = std::fs::create_dir_all(&state_dir)
        .and_then(|_| std::fs::create_dir_all(&cache_dir))
    {
        node.push_status("tor_error", &format!("tor dirs: {e}"));
        return;
    }
    let cfg = match TorClientConfigBuilder::from_directories(&state_dir, &cache_dir).build() {
        Ok(c) => c,
        Err(e) => {
            node.push_status("tor_error", &format!("tor config: {e}"));
            return;
        }
    };
    let client = match tokio::time::timeout(
        Duration::from_secs(180),
        TorClient::<PreferredRuntime>::create_bootstrapped(cfg),
    )
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            node.push_status("tor_error", &format!("tor bootstrap: {e}"));
            return;
        }
        Err(_) => {
            node.push_status("tor_error", "tor bootstrap timeout");
            return;
        }
    };
    *node.tor.write().await = Some(client.clone());
    node.push_status("tor_online", "Tor bootstrapped");

    let nickname = match HsNickname::try_from("nyx".to_string()) {
        Ok(n) => n,
        Err(e) => {
            node.push_status("tor_error", &format!("nickname: {e}"));
            return;
        }
    };
    let os_cfg = match OnionServiceConfigBuilder::default()
        .nickname(nickname)
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            node.push_status("tor_error", &format!("onion config: {e}"));
            return;
        }
    };
    let (running, rend_requests) = match client.launch_onion_service(os_cfg) {
        Ok(Some(x)) => x,
        Ok(None) => {
            node.push_status("tor_error", "onion service disabled");
            return;
        }
        Err(e) => {
            node.push_status("tor_error", &format!("onion launch: {e}"));
            return;
        }
    };
    let onion = match running.onion_address() {
        Some(hs) => hs.display_unredacted().to_string(),
        None => {
            node.push_status("tor_error", "onion address unavailable");
            return;
        }
    };
    *node.tor_onion.lock().await = Some(running);
    *lock(&node.onion) = Some(onion.clone());
    node.publish_card();
    node.push_status("tor_online", &format!("onion service: {onion}"));

    let mut streams = Box::pin(handle_rend_requests(rend_requests));
    while let Some(sr) = streams.next().await {
        let node = node.clone();
        tokio::spawn(async move {
            match sr.accept(Connected::new_empty()).await {
                Ok(ds) => node.serve_tor_stream(ds).await,
                Err(_) => {}
            }
        });
    }
}

// ---------------------------------------------------------------------------
// Frame helpers
// ---------------------------------------------------------------------------

async fn iroh_send_frame(conn: &iroh::endpoint::Connection, frame: &[u8]) -> NetResult<()> {
    let mut send = conn.open_uni().await.map_err(|e| e.to_string())?;
    send.write_all(frame).await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    Ok(())
}

async fn tor_write_frame(ds: &mut DataStream, frame: &[u8]) -> NetResult<()> {
    let len = (frame.len() as u32).to_be_bytes();
    ds.write_all(&len).await.map_err(|e| e.to_string())?;
    ds.write_all(frame).await.map_err(|e| e.to_string())?;
    ds.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

fn normalize_onion(addr: &str) -> NetResult<&str> {
    let mut a = addr.trim();
    if let Some(rest) = a.strip_prefix("http://").or_else(|| a.strip_prefix("https://")) {
        a = rest;
    }
    if let Some(idx) = a.find('/') {
        a = &a[..idx];
    }
    if let Some(idx) = a.rfind(':') {
        a = &a[..idx];
    }
    let a = a.trim_end_matches('.');
    if !a.ends_with(".onion") || a.len() < 20 || a.len() > 80 {
        return Err("bad onion address".to_string());
    }
    Ok(a)
}

// ---------------------------------------------------------------------------
// Event serialization
// ---------------------------------------------------------------------------

fn event_to_json(ev: &Event) -> String {
    match ev {
        Event::MessageSent {
            to,
            msg_id,
            timestamp_ms,
            text,
        } => json!({
            "type": "message",
            "direction": "out",
            "peer": to.to_hex(),
            "msg_id": hex_encode(msg_id),
            "timestamp_ms": timestamp_ms,
            "kind": 1,
            "text": text,
        })
        .to_string(),
        Event::MessageReceived {
            from,
            msg_id,
            timestamp_ms,
            received_at_ms,
            kind,
            text,
        } => json!({
            "type": "message",
            "direction": "in",
            "peer": from.to_hex(),
            "msg_id": hex_encode(msg_id),
            "timestamp_ms": timestamp_ms,
            "received_at_ms": received_at_ms,
            "kind": kind,
            "text": text,
        })
        .to_string(),
        Event::SessionEstablished { peer, session_id } => json!({
            "type": "session",
            "peer": peer.to_hex(),
            "session_id": hex_encode(session_id),
        })
        .to_string(),
        Event::ContactAdded { peer, name } => json!({
            "type": "contact_added",
            "peer": peer.to_hex(),
            "name": name,
        })
        .to_string(),
        Event::ContactRemoved { peer } => json!({
            "type": "contact_removed",
            "peer": peer.to_hex(),
        })
        .to_string(),
    }
}
