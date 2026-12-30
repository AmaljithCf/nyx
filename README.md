# Nyx

Serverless, peer-to-peer, encrypted text messaging for Android — no accounts, no phone number, no
central server. Nyx is an experimental research prototype: a native Android app (Kotlin + Jetpack
Compose) backed by a Rust core (`nyx-core`) that implements hybrid post-quantum ratcheting,
erasure-coded message splitting, Sphinx-style onion routing with cover traffic, and an
**anonymity-first Tor-only transport** (Arti onion services; iroh is compiled in but disabled in
anonymity mode so no direct connection can reveal your IP).

```
┌────────────────────────────── Android app (dev.nyx.app) ─────────────────────────────┐
│ Compose UI (Onboarding, Chats, Chat, Contacts, Settings)                              │
│ NodeController  ← JNI events (JSON) ──┐                                               │
│ NyxService (foreground)               │                                               │
│ SQLCipher DB (messages, contacts, kv) │                                               │
│ Android Keystore (AES-256-GCM vault)  │                                               │
└───────────────────────────────────────┼───────────────────────────────────────────────┘
                                        │ JNI (blocking nativeNextEvent poll)
┌───────────────────────────────────────▼───────────────────────────────────────────────┐
│ nyx-core (Rust)                                                                       │
│  engine.rs     transport-agnostic state machine (testable in memory)                  │
│  crypto.rs     X25519+ML-KEM-768 KEM, Ed25519+ML-DSA-65 signatures, XChaCha20-Poly1305 │
│  ratchet.rs    hybrid post-quantum ratchet sessions                                   │
│  fragment.rs   Reed-Solomon erasure-coded shards (4 KiB fixed)                        │
│  sphinx.rs     fixed 8 KiB hybrid-KEM onion packets, Poisson delays, replay guard     │
│  identity.rs   signed contact cards / nyx1. invites                                    │
│  net.rs        tokio runtime: Arti Tor client + onion service (Tor-only); iroh optional│
│  jni_bridge.rs JNI entry points for the Android app                                   │
└───────────────────────────────────────────────────────────────────────────────────────┘
```

## Repository layout

- `core/` — Rust library crate (`nyx-core`), features: default (no networking), `net` (iroh + Arti),
  `jni` (implies `net`, Android/desktop JNI bridge). `cargo test --lib` runs the pure engine tests.
- `android/` — Gradle Android project (AGP 8.7.3, Kotlin 2.0.21, Compose BOM 2024.10.01,
  minSdk 26, target/compileSdk 35). Native library is loaded from `app/src/main/jniLibs/<abi>/`.
- `scripts/` — reserved for helper build scripts (currently empty).

## What each requirement maps to

| Requirement | Implementation |
|---|---|
| Native Android app | Kotlin + Jetpack Compose/Material3; `android/` |
| Fully P2P / no server | Tor onion services per node via Arti (no Nyx-operated backend); optional iroh path only when Tor is explicitly disabled |
| Tor | **Tor-only anonymity mode** (default, fail-closed): Arti (`arti-client 0.49`) bootstrapped in Rust; publishes an onion service and dials peers' onions; iroh endpoint is never started, so no direct connections/IP exposure |
| Mixnet | `sphinx.rs` fixed-size (8192 B) onion packets over 1–3 hops; each hop is a fresh hybrid-KEM encrypted layer; relays apply exponential per-hop delays (app default mean 4 s, cap 20 s; up to 60 s allowed) and forward using embedded next-hop `.onion` hints so every leg stays inside Tor; relay set = up to 2 random known contacts (not global infrastructure) |
| Message splitting | `fragment.rs`: payload split into 4 KiB Reed-Solomon shards (k data, m≈k/2 parity) carried in separate onion packets; reassembled with bounds + TTL |
| Bleeding-edge encryption | Hybrid X25519 + ML-KEM-768 KEM, Ed25519 + ML-DSA-65 signatures, XChaCha20-Poly1305 AEAD, BLAKE3 KDF, Argon2id helper (vault/backup KDF) |
| 7-day local storage | SQLCipher DB rows carry `expires_at = now + 7d`; queries filter expired rows; purge on launch, on every insert path via queries, periodic WorkManager job (6 h), and node start |
| Anonymity over latency | Tor-only transport, 3-hop routes with exponential delays, 15 s cover traffic, invites require a `.onion` address; messages fail closed instead of falling back to iroh |
| Wipe buttons | Settings → "Delete all messages" (messages table + VACUUM) and "Wipe everything" (stops node, deletes SQLCipher files, wipes Keystore alias + vault prefs, Tor state, caches, identity → onboarding) |
| Tests | 72 Rust unit tests in `core`; JVM unit tests for retention math and event parsing in `android` |

## Cryptographic design

- **Identity**: one 32-byte seed stored only encrypted on-device. It deterministically derives:
  - hybrid KEM keypair (X25519 static + ML-KEM-768; 32 + 1184 B public),
  - hybrid signing keypair (Ed25519 + ML-DSA-65; 64 + 3309 B signature),
  - deterministic KEM prekey,
  - iroh Ed25519 secret key (`SecretKey::from_bytes(seed)`).
- **Contact card / invite**: `nyx1.` + base64 of a self-signed card (`peer_id`, name, KEM key, prekey,
  signing key, iroh endpoint id, optional iroh relay URL, optional `.onion` address). Signature is
  hybrid Ed25519 + ML-DSA-65 over the encoded body. Peer id is 16 bytes (32 hex chars).
- **Session (ratchet.rs)**: proposed hybrid PQ ratchet. Initiator encapsulates to the peer's signed
  card (KEM + prekey), signs the init transcript with the hybrid signature; repeated init blob is
  attached until the peer replies. Each message carries a ratchet header (current ratchet KEM public
  key, KEM ciphertext that seeds the sending chain, previous chain length, index). Sending/receiving
  chain keys advance via BLAKE3; skipped message keys are retained in a bounded map; AEAD is
  XChaCha20-Poly1305 with the exact encoded header as AAD. Session state is only advanced after
  successful authentication; retired session ids are remembered to reject replays. Unauthenticated
  input is rejected before state changes.
- **Onion (sphinx.rs)**: sender builds a fixed-size 8192-byte packet with one layer per hop:
  `[hybrid KEM ciphertext][preamble flags|delay|next peer id|next iroh id|onion_len u8|next_onion (63 B)][AEAD(nonce||ct||tag)]`.
  Each layer is sealed to that hop's KEM public key. A hop peels its layer, gets either
  `Forward { next, next_iroh, next_onion, delay_ms, inner_packet }` or `Deliver { payload }`.
  The embedded next-hop `.onion` hint lets any relay forward the next packet over Tor even
  without sharing a contact list, so every hop-to-hop leg is Tor. Per-node replay guard
  (tag + TTL); delay bounded by `MAX_HOP_DELAY_MS` (60 s). Cover traffic builds the same shape
  with random payload; receivers drop it as garbage. Wire format is versioned.
- **Fragmentation (fragment.rs)**: `split_payload` → k = ceil(len/4096), m = max(1, k/2) parity;
  each `ShareEnvelope` has fixed size, magic `NXS1`, msg id, shard index/count, total length, BLAKE3
  fingerprint; `Reassembler` bounds memory/time and suppresses duplicates.
- **Local storage**: SQLCipher (`net.zetetic:sqlcipher-android:4.6.1`) with a random 32-byte
  passphrase. Both seed and passphrase are encrypted by an Android Keystore AES-256-GCM key
  (randomized IV, non-exportable) stored in private SharedPreferences. No plaintext identity or
  database key is written to disk. Database has `secure_delete=ON`; wipe deletes DB files,
  Keystore key, and Tor state. `allowBackup=false` prevents cloud backup.

## Protocol / wire summary

- Transport framing: one length-prefixed frame per packet (`[u32 BE len][packet]`) on Tor TCP
  streams to port 80 of the destination onion (iroh bidirectional streams with ALPN `nyx/1` and a
  16 KiB read cap exist only in iroh-only mode).
- **Anonymity mode (`enable_tor = true`, the app default)**: the iroh endpoint is never started.
  Every transmission (own messages, relayed onions, cover traffic) is dialed through Arti to the
  next hop's `.onion` address (taken from the sender's route for hop 1, and from the authenticated
  onion layer hint for forwarded hops, with the contact card as fallback). If Tor is not ready or a
  peer has no onion address, the send fails with an error event — it never falls back to iroh.
- Tor nodes publish an onion service and accept inbound streams, feeding bytes into the same
  `handle_inbound` path; inbound packets are peeled/reassembled/decrypted by the engine.
- If `enable_tor` is false there is an iroh-only mode (not exposed in the Android UI, intended for
  local experiments). It leaks IP addresses to peers and offers no anonymity.
- Events from Rust to Kotlin are JSON objects (`message`, `session`, `contact_added`,
  `contact_removed`, `card`, `status`, `error`); Kotlin polls `nativeNextEvent(id, 1000)` on an IO
  coroutine and persists engine state (`PersistedState` encode `NYXP`) into the encrypted `kv` table.
- Outbound packets are delayed locally by `delay_ms` (from the engine's mixing delay) then sent.

## Building and testing

### Rust core (host)

```bash
cd core
cargo test --lib                    # 72 unit tests, no network features
cargo check --features jni          # compiles networking + JNI bridge on host
```

### Cross-compiling the native library for Android

Requires Android NDK 27 (`/opt/android-sdk/ndk/27.2.12479018`), Rust target
`aarch64-linux-android` (and optionally `x86_64-linux-android`), and a bundled SQLite (enabled via
`rusqlite` `bundled` feature because Android has no system `libsqlite3`).

```bash
cd core
T=/opt/android-sdk/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$T/aarch64-linux-android24-clang \
CC_aarch64_linux_android=$T/aarch64-linux-android24-clang \
AR_aarch64_linux_android=$T/llvm-ar \
CXX_aarch64_linux_android=$T/aarch64-linux-android24-clang++ \
cargo build --release --features jni --target aarch64-linux-android

mkdir -p ../android/app/src/main/jniLibs/arm64-v8a
cp target/aarch64-linux-android/release/libnyx_core.so \
   ../android/app/src/main/jniLibs/arm64-v8a/
# Emulator ABI: repeat with x86_64-linux-android24-clang / x86_64-linux-android target
# and copy to ../android/app/src/main/jniLibs/x86_64/
```

### Android app

```bash
cd android
gradle testDebugUnitTest            # JVM tests: RetentionTest, CoreEventTest
gradle assembleDebug                # -> app/build/outputs/apk/debug/app-debug.apk
gradle assembleRelease              # -> app/build/outputs/apk/release/app-release.apk
```

The release APK is signed with a bundled self-signed **prototype** keystore
(`app/nyx-release.jks`, alias `nyx`) configured in `app/build.gradle.kts`. Replace it with your
own key (and rotate credentials out of the build file) before any real distribution; release
minification is disabled (`isMinifyEnabled = false`) because no on-device runtime verification has
been performed.

Requires `local.properties` with `sdk.dir=/opt/android-sdk` (already present in this workspace) and
JDK 17+.

## Verification status (honest)

**Verified in this workspace**

- `cargo test --lib` in `core/`: all 72 unit tests pass (crypto, identity, message, fragment,
  sphinx incl. onion-hint propagation, ratchet, engine simulation with an in-memory mixnet).
- `cargo check --features jni` passes on the host.
- Android aarch64 release cross-compile of `libnyx_core.so` succeeds with NDK 27.
- Android JVM unit tests (`RetentionTest`, `CoreEventTest`) pass via `gradle testDebugUnitTest`.
- `gradle assembleDebug` produces `app-debug.apk`; APK contains `lib/arm64-v8a/libnyx_core.so`,
  `lib/x86_64/libnyx_core.so` and SQLCipher native libraries (`libsqlcipher.so` for all ABIs).
- Earlier standalone probe compiled and linked `iroh 1.7 + arti-client 0.49` into an Android
  `aarch64` cdylib.

**Not verified here (no device/emulator/network egress in the build sandbox)**

- No on-device or emulator run: onboarding, Keystore wrap/unwrap, SQLCipher open, foreground
  service lifecycle, notification permission, WorkManager purge, and Compose flows have not been
  exercised on Android. They compile and link.
- Real end-to-end delivery over iroh (NAT traversal/relay) and over Tor (Arti bootstrap, onion
  service publication, dialing `.onion`) has **not** been tested at runtime; only that the code
  compiles and links for Android. Tor bootstrap requires outbound internet/plugable transports and
  can take tens of seconds to minutes; `Node` allows 180 s and reports `status` events.
- iroh on Android needs the JVM + application Context installed for its DNS resolver
  (`NativeCore.nativeInstallContext` called from `NyxApp`); release builds use `panic="abort"`, so
  calling `nativeOpen` before `nativeInstallContext` may abort the process.
- No device tests for battery/doze behavior of the `remoteMessaging` foreground service.

## Threat model and limitations

Nyx is a prototype with custom, unaudited cryptography (`crypto.rs`, `ratchet.rs`, `sphinx.rs`,
`fragment.rs`). Do not rely on it for high-risk communication. Specific caveats:

- **Not audited**: the hybrid ratchet and Sphinx construction are novel. They follow established
  primitives (X25519, ML-KEM-768, Ed25519, ML-DSA-65, XChaCha20-Poly1305, BLAKE3, Reed-Solomon)
  but the composition has not been reviewed. Libraries used: `ml-kem 0.3`, `ml-dsa 0.1`,
  `x25519-dalek 3`, `ed25519-dalek 3`, `chacha20poly1305 0.11` (RustCrypto).
- **Metadata / mixnet**: mixing only works among **your own contacts** as relays (no global mix
  population, no loop cover from other nodes). A contact relay sees per-hop delays, packet timing,
  and which peer id is next in the route (peer ids are not hidden from the hop that must forward).
  Cover traffic is generated only by local nodes with contacts (`cover_interval_secs`, default
  45 s from the app). Timing correlation and traffic analysis remain possible. `next_iroh` hints
  leak the next hop's endpoint id to the previous hop by design; iroh relays also see endpoint ids
  and connection metadata, though not message contents.
- **Transport privacy / anonymity mode**: the app runs **Tor-only** by default: the iroh endpoint
  is not started and all packets (including relay forwarding and cover traffic) are dialed via Arti
  onion services, so peers and relays never see your IP address. Sends fail closed if Tor is not
  ready or a contact lacks a `.onion` hint (no silent iroh fallback). Inbound connections arrive at
  your onion service through Tor. Caveats: the previous hop sees the next hop's `.onion` address
  (needed to forward); the destination knows which onion service was dialed; your Tor client's
  guard/exit path is ordinary Tor; network-level timing/volume correlation remains possible; and
  the optional iroh-only mode (`enable_tor = false`, not exposed in the UI) would leak your IP —
  do not enable it if anonymity matters. High latency is accepted by design: 3-hop routes with
  exponential per-hop mix delays (app default mean 4 s, max 20 s per hop), 15 s cover traffic, and
  Tor RTTs mean delivery can take many seconds.
- **Availability**: no store-and-forward, no offline delivery, no delivery receipts or read
  receipts, no retries, no multi-device sync. Both peers must be online simultaneously to exchange
  messages, and both must have finished Tor bootstrap and published an onion-bearing invite before
  adding each other (the Settings screen hides the invite until the onion service is ready). Slow
  Tor bootstrap or unreliable onion publication makes messaging fail closed with visible errors. If a message shard is lost, reconstruction relies on parity shards. Session init is
  retransmitted by attaching the signed init blob to subsequent messages until a reply arrives, but
  there is no explicit ack protocol. Reordering beyond the skipped-key window or session loss
  requires a new session; contacts must re-add if the engine state is lost (though sessions persist
  in the encrypted DB if not wiped).
- **Invites**: out-of-band `nyx1.` cards are self-signed, not trust-on-first-use verified in UI;
  compare peer ids/safety numbers out of band. A malicious invite can point `.onion` hints at
  arbitrary targets. A contact card without an onion address cannot be messaged in Tor-only mode.
  Names are truncated to 64 UTF-8 bytes.
- **Storage/wipe**: 7-day expiry is enforced by the app (DB rows, lazy query filter, WorkManager
  every 6 h, startup purge); if the device clock is changed, expiry math uses local time. Wipe
  best-effort deletes files (no guaranteed flash secure erase; `secure_delete` and VACUUM reduce
  remnants). SQLCipher DB and Tor state live in app-private storage; Android may keep backups only
  if the OS ignores `allowBackup=false` (explicitly disabled). Notifications may display message
  content on the lock screen depending on OS settings (currently notification shows only app status,
  not message text).
- **Cryptography details**: hybrid KEM concatenates X25519 + ML-KEM-768 shared secrets via BLAKE3
  domain-separated KDF; hybrid signatures require both Ed25519 and ML-DSA-65 to verify. Argon2id
  helper parameters are heavy for mobile (64 MiB, t=3, p=1) and is currently not on the hot path
  (identity seed is random, not passphrase-derived; no QR/backup import yet). No forward-secrecy
  claim beyond the ratchet's chain/ratchet key updates; the long-term identity key is static, so
  compromise of the seed allows impersonation/decryption of future sessions.
- **UI/UX**: minimal; no message delivery states, no attachments, no group chats, no typing
  indicators, no multi-language. Onboarding is local-only. Editing display name republishes the
  card for future contact additions but does not notify existing contacts (their stored name stays
  until re-added).
- **Android build targets**: `arm64-v8a` (devices) and `x86_64` (emulator) native libs are included;
  `armeabi-v7a`/`x86` have SQLCipher only (no `nyx_core`), so 32-bit devices are not supported.
  `androidx.work` purge runs only when WorkManager is scheduled (app launched at least once).
- **Tor state**: Arti state/cache directories are created under `filesDir/nyx`; wiping everything
  deletes them and the onion keys, rotating the onion address on next launch (contacts must then
  re-add your new invite).

## Invite format

`nyx1.` + URL-safe base64 (no padding) of: magic `NYXC`, version, `peer_id` (16 B), name, hybrid
KEM public key, prekey, hybrid verifying key, iroh endpoint id, optional relay URL, optional onion
address, created-at timestamp, and a hybrid signature over the body. Add contacts by pasting the
full string. Generation and parsing live in `core/src/identity.rs`.

## License

MIT OR Apache-2.0 (declared in `core/Cargo.toml`).
