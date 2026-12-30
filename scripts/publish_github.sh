#!/usr/bin/env bash
# Publish this repository and the v0.1.0 release artifacts to GitHub.
# Usage: scripts/publish_github.sh [repo-name] [public|private]
# Requires `gh` authenticated (gh auth login or GH_TOKEN).
set -euo pipefail

NAME="${1:-nyx}"
VISIBILITY="${2:-private}"
DESCRIPTION="Nyx — serverless, anonymous, post-quantum P2P messenger for Android (Rust core: hybrid PQ ratchet, Sphinx mixnet, Tor-only transport, SQLCipher 7-day retention)."
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if ! gh auth status >/dev/null 2>&1; then
  echo "error: gh is not authenticated (run: gh auth login, or export GH_TOKEN=...)" >&2
  exit 1
fi

if ! git remote get-url origin >/dev/null 2>&1; then
  gh repo create "$NAME" "--$VISIBILITY" --description "$DESCRIPTION" --source . --remote origin --push
else
  git push -u origin main
  gh repo edit --description "$DESCRIPTION"
fi

if [ -f dist/nyx-0.1.0-release.zip ] && [ -f dist/nyx-0.1.0-release.apk ]; then
  gh release create v0.1.0 \
    dist/nyx-0.1.0-release.zip \
    dist/nyx-0.1.0-release.apk \
    dist/nyx-icon-1024.png \
    --title "Nyx 0.1.0 — anonymity-first prototype" \
    --notes "Signed debug-key prototype APK (arm64-v8a + x86_64) plus zipped release and icon.

- Tor-only anonymous transport (Arti onion services, fail-closed)
- Hybrid PQ crypto: X25519 + ML-KEM-768, Ed25519 + ML-DSA-65, XChaCha20-Poly1305
- Sphinx onion routing (1-3 hops, per-hop onion hints, exponential mix delays, cover traffic)
- Reed-Solomon message splitting, SQLCipher storage with 7-day expiry, Android Keystore vault
- Not audited; on-device/runtime networking not verified. See README for honest status."
fi
