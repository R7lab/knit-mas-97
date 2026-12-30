# 🧶 KNIT-MAS 97™

### *The Internet's Least Tasteful TLS Inspector*
**Fly.io Hack-mas 2026 Entry #2 · Targeting the $1,000 *Ugliest Sweater Award***

[![PQC TLS cloudflare.com](https://pqc.r7ai.xyz/badge/cloudflare.com.svg)](https://pqc.r7ai.xyz/badge) [![PQC TLS github.com](https://pqc.r7ai.xyz/badge/github.com.svg)](https://pqc.r7ai.xyz/badge)

> Your website has encryption. But would Grandma wear it?

**Live Sprite:** https://knit-mas-97-casbr.sprites.app  
**Source & Release:** https://github.com/R7lab/knit-mas-97 (`v1.0.0`)  
**Sibling Entry (Security / Connector Proof):** https://github.com/R7lab/flint-sprite-vault

![KNIT-MAS 97 live demo](assets/knit-mas-97-demo.gif)

---

## Why It's Gloriously Awful (and Actually Real)

KNIT-MAS 97™ is a malfunctioning 1997 North Pole department-store website running live on a **Fly.io Sprite** (`app:hackmas`). A judgmental grandmother (`GRANDMA.EXE`) inspects a real TLS handshake through a **Fly.io Sprites Connector** (`flint-canary-audit`) and knits a personalized, downloadable **800×960 standalone SVG ugly Christmas sweater** based on the **negotiated** key-exchange group:

| Observed negotiated group | Verdict | Sweater |
|---|---|---|
| Hybrid PQC (`X25519MLKEM768`, `ML-KEM`, etc.) | **NICE** | Santa's Sunburn knit, gold collar & candy cane, deluxe snowflakes, ceremonial sequins |
| Classical ECDHE (`X25519`, `secp256r1`, `P-384`, `ffdhe*`, etc.) | **NAUGHTY** | Crooked sleeves, transparent moth holes, dangling yarn thread, embroidered lump of coal |
| Missing, ambiguous, timeout, or upstream error | **UNRATED** | Unfinished gray sweater, tangled yarn — *never* awards coal for an outage |

Every verdict also pulls live **Stellar Testnet** ledger telemetry from the same Connector feed and uses `ledgerSequence % 8` to pick the decorative Fair Isle band swatch (**North Pole Ledger Weather Station**). Verdicts are **not** written on-chain.

### Live Probe Matrix (Observed at Deploy)
| Domain | Negotiated Group | TLS | Verdict |
|---|---|---|---|
| `cloudflare.com` | `X25519MLKEM768` | `TLSv1.3` | **NICE** |
| `stellar.org` | `X25519MLKEM768` | `TLSv1.3` | **NICE** |
| `fly.io` | `X25519MLKEM768` | `TLSv1.3` | **NICE** |
| `r7ai.xyz` | `X25519MLKEM768` | `TLSv1.3` | **NICE** |
| `github.com` | `X25519` | `TLSv1.3` | **NAUGHTY** |

*(Results reflect one observed handshake from our probe and can vary by client, location, and server config.)*

---

## Features & Four Easter Eggs

- **Pure CSS / SVG / Web Audio — Zero Dependencies:** Zero npm packages, zero external CDNs, zero Google Fonts, zero inline `on*` handlers. Node.js built-ins only (`node:http`, `node:crypto`, `node:fs`, native `fetch`).
- **Downloadable Certificate (`💾 SAVE TO MY 3½" FLOPPY`):** Generates a standalone **800×960 XML-escaped SVG** using a shared 40×32 pixel V-stitch matrix (`<path>` + `<use>`), zero embedded JS, zero external assets.
- **Accessibility:** Visible `REDUCE MOTION` checkbox initialized from `prefers-reduced-motion` and persisted in `localStorage`.
- **Easter Egg ① — Honest Drawer Counter:** Green seven-segment counter counting *only* real completed `NICE`/`NAUGHTY` verdicts retained on Sprite NVMe (FIFO cap `97`). At 97: `DRAWER FULL — OLDEST SWEATER DONATED`.
- **Easter Egg ② — Konami Code (`↑ ↑ ↓ ↓ ← → ← → B A`):** Toggles **GRANDMA OVERCLOCKED** — sunglasses, extra reindeer accents, and `128-BIT CHRISTMAS SPIRIT` badge.
- **Easter Egg ③ — `UNRAVEL YARN!!!`:** Red panic button unravels the local sweater into a ball of wool (*"Local embarrassment removed. Historical embarrassment remains."*). Server drawer remains untouched.
- **Easter Egg ④ — *Deck the Handshakes* (8-bit Web Audio):** Muted by default. Plays a 144 BPM square-wave melody + triangle bass on verdict reveal (sparkling chime for `NICE`, descending comic bass slide for `NAUGHTY`).

---

## Architecture & Security Boundary

```text
Public Browser
  │ same-origin POST /api/knit { "host": "<allowlisted>" }
  ▼
Fly.io Sprite #2 · knit-mas-97 · label: app:hackmas
Node.js :8080 ─── bounded FIFO NVMe ledger (97 records, zero IPs)
  │ fixed internal gateway (no Authorization header set by app)
  ▼
Fly.io Sprites Connector (flint-canary-audit)
  │ injects Bearer credential outside the Sprite
  ▼
Live TLS probe + Stellar Testnet ledger brief
```

### Guardrails
- **Exact Allowlist:** Only `stellar.org`, `cloudflare.com`, `github.com`, `fly.io`, and `r7ai.xyz`. Arbitrary URLs, ports, paths, and IPs return `400`.
- **Zero Secrets in Sprite:** Reuses the existing `flint-canary-audit` Connector scoped to `{"sprite_labels":["app:hackmas"]}`. The app never sets an `Authorization` or `Cookie` header.
- **Strict CSP:** Computed automatically at startup with a **SHA-256 hash** pinning the single inline `<script>` (`default-src 'none'; script-src 'sha256-...'`).
- **Hardened Upstream Fetch:** `redirect: 'manual'`, 8s timeout, 128 KiB capped read, per-IP rate limit (`10/min/IP`, `429` + `Retry-After` using verified `fly-client-ip` header), concurrency cap (`8`).
- **Privacy:** Drawer records never store client IPs. `UNRATED` failures are never persisted as sweaters.

---

## Honest Limitations

- A single TLS observation does **not** prove overall site security or complete post-quantum readiness.
- Classical key exchange (`X25519`) is still secure against classical attackers; it simply lacks a hybrid post-quantum component in that observed handshake.
- Stellar Testnet ledger sequence provides decorative pattern inspiration only — verdicts are not attested on-chain.

---

## Local Verification

```bash
node --test
```

Covers verdict classification (`NICE`/`NAUGHTY`/`UNRATED`), XML escaping, frozen outbound headers without `Authorization`, strict SHA-256 CSP, health redaction, allowlist enforcement, rate limiting (`429`), redirect blocking, `UNRATED` non-persistence, zero-IP drawer storage, and FIFO cap `97`.

---

## License

MIT — see [LICENSE](LICENSE).
