# SceneSafe Read-Only Proof Cockpit — Design System Notes

## Visual Direction
SceneSafe uses a warm editorial interface designed for calm, high-trust incident review alongside the TrueForge Chat UI:
- **Canvas**: Warm cream (`#faf9f5`) with soft cream bands (`#f5f0e8`) and warm card surfaces (`#efe9de`) separated by subtle hairlines (`#e6dfd8`).
- **Dark Product Surfaces**: Warm espresso (`#181715`, `#1f1e1b`, `#252320`) reserved for live server activity feeds, cryptographic audit chains, and the footer.
- **Primary Accent**: Muted warm coral (`#cc785c`, active `#a9583e`) used sparingly for primary actions (`Download PDF`) and waiting-for-human indicators.
- **Semantic Status Colors**: Calm forest green (`#2d7a47` on `#eef6f0`) for verified clean vaults and safe fixes; warm amber (`#a16207` on `#fbf6e9`) for paused/missing-data states; muted crimson (`#b53838` on `#fdf2f0`) for blocked threats and unsafe fixes.

## Typography
- **Display**: `Cormorant Garamond` (`font-display`) for card titles and wordmark.
- **Body & UI**: `Plus Jakarta Sans` for plain-English summaries, tabs, and actions.
- **Telemetry & Hashes**: `JetBrains Mono` (`font-mono`, `tabular-nums`) for percentages, traffic volumes, Ed25519 key IDs, SHA-256 digests, and audit-chain rows.

## Information Hierarchy
1. **Top Navigation & 1-Line Subtitle**: Sequential plain-English scenario tabs (`1. Buggy Update` through `5. Missing Data`, mapped to canonical API IDs `S1`, `S2`, `S3`, `D3`, `S6`), `How It Works` modal trigger, and `Download PDF`.
2. **Plain-English Summary Cards**: Three equal-height cards answering *What Happened?*, *Is Everything Safe?* (with Safe Fix vs. Blocked Unsafe Fix comparison), and *Human Safety Lock (Can AI Act Alone?)*.
3. **Charts & Live Activity**: Balanced two-column row pairing the synchronized percentage/volume chart (`Failed Requests %`, `Attack Traffic %`, `1% Safe Limit`) with the read-only `Live Activity` feed (`OK`, `Error`, `Blocked`).
4. **Expandable Technical Proof & Crypto Logs Drawer** (collapsed by default): Reveals full `Quarantined Payloads` / `Verified Log Vault`, `TrueForge Gate Proofs` (`plan_hash`, `scenesafe-ro :8201`, `scenesafe-act :8202`, Wilson 95% UB), `Tamper-Evident Audit Chain`, and raw bridge metadata with full word wrapping.

## Strict Security & Read-Only Boundary
- No mutating action buttons (`Allow`, `Deny`, `Sign`, `Reset`) ever appear in the browser.
- Tokens and signing keys remain strictly out of browser memory (`actuationKeysMounted: 0`, `browserMutationsAllowed: false`).
- `server.ts` enforces HTTP `405 Method Not Allowed` on all non-`GET`/`HEAD` requests under `/api/proof/*`.
