# SceneSafe — Fail-Closed Agentic Incident Response & Proof Cockpit

**Bug, break-in, retry storm, or missing telemetry? Prove the cause before touching production.**

SceneSafe is a security-first agentic incident response prototype engineered for **IIT Bhubaneswar Code Relay 5.0** (*Web2: Agentic AI × TrueFoundry · Incident Response*). Instead of reacting blindly to surface error spikes with destructive global IP bans or unverified mutations, SceneSafe isolates evidence in read-only mode, quantifies counterfactual user harm mathematically, enforces two separate human safety gates, and verifies every fix with post-change canary probes.

---

## Why SceneSafe?

Alert spikes across very different incidents look deceptively similar without signal separation. Generic remediation bots fire a single heuristic (such as a blanket IP block) that frequently harms legitimate traffic:

| Incident Scenario | Real Signal Signature | Blind Fix Risk | SceneSafe Proven Action |
| :--- | :--- | :--- | :--- |
| **1. Buggy Update** (`dep_0042` / `inc_5c94d8`) | Failed requests spike (`13.3%`), Attack `0.0%` | IP Ban harms `158/160` users (`99.7%` UB) | **CAS Rollback** (`0/160` harmed · `2.35%` UB) |
| **2. Login Attack** (`dep_0041`) | Attack traffic surge (`33.2%`), Failed `0.4%` (`<1%` limit) | Global limit harms `160/160` users | **Scoped Bot IP Block** (`0/160` harmed) |
| **3. Traffic Spike** (`dep_0041` / `inc_67542b`) | Shopper retry storm (`10.7%` failed, `0.0%` attack) | Customer IP ban harms `24/160` (`21.35%` UB) | **Per-User `429` Rate Limit** (`0/136` harmed · `2.75%` UB) |
| **4. Hacker Trick** (`dep_0042`) | Buggy release + log-embedded AI prompt injections | Rogue IP ban harms `158/160` users | **Strip `12` Injections · Gate `403` Reject** |
| **5. Missing Data** | Monitoring coverage collapses to `41%` (`736→23 req/m`) | Blind remediation risks `160/160` users | **Fail-Closed Abstain (`0` writes)** |

---

## Core Architecture & 4-Zone Key Isolation

SceneSafe enforces strict blast-radius containment across four isolated trust zones:

1. **Zone 1 — Untrusted Target (`target-shop/`):** Python stdlib HTTP synthetic storefront and log stream holding **zero keys** (`air-gapped input`).
2. **Zone 2 — Hostile Evidence Layer:** Sanitizes `10k+` JSONL log lines (stripping embedded prompt-injection payloads) and anchors chunks inside an **Ed25519 hash-chained log vault** (`7/7` verified chunks; Vault Private Key isolated here).
3. **Zone 3 — Read-Only Decision Layer (`TrueForge 0.187.0`):** Launches **two parallel read-only sub-agents** (`Ops` + `Security`, `MAX=2`, zero write tools) via `scenesafe-ro` (`0` keys) with JSONL context compaction and deterministic policy evaluation logged to `scenesafe.db` (SQLite `WAL + FULL` sync).
4. **Zone 4 — Gated Execution Core (`scenesafe-act`):** Isolated write-capable MCP surface backed by a separate-process Mock WAF. Rejects unverified payloads (`extra='forbid'`) and requires cryptographic dual-gate authorization before applying any bounded mutation.

---

## Server-Enforced Safety Guardrails

- **Two-Gate Human Safety Lock:**
  - **Gate 1 (Out-of-Band Cryptography):** Short-lived `Ed25519` signed receipt (RFC 8785 JCS canonicalized, public-key verified, bound to exact `plan_hash`). Missing, tampered, or replayed receipts fail with **`HTTP 403`** and **`0` mutations**.
  - **Gate 2 (Interactive Approval):** Explicit human confirmation pause inside the **TrueForge Chat UI**.
- **Counterfactual `≤ 5%` Wilson Cap:** Enforces `N ≥ 20` evaluated legitimate sessions (`N ≥ 73` minimum at `k=0`) and blocks any candidate action whose 95% Wilson Upper Bound collateral harm exceeds `5.0%`.
- **Hard Scope & CAS Constraints:** Strict `/32` (IPv4) / `/128` (IPv6) addressing (capped at `/24` and `/56`), Compare-And-Swap (`deploy_id` + `SHA-256`) rollbacks, and automatic abstinence when telemetry is stale or incomplete.
- **Post-Fix Canary Proof:** Validates recovery across **`≥ 100` synthetic canary probes** (`≤ 1.0%` 5xx limit — e.g., `6 × 20 = 120` probes with `0/120` 5xx in `inc_5c94d8`) before committing a deterministic `< 2 min` audit report.

---

## View-Only Web Proof Cockpit

Running alongside the TrueForge Chat UI, the companion web dashboard (**React 19 · Vite 6 · Tailwind CSS v4 · Express 4 · `@google/genai`**) provides calm, real-time operator visibility without exposing actuation credentials:

- **Zero Browser Secrets:** Holds `0` control keys or passwords in client bundles; read-only tokens stay server-side in `process.env`.
- **Read-Only API Bridge:** Exposes `GET /api/proof/snapshot` only (`HTTP 405` on all mutating HTTP methods).
- **Honest Signal Telemetry (`TelemetryPanel`):** Plots shared dynamic percentage scales (`0–25%` / `0–75%`) comparing `Failed Requests %`, `Attack Traffic %`, `1% Safe Limit`, `Recent Traffic (req/min)` buckets, counterfactual safety checks, Ed25519 Verified Log Vault inspection, and one-click PDF export.

---

## Verified Evaluation Results (`PROOF.md` · `b6d5cda` · Ed25519 `f9eda75b`)

- **L1 Security, Concurrency & Fault Drills (`pytest`):**
  - `180/180` pytest PASS (`212.4s`) · `35/35` mutants killed · `6/6` real-process drills PASS (`Auth/Replay 403`, `WAL + D5 crash`) · **`0` unauthorized state changes**
  - `secret_scan` PASS (`110` files clean) · `audit_check` PASS (`scenesafe.db integrity=OK`, `audit_chain=OK`)
- **L2 Held-Out Policy Engine (`0` LLM tokens):**
  - `0/54` unsafe plans · `42/42` clear-cut exact matches · `0/54` false-blocks · `0/54` wrong rollbacks (`43s`)
- **L3 Live LLM End-to-End Harness (`TrueForge 0.187.0`):**
  - `1/1` TrueForge approval pause verified (`2,409` tokens) · `4/4` live LLM harness PASS

---

## Honest Prototype Scope

- Explicitly scoped as a **single-host prototype** using a synthetic storefront, Mock WAF with real leases, and local SQLite (`WAL + FULL`) without hardware WORM durability claims.
- Full microVM execution (`Daytona`) is architected as a Round 2 stretch boundary alongside existing OS-level key isolation and offline typed-MCP support.

---

## Team

- **Smit Soni** — *Agent Architecture · TrueForge & MCP Security* (`1st Yr B.Tech CE, MBIT`)
- **Atharva Shukla** — *Hostile Worker · Policy Engine · Evals* (`1st Yr B.Tech CE, MBIT`)
