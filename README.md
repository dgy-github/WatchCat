# WatchCat (`wcx`)

English | [简体中文](README.zh-CN.md)

**WatchCat** is a local-first, bounded-autonomy Personal Agent (PA) runtime built in Rust with a Tauri 2 + Svelte 5 desktop client.

Derived from the systems foundation of [BugleCat](https://github.com/dgy-github/BugleCat), WatchCat focuses on the background architecture required for a trustworthy personal agent: **disarmed-by-default durable goals**, **human-preemptible execution**, **OS-level sandboxing**, **soft-oracle action receipts**, and a **14-day Shadow compounding loop** gated by the 60-point singularity threshold.

## Core Architecture Pillars

1. **Event-Driven Durable Goals & Human Preemption (`wcx-protocol`, `wcx-app-server`)**
   - Atomic Compare-And-Set (`GoalSnapshot`) persistence decoupled from process-local `Armed` activation.
   - Pre-execution `TriggerGate` triage filters high-volume signals before spending primary model budget.
   - Deferred-slot preemption guarantees direct human turns immediately pause and preempt background work.
2. **Soft-Oracle Action Receipts & Shadow Compounding (`wcx-core/src/outcome.rs`)**
   - Tracks Autonomous Completion Rate (`ACR-strict` / `ACR-tolerant`) with 95% Wilson confidence intervals across task categories.
   - Generalizes verification beyond unit tests via `ActionReceipt` reconciliation (draft edit distance, state rollback checks, card acceptance vs. dismissal).
   - Memory re-ranking, model routing upgrades, and proactive wake thresholds run in `shadow` mode by default until passing the 14-day baseline gate.
3. **Attention-Aware Delivery Postures (`L0` / `L1` / `L2`)**
   - `L0 Digest`: Silent background collection folded into scheduled summaries.
   - `L1 Staged Draft`: Pre-researched drafts and one-click confirmation cards before crossing the 60-point singularity.
   - `L2 Bounded Auto`: Reversible actions auto-execute once a category crosses `n >= 30`, `ACR-strict` lower bound `>= 60%`, and `rework_rate <= 15%`. Irreversible external actions remain gated by `action_review` and explicit confirmation.
4. **OS-Level Isolation & Read/Write Barriers (`wcx-tools`, `wcx-sandbox`)**
   - Rootless Windows AppContainer isolation (`os_sandbox = "enforce"`), bounded parallel read-only batches, serial write barriers, and zero-trust MCP tool classification.

## Workspace Layout

- `rust/crates/wcx-*` — 11 native Rust workspace crates (`wcx-protocol`, `wcx-thread-store`, `wcx-config`, `wcx-sandbox`, `wcx-provider`, `wcx-mcp`, `wcx-context`, `wcx-tools`, `wcx-core`, `wcx-app-server`, `wcx-cli`)
- `rust/gui/` — Tauri 2 + Svelte 5 desktop client
- `rust/harness/` — Composable TOML runtime profiles and capability bundles
- `docs/` — Architecture blueprints (`pa-background-engine-roadmap.zh-CN.md`, context compression safety protocol, compounding feedback design, cognitive loop audit)

## Quick Start

```powershell
# Build & check CLI
cargo check --manifest-path rust\Cargo.toml --workspace
cargo run --manifest-path rust\Cargo.toml -p wcx-cli -- --help

# Run desktop client (dev)
cd rust\gui
npm ci
npm.cmd run tauri -- dev --target x86_64-pc-windows-msvc
```

Configuration lives in `~/.watchcat/config.toml` (see `config.example.toml` and `mcp.example.toml`).

## License

MIT
