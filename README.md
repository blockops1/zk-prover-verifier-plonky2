# ZK Prover & Verifier — Plonky2

A **complete, working Plonky2 ZK circuit** that generates and verifies Merkle proof attestations for on-chain provenance. Used by [ZK-RAG](https://github.com/blockops1/zk-rag-system) but self-contained — drop it into any project that needs fast, cheap ZK proofs.

---

## What this does

```
Document chunk text
       │
       ▼
┌──────────────────┐      ┌─────────────┐
│  Python prover   │      │  Rust       │
│  (hashes text →  │─────▶│  plonky2    │
│   Poseidon leaf) │      │  circuit    │
└──────────────────┘      └──────┬──────┘
                                 │  ZK proof
                                 ▼
                    ┌────────────────────────┐
                    │  Local verify          │  ✅  (this repo)
                    │  zkVerify/Kurier       │  ✅  (Kurier — this repo)
                    │  On-chain verifier     │  ✅  (SettlementPlonky2Pallet)
                    └────────────────────────┘
```

**The circuit** proves: *"I know a chunk of text whose Poseidon hash is L, and L is at position i in a Merkle tree with root R."*

**Public inputs:** `merkle_root | document_hash | ingestion_timestamp | ingestion_block`
**Private witnesses:** `leaf_hash | siblings[] | index_bits[]`

---

## Contents

| Directory | Role |
|-----------|------|
| `circuit/` | The plonky2 ZK circuit library (`zk-circuit` crate) |
| `prove-bin/` | Binary that generates a ZK proof from a JSON input |
| `verify-zk-proof/` | Binary that verifies a proof (local only, no chain) |
| `scripts/` | Kurier submission script + helper scripts |

---

## Quick start

### 1 — Install Rust

```bash
# Requires nightly (tested with 2026-03-26)
rustup install nightly-2026-03-26
rustup default nightly-2026-03-26
```

### 2 — Clone and build

```bash
git clone https://github.com/blockops1/zk-prover-verifier-plonky2.git
cd zk-prover-verifier-plonky2
cargo build --release
```

### 3 — Build a circuit for a given depth

```bash
# depth 8 supports trees up to 256 leaves
# --build-circuit is a mode of the `prove` binary — no separate binary needed
cargo run --release --bin prove-bin -- --build-circuit 8

# pre-built circuit saved to ./circuit_depth8.bin
# (or set CIRCUIT_DIR to store elsewhere)
```

### 4 — Generate a proof

The `prove` binary reads a JSON input and outputs a proof JSON to stdout:

```bash
cat > /tmp/input.json << 'EOF'
{
  "leaf_hash": "0x0123456789abcdef...",
  "document_hash": "0xfedcba9876543210...",
  "merkle_root": "0xaabbccddeeff0011...",
  "leaf_index": 42,
  "depth": 8,
  "siblings": ["0x...", "0x...", ...],
  "ingestion_timestamp": 1713000000,
  "ingestion_block": 12345678
}
EOF

cargo run --release --bin prove-bin -- /tmp/input.json > /tmp/proof.json
```

The input fields come from your Merkle tree JSON (the `paths` object at `$.paths.<leaf_index>`):
- `leaf_hash` → `paths.<leaf_index>.leaf_hash`
- `siblings` → `paths.<leaf_index>.siblings` (depth entries, one per level)
- `leaf_index` → `paths.<leaf_index>.leaf_index`
- `merkle_root` → top-level `root`
- `document_hash` → top-level `doc_id_hash` (Poseidon of doc_id bytes)

### 5 — Verify locally

```bash
cargo run --release --bin verify-zk-proof -- /tmp/proof.json
```

### 6 — Submit to Kurier (zkVerify)

[Kurier](https://kurier.xyz) verifies plonky2 proofs on-chain via their `SettlementPlonky2Pallet`.

```bash
# Requires a Kurier API key: https://dashboard.kurier.xyz
export KURIER_API_KEY=your_key_here

python3 scripts/kurier_submit.py /tmp/proof.json --chain-id 26514
# → job_id=... status=finalized
```

To use the testnet instead of mainnet:

```bash
python3 scripts/kurier_submit.py /tmp/proof.json --testnet
# Testnet chain ID: 2651420 (Horizen Eon testnet)
```

---

## Running the tests

```bash
cargo test -p zk-circuit
```

Tests cover:
- Depth 5 (32 leaves), depth 8 (256 leaves), max depth 12 (4096 leaves)
- Wrong sibling detection
- Wrong leaf index detection
- Wrong leaf hash detection

---

## Architecture

### Circuit design (`circuit/src/lib.rs`)

The circuit uses **Option A** — a private witness approach that avoids in-circuit text hashing:

```
Public inputs:
  merkle_root        — Poseidon hash, document's committed root
  document_hash      — Poseidon(SHA256(doc_id)) = leaf zero of Merkle tree
  ingestion_timestamp — Unix timestamp when root was published on-chain
  ingestion_block     — Block number when root was published on-chain

Private witnesses:
  leaf_hash          — Pre-computed Poseidon hash of chunk text (Python)
  siblings[]         — Merkle proof path (one HashOut per level)
  index_bits[]       — Leaf index as bits (LSB = bit 0)

Circuit constraint:
  verify_merkle_proof(leaf_hash, siblings, index_bits) == merkle_root
```

This avoids the plonky2 wire-aliasing issue that occurs when hashing large (1024-element) inputs with Poseidon.

### Proof serialization (`prove-bin/src/main.rs`)

The prove binary outputs 3 hex-encoded strings for Kurier submission:

| Field | Description |
|-------|-------------|
| `proof_hex` | Raw proof bytes, `0x`-prefixed |
| `public_inputs_hex` | plonky2 wire format: `write_usize(count) \|\| write_field_vec(pis)` |
| `vk_hex` | VK serialized via `ZKVerifyGateSerializer` |

Output JSON also contains base64-encoded versions for convenience.

### Local verification (`verify-zk-proof/src/main.rs`)

Uses `plonky2-verifier`'s public `verify()` API — the same check the zkVerify pallet runs on-chain. Input is the proof JSON produced by `prove-bin`.

### Kurier submission (`scripts/kurier_submit.py`)

1. Submits `proof_hex`, `public_inputs_hex`, and `vk_hex` to `POST /submit-proof/{api_key}`
2. Polls `GET /job-status/{api_key}/{job_id}` every 10s
3. Updates the proof JSON in-place with `kurier_job_id` and `kurier_final_status`
4. Terminal statuses: `finalized`, `verified`, `completed` → success

**Critical:** `vkRegistered: false` is required. `true` causes Kurier to return HTTP 500.

---

## Project structure

```
zk-prover-verifier-plonky2/
├── Cargo.toml              # Workspace: circuit, prove-bin, verify-zk-proof
├── circuit/
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs          # Circuit definition + witness filling
│       └── merkle_tree.rs  # Merkle tree utilities (tests only)
├── prove-bin/
│   ├── Cargo.toml
│   └── src/
│       └── main.rs         # prove binary: build → witness fill → prove → serialize
├── verify-zk-proof/
│   ├── Cargo.toml
│   └── src/
│       └── main.rs         # verify binary: deserialize → plonky2-verifier::verify
└── scripts/
    └── kurier_submit.py    # Kurier/zkVerify submission script
```

---

## plonky2 version note

This project uses the **zkVerify fork** of plonky2 (tag `v0.1.0`) via:

```toml
plonky2 = { git = "https://github.com/zkVerify/plonky2", tag = "v0.1.0" }
plonky2-verifier = { git = "https://github.com/zkVerify/plonky2-verifier", tag = "v0.2.1" }
```

The fork is API-compatible with plonky2 v0.2.2 but adds `ZKVerifyGateSerializer` for zkVerify-compatible VK serialization. Do not mix with the crates.io version of plonky2 in the same workspace — it will cause a dual-version conflict (`GoldilocksField` type mismatch).

---

## Kurier / zkVerify

| Item | Value |
|------|-------|
| Mainnet API | `https://api.kurier.xyz/api/v1` |
| Testnet API | `https://testnet.kurier.xyz/api/v1` |
| Proof type | `plonky2` |
| Hash function | `poseidon` |
| Settlement pallet | `SettlementPlonky2Pallet` |
| Docs | https://docs.zkverify.io |

**Horizen Eon mainnet chain ID:** `26514`
**Horizen Eon testnet chain ID:** `2651420`

---

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `CIRCUIT_DIR` | next to binary | Directory containing pre-built `circuit_depth{N}.bin` files |
| `LOG_DIR` | `./logs` | Directory for audit log files |
| `KURIER_API_KEY` | — | Kurier API key (required for Kurier submission) |
| `KURIER_API_URL` | `https://api.kurier.xyz/api/v1` | Override Kurier API base URL |
| `ZK_PROOFS_DIR` | `./zk_proofs` | Output directory for proof JSON files |
| `RUST_LOG` | `info` | Tracing verbosity |
