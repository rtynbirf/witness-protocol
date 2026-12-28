# FSM-KERNEL: stateful transition boundary

This repository distinguishes two interfaces:

- `fsm.decide(state, facts)` is a **pure policy function** for simulation. It is
  not an authoritative state transition.
- `fsm_kernel.transition(...)` is the stateful boundary. It derives current
  state from SQLite, serializes writers with `BEGIN IMMEDIATE`, loads actor
  capabilities from the fixed `authority.json` manifest, rejects duplicate
  event IDs, requires a SHA-256-shaped evidence reference, and records a
  hash-linked event transactionally.

## Authority boundary

The transition API no longer accepts an authority mapping from its caller.
The manifest is versioned and validated strictly; malformed or unavailable
manifests fail closed. This removes the direct API-level privilege-map injection
present in the first increment.

**This is not cryptographic actor authentication.** A process able to replace
the checked-out code or manifest can still alter policy. Production use requires
protected branch/review controls and a verifier outside the executor's write
authority. Do not treat the actor string as a verified identity merely because
it appears in the manifest.

## Evidence and history limits

The `proof_sha256` field is only a digest-shaped reference included in the
event hash. This kernel does not fetch, authenticate, or semantically validate
the referenced evidence. A caller can still submit a fabricated digest.

The local hash chain is **tamper-evident, not tamper-proof**. A principal able
to rewrite both the database and its metadata can reconstruct it. Independent
checkpoints and an independently operated verifier remain required.

The verifier checks sequence continuity, predecessor links, event hashes, and
the materialized head. It does not by itself prove the truth of facts or the
identity/independence of the actor.

## API

```python
transition(
    "state.sqlite",
    event_id="unique-event-id",
    actor="ci-runner",
    proof_sha256="<64 lowercase hex characters>",
    facts={...},
)
verify_ledger("state.sqlite")
```

The initial state is always `OBSERVE` for a new ledger. The caller cannot
supply `state`, `from_state`, or an authority mapping.
