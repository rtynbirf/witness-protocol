# FSM-KERNEL: stateful transition boundary

This repository distinguishes two interfaces:

- `fsm.decide(state, facts)` is a **pure policy function** for simulation. It is
  not an authoritative state transition.
- `fsm_kernel.transition(...)` is the stateful boundary. It derives current
  state from SQLite, serializes writers with `BEGIN IMMEDIATE`, loads actor
  capabilities from the fixed `authority.json` manifest, rejects duplicate
  event IDs, requires a SHA-256-shaped evidence reference, and records a
  hash-linked event transactionally.

## Transactional Authority Registry

The first database initialization imports `authority.json` exactly once into
`authority_versions` and creates `authority_head`. Subsequent transitions
read only the SQLite registry while holding `BEGIN IMMEDIATE`. Policy changes
must use `update_authority_signed()`: the legacy unsigned `update_authority()`
entry point now fails closed. A signed update is verified against an
operator-supplied trust-root mapping and must bind the exact current policy
hash before the transaction appends its version and envelope. New events store
`authority_version` and `authority_hash` in the same transaction. Existing
events retain NULL bindings and are reported as PARTIAL.

## Authority boundary

The transition API no longer accepts an authority mapping from its caller.
The bootstrap manifest is versioned and validated strictly; malformed or unavailable
manifests fail closed. It is not reread for ordinary transitions after bootstrap. This removes the direct API-level privilege-map injection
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

## Independent verification boundary

`fsm_verifier.py` is a separately implemented, read-only replay verifier. It
does not import `fsm.py` or `fsm_kernel.py`; it independently derives the
next state from Canon v1 predicates and checks every recorded transition,
event hash, sequence number, predecessor hash, and materialized head.

Run it with:

```sh
python3 -c 'from fsm_verifier import verify_ledger; print(verify_ledger("state.sqlite"))'
```

`fsm_verifier` needs the `cryptography` package (`python3 -m pip install -r requirements.txt`)
for its Ed25519 authority-signature checks; the ledger itself is plain SQLite.

The test suite includes exhaustive differential vectors over all 1,024 boolean
fact combinations for each non-terminal state, plus a re-hashed illegal-event
case. Differential agreement is evidence of implementation conformance over
the tested domain, not proof that the Canon itself is correct.

The verifier still does not authenticate actor identity, validate the semantic
truth of external evidence, or protect a local database against an attacker
who can replace both the ledger and the verifier code. Those require separate
trust anchors and external checkpoints. A valid local replay is therefore not
a `PROVEN` account-wide health claim.


## Authority activation order

Each newly created authority version records `effective_seq`, the first
ledger sequence at which that policy may authorize an event. Policy updates
and transitions serialize under the same SQLite writer lock, so the verifier
can independently require each event to reference the highest policy version
effective at that sequence. A legacy registry migrated without this field is
not backfilled from wall-clock timestamps: its historical activation order
cannot be reconstructed safely and verification remains PARTIAL until an
external checkpoint or explicit migration evidence resolves that boundary.


## Cryptographic authority status

`update_authority_signed(db_path, envelope, trusted_roots)` verifies the
actor certificate and policy signature before writing. The trusted-root mapping
must be provisioned and supplied by the operator; it is never read from the
repository, SQLite database, or signed envelope. No production trust root is
embedded in this repository.

The independent verifier distinguishes structural replay from cryptographic
authority trust:

- `SIGNED_CHAIN_VALID`: every authority version is signed and verified with
  the supplied external roots.
- `PARTIAL_UNSIGNED_HISTORY`: at least one version is unsigned, even when
  later signed versions verify.
- `ROOTS_NOT_SUPPLIED`: signed envelopes exist but the verifier was not given
  the operator's root mapping.
- `UNSIGNED_HISTORY`: no signed authority version exists.

The top-level ledger status is `PARTIAL` unless the complete authority history
is cryptographically verified. The boolean `valid` means structural replay
succeeded; it does not override the `PARTIAL` trust status. The initial
bootstrap version remains unsigned and is not retroactively authenticated.
