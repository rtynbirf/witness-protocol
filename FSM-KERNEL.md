# FSM-KERNEL: stateful transition boundary

This repository now distinguishes two interfaces:

- `fsm.decide(state, facts)` is a **pure policy function**. It is useful for
  simulation and must never be treated as an authoritative state transition.
- `fsm_kernel.transition(...)` is the stateful boundary. It derives current
  state from a SQLite ledger, serializes writers with `BEGIN IMMEDIATE`,
  enforces actor capabilities, rejects duplicate event IDs, requires a
  SHA-256 proof reference, and records a hash-linked event transactionally.

## Guarantees and limits

The kernel prevents callers from selecting an arbitrary starting state through
its stateful API. It rejects duplicate event IDs and detects modification,
reordering, truncation relative to the materialized head, and broken hash links
when the ledger is verified.

A local hash chain is **tamper-evident, not tamper-proof**. A principal able to
rewrite both the database and its metadata can reconstruct it. Production
deployment therefore still requires protected Git history, independently
stored checkpoints, and a verifier outside the executor's authority domain.
The proof digest is a reference/integrity value; this implementation does not
claim to validate the semantic truth of the referenced evidence.

The authority mapping is supplied by the caller in this first increment. It is
a policy input, not a protected identity provider. Do not grant execution
authority based on self-asserted agent metadata. The next increment must bind
this mapping to a protected, versioned authority manifest and add independent
attestation.

## API

```python
transition(
    "state.sqlite",
    event_id="unique-event-id",
    actor="ci-runner",
    proof_sha256="<64 lowercase hex characters>",
    facts={...},
    authority={"ci-runner": ["execute_transition"]},
)
verify_ledger("state.sqlite")
```

The initial state is always `OBSERVE` for a new ledger. The caller cannot
supply `state` or `from_state`.
