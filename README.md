# Verifiable audit log (Merkle tree + Ed25519)

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Fhionnghaile/crypto-audit-log/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Fhionnghaile/crypto-audit-log)

<!-- at-a-glance -->
> **An append-only log where any change to a past entry is cryptographically detectable in O(log n).**  
> **Result:** 22 tests (pytest, counting parametrised cases): exhaustive inclusion and consistency to n=24, RFC 6962 reference roots matched, forged-checkpoint rejection.  
> **Mutation score:** **95%**: the tests catch 193 of 204 deliberately injected bugs (mutmut 2.5.1, 28 Nov 2026). The work that raised it also found and fixed a deviation from RFC 9162 in proof verification (see below).  
> **Reproduce:** `pytest -q`  
> ![CI](https://github.com/fhionnghaile/crypto-audit-log/actions/workflows/ci.yml/badge.svg) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Fhionnghaile/crypto-audit-log/badge)](https://scorecard.dev/viewer/?uri=github.com/Fhionnghaile/crypto-audit-log)
>
> **What this is worth:** Lets you *prove* to a regulator, auditor or court that your records were never altered — not just assert it.


A tamper-evident, append-only log where any entry is provable against a **signed root** - and any
rewrite of history is detectable. **RFC 6962** (Certificate Transparency) Merkle construction;
primitives from `hashlib`/`cryptography` (you compose, you don't roll your own).

## Guarantees
- **Inclusion proof** (O(log n)): entry *e* is under checkpoint root *R*.
- **Consistency proof**: checkpoint N+1 is an append-only extension of N - no entry was changed or removed.
- **Signed checkpoints**: the root is signed (Ed25519); a forged root fails.

## Test it
```bash
pip install -e ".[dev]" && PYTHONPATH=src pytest -q
python -m auditlog.cli    # demo: append, checkpoint, prove, tamper->fail
```
The suite is **exhaustive** - it verifies inclusion for *every* entry of every tree up to size 24,
consistency for *every* (m, n) pair, proof length is logarithmic, and every tamper/forgery is rejected.

## Matched to the RFC, not only to itself
Self-consistent proofs can still be wrong in a way that is consistent with itself (swap the 0x00/0x01
domain-separation prefixes, for example, and every proof still verifies). The suite therefore pins the
tree to the **RFC 6962 reference roots** for the standard eight test leaves, the same values the
Certificate Transparency test suites use.

**A deviation found and fixed (28 Nov 2026).** Raising the mutation score meant writing tests for the
edges, and one of them failed. The verifiers checked the wrong index at the end of the walk (`fn`
rather than `sn`, against RFC 9162 sections 2.1.3.2 and 2.1.4.2). As a result an empty proof, with a
root equal to the leaf's own hash, "proved" the entry was in a tree of **any** size. It was not
exploitable where size and root come from a signed checkpoint: an exhaustive test to 24 entries shows
a proof never verifies against another tree's genuine size and root. It was wrong all the same, and the
fix is pinned by a test that fails on the old code and passes on the new.

## What it does *not* do
Timestamping authority, gossip/witnessing (to stop split-view), or at-rest encryption - a Merkle log
proves *integrity and append-only-ness*, not confidentiality. Stated plainly because that honesty is
the point.

## License
MIT.

## Key decisions

- A Merkle tree (RFC 6962), not a hash-chain — logarithmic inclusion and consistency proofs that catch silent edits.
- Domain-separated hashing to resist second-preimage attacks.
- Ed25519-signed checkpoints a third party trusts without replaying the log.

## Scope & limits

- Integrity, not confidentiality — it proves a record is unaltered, not that it is secret.
- Checkpoint custody and publication is the operator's trust root.

