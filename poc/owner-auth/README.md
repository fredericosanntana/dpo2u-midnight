# Owner check without SHA-256: proof of concept

Study only. Nothing in `compact/` changes, nothing is deployed, and `npm test` does not run this folder.

## Why

In compactc 0.36.0, `persistentHash` is SHA-256. The SHA-256 chip in midnight-zk loads a spread
lookup table of 7,933 rows, so any circuit that calls it needs k ≥ 13, with a prover key of about
11 MB. Without it, the same small circuits fit in k ≤ 10.

On main c8c61d4, 81 circuits sit at exactly k = 13. Most are small owner-only writes (29–60 ZKIR ops),
such as `AgentRegistry.registerAgent` and `ConsentRegistry.grantConsent`. The only reason they are at
k = 13 is the owner check:

```
persistentHash([pad "dpo2u/owner/v1", pad <Contract>, owner_secret]) == owner_commit
```

The circuits that already avoid `persistentHash` show the floor. For example, `isEligible` uses one
`transientHash` and sits at k = 9. (Source: the zk.golf table in
`/mnt/project-files/zkgolf/circuitos-dpo2u-k.md`.)

## The risk the swap brings

The Compact runtime documents `transientHash` this way: "not guaranteed to persist between upgrades.
It should not be used to derive state data". `owner_commit` is state data. If a compiler or runtime
upgrade changed the Poseidon parameters, a commitment stored with the old version would never match
again, and the owner would be locked out of every owner-only circuit.

The repo already stores `transientHash` outputs on the ledger:

- the TravelRuleGate v12/v13 and IssuerControls sanctions-tree roots;
- screening digests;
- the sanctions-list hash that providers sign.

Those values are rebuilt with every new list, so a change costs one list re-sign, not a lockout. An
owner commitment has no such natural refresh, which is why it needs its own answer.

## Three variants, measured on one small contract

All three are the same two-circuit registry (`registerAgent`, `deactivateAgent`). Only the owner
check differs.

| variant | ledger | hot-path check | if transientHash changes |
|---|---|---|---|
| A `OwnerAuthPersistent` (today) | `owner_commit` (SHA-256) | persistentHash | not affected |
| B `OwnerAuthTransient` | `owner_commit` (SHA-256) + `owner_check` (Poseidon) | transientHash | the hot path fails closed; the owner calls `resyncOwnerCheck` once (k ≥ 13), which proves the stable SHA-256 commitment and stores the new `owner_check` |
| C `OwnerAuthPubkey` | `owner_key` (Jubjub point) | `ecMulGenerator(scalar) == owner_key` | not affected: scalar multiplication on a fixed curve has no hash parameters |

Notes:

- **B never weakens access.** A stale `owner_check` refuses everyone, the owner included. Only the
  holder of the SHA-256 preimage can re-sync it. The extra cost is one more ledger field and one
  more circuit. Both commitments are domain-tagged, and they use different tags.
- **C stores a public key, which opens a later path to signatures.** The cost is an embedded-curve
  scalar multiplication per call, whose k still has to be measured. Per-contract separation moves
  off chain: `owner-auth.ts` derives one scalar per contract from the master secret, so one secret
  never gives the same key in two contracts. That is the same property the per-contract tag gives
  today, and `owner-commit.test.ts` checks it.
- **Both B and C change the deployment interface.** The constructor arguments change, and
  `scripts/owner.ts` has to derive the new values. Contracts already on preview keep variant A until
  they are redeployed.

## What does not move with this change

- **Approver circuits.** The four-eyes check also hashes the approver secret with `persistentHash`.
  It would need the same treatment.
- **`LegalOrderRegistry.isActiveFor`.** Its target digest is a SHA-256 value stored on the ledger.
- **Circuits already above k = 13.** Their size comes from other work, such as Merkle paths,
  sanctions screening and the cross-contract reads in `evaluateTransfer`.

## How to run

Run this on the machine that has the Compact toolchain:

```bash
MIDNIGHT_EXPORT=/path/to/midnight-export bash poc/owner-auth/measure.sh   # compiles into build-poc/, prints the table
node --import tsx --test poc/owner-auth/owner-auth.test.ts                # behaviour in the simulator
```

## Results

Measured on srv538623 on 2026-12-01 with compactc 0.36.0, at commits 1e2dd54 (A, B) and fa838a2 (C). The simulator tests pass 6/6. k was read with
`midnight-export inspect` from the verifier keys.

| variant | circuit | k | prover KB | ZKIR ops | persistent_hash | transient_hash | gates |
|---|---|---:|---:|---:|---:|---:|---:|
| A | registerAgent | 13 | 11,013 | 29 | 1 | 0 | 28 |
| A | deactivateAgent | 13 | 11,013 | 29 | 1 | 0 | 28 |
| B | registerAgent | **9** | **435** | 25 | 0 | 1 | 11 |
| B | deactivateAgent | **9** | **435** | 25 | 0 | 1 | 11 |
| B | resyncOwnerCheck (recovery only) | 13 | 11,012 | 18 | 1 | 0 | 28 |
| C | registerAgent | **10** | **1,027** | | 0 | 0 (1 ec) | 18 |
| C | deactivateAgent | **9** | **515** | | 0 | 0 (1 ec) | 18 |

With variant B, the owner-only circuits drop from k = 13 to k = 9. Their prover key shrinks from about
11 MB to 435 KB, which is 96% smaller. Only the recovery circuit keeps the SHA-256 cost. Proof time
has not been measured yet.

Variant C lands at k = 9 or 10, with a prover key of 0.5 to 1 MB. That is about 10 to 20 times
smaller than A, and about twice the size of B.

## Recommendation

Use **C (public key)** for the owner check.

- It drops the same circuits to k ≤ 10.
- It relies on nothing the docs call unstable.
- It needs one ledger field and no recovery circuit.
- Storing a key, not a hash, leaves room for signatures later.

B is the lightest option, but it buys that with a second commitment, a recovery circuit, and the
risk of every owner-only circuit failing closed after a compiler upgrade until the owner re-syncs.
For an operator whose job is to prove that it stays available, that risk weighs more than a few
hundred KB of prover key.

Proof time is still unmeasured. It needs a harness that builds a `ProofPreimage` and sends it to a
local proof server.

## Decision this study feeds

If B or C brings the small circuits to k ≤ 10, the follow-up is one PR per contract family:

1. registries with a single owner check;
2. contracts with owner and approver checks;
3. the order and passport reads used by other contracts.

Each PR comes with a migration note for contracts already deployed. Midnight mainnet is not live for
these contracts yet, so the change is cheapest before the mainnet deploy.
