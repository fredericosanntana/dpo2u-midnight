# Owner key (owner-v3)

The owner check is moving from a SHA-256 commitment (owner-v2) to a public key on the embedded curve
(owner-v3). The study and the measurements are in `poc/owner-auth/README.md` (PR #53).

## Why

In compactc 0.36.0, `persistentHash` is SHA-256. Its lookup table forces every circuit that uses it
to k ≥ 13, with a prover key of about 11 MB. That includes the small owner-only writes, which only
hash to check the owner.

`ecMulGenerator` needs no hash. On the POC registry it brought the owner-only circuits to k = 9–10,
with a prover key of 0.5 to 1 MB.

We chose a key over `transientHash` (Poseidon) because the Compact docs say `transientHash` output
can change between versions, and a changed owner commitment would lock the owner out.

## How it works

| | owner-v2 | owner-v3 |
|---|---|---|
| ledger | `owner_commit: Bytes<32>` | `owner_key: JubjubPoint` |
| witness | `owner_secret(): Bytes<32>` | `owner_scalar(): JubjubScalar` |
| check | `owner_commitment(owner_secret()) == owner_commit` | `owner_key_of(owner_scalar()) == owner_key` |
| constructor arg | the commitment | the key |

The operator's secret does not change: it is still `DPO2U_OWNER_SECRET`, or on testnets a value
derived from the seed. `scripts/owner.ts` derives a different scalar for each contract:

```
SHA-256("dpo2u/owner-scalar/v1" | 0 | contract | 0 | secret), truncated to 248 bits
```

That way one secret never gives the same key in two contracts, which is the property the
per-contract tag gave owner-v2. The scalar is never printed or stored.

`ownerScheme(name)` reads `compact/<name>.compact` and returns the contract's scheme. `deploy-v9.ts`
records the scheme in the deployment file as `accessControl`. `agent.ts`, `dust-relay.ts` and the
other scripts refuse a deployment whose recorded scheme differs from the source.

## Rollout

1. **Single-owner registries (PR #54, merged):** AgentRegistry, AgentWalletFactory, ComplianceEscrow,
   ComplianceEscrowV2, ComplianceRegistry, ConsentRegistry, DataAuditLog, DataSubjectRights,
   FeeDistributor, LegalSourceManifest, LgpdKitRegistry, PaymentGateway, SolvencyRegistry and
   TrustStackRegistry.
2. **Contracts with an owner and an approver** (PR #55, merged), including the four-eyes check: TravelRuleGate,
   LegalOrderRegistry, MandateRegistry and IssuerControls.

   The approver also gets a key, with the same derivation as the owner:
   `approver_key = owner_key_of(ownerScalar(approver_secret, <contract>))`.

   - One secret gives one key, so the constructor's `approver_key != owner_key` keeps the two roles
     on different secrets. The approval circuits also refuse an approving key equal to `owner_key`.
   - The approver runs `scripts/approver-keys.ts` on their own machine. It prints one line,
     `DPO2U_APPROVER_KEYS='{"TravelRuleGate":"<x>:<y>",...}'`, and only that line goes to the
     server. It replaces `DPO2U_APPROVER_COMMIT`, which the scripts now refuse.
3. **Contracts read by other contracts (this PR):** PsavPassport, IdentityCredentialRegistry and the
   example issuer (`compact/examples/ShieldedDepositIssuer.compact`).

   - Accredited KYC issuers in IdentityCredentialRegistry also move to a key: `issuer_key` holds a
     point, and `accreditIssuer(issuer_id, key, revocation_root)` takes it. The issuer derives its
     scalar on its own machine with `issuerScalar(secret)` in `scripts/lib/identity-credential.ts`
     (the owner derivation under the label `IdentityCredentialRegistry/issuer`) and sends only
     `issuerKey(...)`. The same secret never gives the issuer the owner's key.
   - `travel-rule-v10.ts` now also refuses a gate whose linked PsavPassport or ComplianceRegistry is
     recorded with another scheme, since the CLI writes to both with the owner key.

After step 3, no contract checks the owner with SHA-256. The `owner-v2` fallbacks in `scripts/owner.ts`
are no longer used by any contract; a deployment file recorded as `owner-v2` is refused.

## Operator impact

The constructor changed, so a contract deployed as owner-v2 has to be redeployed to move to owner-v3.
The scripts refuse to join the old deployment until then. No mainnet contract is affected, because
none is deployed yet.
