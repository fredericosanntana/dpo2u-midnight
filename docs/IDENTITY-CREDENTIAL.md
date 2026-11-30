# Reusable end-user KYC credential and "know your agent"

`compact/IdentityCredentialRegistry.compact` lets a person pass KYC once, with an accredited issuer, and then prove a predicate about it to any verifier without showing the data (PRD item 2). An AI agent's owner can bind such a predicate to the agent, so agent marketplaces and x402 billing can check "this agent's owner passed KYC" without learning who the owner is.

Code: the contract, `scripts/lib/identity-credential.ts` (issuer and holder side, revocation tree), `test/identity-credential.test.ts` (simulator, linked to AgentRegistry).

## Parties

| Party | Does |
|---|---|
| Registry owner (DPO2U, processor) | accredits, suspends and reinstates KYC issuers |
| KYC issuer (accredited third party, controller of the identity data) | checks the person off chain, derives the claims, inserts the credential leaf, maintains its revocation tree |
| Holder | keeps its credential and holder secret; proves predicates; binds predicates to its agents |
| Verifier | reads the claim recorded for its scope (or `agentHasClaim` for an agent) |

DPO2U does not issue credentials itself (decided 2026-11-30): it operates the registry, and each issuer is accredited on chain only after a data processing agreement with DPO2U is signed.

## Claims and predicates

The credential carries a fixed claims vector: KYC level (0 to 3), adult (0/1), investor class (0 retail, 1 qualified, 2 professional), residence (ISO 3166-1 numeric). The issuer derives these from its KYC file; birth date, document and name never enter the credential.

Predicates (`proveClaim(verifier_scope, kind, value, at)`): 1 KYC level >= value, 2 adult, 3 investor class >= value, 4 resident in value, 5 not resident in value.

## What a proof shows

The holder proves, in zero knowledge, a leaf in the tree it can open with its own holder secret, from an issuer still accredited, unexpired at `at` (a public time at most an hour old), not in the issuer's revocation tree, and satisfying the predicate. The ledger records the nullifier, scope, predicate, issuer and `at`. The nullifier is `hash(holder secret, scope)`, the same whichever of the holder's credentials is used: two verifiers cannot link the same person, and one verifier gets one proof per scope (it adds an epoch to its scope to ask again).

Revocation does not expose the leaf: the issuer lists revocation keys in an indexed tree (same construction as the sanctions screening) and publishes its root on chain; the holder proves its key is absent.

## Know your agent

`bindAgent(agent_did, kind, value, at, ttl)`: the agent must be active in AgentRegistry, the ttl is at most 90 days and cannot outlive the credential. `agentHasClaim(agent_did, kind, value)` is true while the binding is valid, the issuer is not suspended and the agent is still active. The `verify_claim` MCP tool, charged per invocation via x402, reads this; it belongs to the gateway.

## Data protection (LGPD / GDPR)

- **Roles.** The KYC issuer is the controller of the identity data; DPO2U is the processor of the registry. The DPA is signed before the issuer is accredited.
- **Minimisation.** The credential stays with the holder. The ledger holds hashes, the predicate asked and the issuer. Birth date never enters: only "adult".
- **Erasure.** Revocation answers an erasure request: the remaining leaf identifies nobody without the holder's secret and the claims salt. The issuer erases its KYC file at the end of its own retention period.
- **Children and adolescents** (LGPD art. 14; GDPR art. 8): out of scope; issuers must not issue to minors.
- **Agent bindings** link an agent DID to a predicate, not to a person.

## Limits

- The issuer id is public in each proof, so the anonymity set is that issuer's holders.
- The tree holds 65,536 credentials (depth 16); a larger deployment picks a larger depth before deploy.
- An agent binding stays valid until its end even if the credential is revoked meanwhile; keep ttl short.
