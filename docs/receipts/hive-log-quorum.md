# Queue-bound independent result validation for local Hive log

The authenticated v2 log adapter now feeds the existing independent-validator
gate. A plan is reconstructed only from the exact acknowledged local work
and lease/result, its retained queue-bound signed producer receipt, a pinned
producer identity and independently supplied expected artifact/output. A
separate producer commitment domain includes the logical queue ID as well
as the full canonical v2 receipt. Existing compact validator evidence
already signs this commitment, so its wire layout stays 3,546 bytes and
cannot transfer a vote between otherwise identical leases in two queues.

The existing independent-domain and conflict/quarantine rules are reused:
duplicate signatures or a shared configured fault domain do not count as
multiple independent votes; a signer from the producer's fault domain
refuses; any valid discrepancy or equivocation quarantines. Result
confirmation is **qualified_for_review**, never installation/promotion.
A trusted owner still binds unique logical queue identity, issuer, log
segment and receipt namespace in a private manifest. No actual public
workers, shared weights, executable uploads or network endpoint are
activated. Configured fault domains are not proof of real independence.

A signed log pull now conservatively requires the maximum of the v2
producer-result and validator-receipt bounds. Incompatible legacy or
result-only budget jobs cannot acquire a lease and leave work stuck as
unreviewable. Ordinary v1 snapshot API and ordinary log operations are
unchanged. In-process rotation and restart retain the same queue ID and
producer receipt commitment; pending rotation refuses plan creation.
Tampering with a retained file, even a valid producer signature with a
different result or a receipt from another queue, refuses.

Verification: exact identical lease tuple on two independently created
local logs; two independent signed validator receipts qualify one queue and
are refused by the other, quarantine on signed discrepancy, same-domain
refusal, duplicate vote no extra domain; producer commitment unchanged
through actual synced rotation and reopened restart; retained wrong result,
wrong queue, missing receipt and wrong independently expected artifact
refused. Both result-only and legacy budget failure tests. Four actual
planted source mutants (queue commitment, pending guard, retained receipt
equality, validator receipt floor) caused test failures. No throughput claim;
prior authenticated log benchmark remains for the previous tested commit.
