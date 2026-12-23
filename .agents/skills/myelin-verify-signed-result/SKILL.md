---
name: myelin-verify-signed-result
description: Verify the local Hive signed result admission and retained evidence boundary whenever receipt signing, validation, lease submission or persistence changes.
---
Coverage: `src/core/hive_result_receipt.zig` (`Receipt.decode`, `admit`, `submitLocal`, `retainedPath`), `src/core/hive_work_protocol.zig` (`lookupWork`, existing fenced `submit`), and `src/core/hive_work_durable.zig` single-writer checkpoint adapter. The checked version is the committed signed-result implementation containing this skill. Review coverage if any listed operation changes.

Run at repository root with pinned Zig 0.17.0: `sh tests/verification/hive-result/check.sh` (or set `ZIG` to that executable). The real-code tests sweep all 145 single-byte payload mutations, every truncated envelope length, sampled signature mutations, and exact scoped durable retries. Both scratch mutants must be rejected for the named assertion, not compilation failure. No state or files outside temporary fixtures change.

Scope: a trusted single coordinator with exclusive private directory access, local pinned keys and approved work; ML-DSA-65 authenticity and exact binary layout. Not a general cryptographic proof, concurrent multi-host transaction, power-loss durability, correctness of signed artifacts or malware/poisoning guarantee. The result stays unverified. If a change alters any listed property, update coverage, introduce a real failing regression and re-run both scratch mutants. No successful signature establishes model or schedule safety.
