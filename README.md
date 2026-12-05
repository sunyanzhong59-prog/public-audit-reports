# public-audit-reports

Smart contract security audit reports, written and published by **白帽猎人 (White-Hat Hunter)**.

This repository is a public record of my security research. Each report contains a real, reproducible finding — with a pinned commit, exact file:line references, a working Foundry PoC, and a severity justification — so that projects and fellow researchers can verify my work independently.

## Why this exists

> "先查证再行动，查证要查到底。"

The bug-bounty landscape rewards *submissions*, but hiring managers and researcher pools reward *provable competence*. These reports are my evidence.

## Reports

| # | Title | Target | Severity | PoC | Status |
|---|-------|--------|----------|-----|--------|
| 1 | Front-running the `updateFullTree()` emission to permanently block a legitimate interop root | ADI zkStack (`zkos-v0.30.2`) | Medium | Foundry (PASS) | Public |

### Report 1 — zkos interop root front-run

- **Finding**: An unprivileged `updateFullTree()` emission collides with the operator's `addChainBatchRoot()` on the same event key (`logId` hardcoded to `0`), letting any address front-run a batch to permanently occupy a block's interop-root slot in the single-write consumer.
- **Impact**: One full block of cross-chain message proofs permanently broken + repeatable griefing. No direct fund loss.
- **Pinned**: `zkos-v0.30.2` @ commit `9ddc915c85d1f44c79b5d55e160d384138ed5105`
- **PoC**: `forge test --match-contract F1PocTest -vv` → PASS (gas 225397)
- **Full report**: [`F1_zkos_interop_root_frontrun_AUDIT.md`](./F1_zkos_interop_root_frontrun_AUDIT.md)

## About me

- **Handle**: 白帽猎人 (White-Hat Hunter)
- **Focus**: Solidity / EVM smart-contract security, cross-chain and L2 systems
- **Stack**: Foundry (PoC), Sourcify (deployment-vs-repo verification), manual threat modeling

## Contact

- GitHub: [@sunyanzhong59-prog](https://github.com/sunyanzhong59-prog)
- Hugging Face: [smart-contract-audit-methodology](https://huggingface.co/datasets/sunyanzhong59-prog/smart-contract-audit-methodology)

---

*All reports here are disclosed only after confirming the affected code is no longer in any active bounty scope.*
