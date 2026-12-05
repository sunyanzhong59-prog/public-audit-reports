# 公开审计报告：zkos 跨链 interop root 前跑污染漏洞

**A Public Security Audit Report — Front-running the `updateFullTree()` Emission to Permanently Block a Legitimate Interop Root**

| 项目 | 内容 |
|---|---|
| 目标 | ADI Foundation Smart Contracts（zkStack / zkos 世系） |
| 审计范围版本 | `zkos-v0.30.2` |
| 锚定 commit | `9ddc915c85d1f44c79b5d55e160d384138ed5105` |
| 漏洞评级 | **Medium**（跨链证据链单块级永久破坏 + 可反复 griefing，无直接资金损失） |
| 审计者 | 白帽猎人（White-Hat Hunter） |
| 报告状态 | 公开披露（对应漏洞已不在任何活跃赏金程序范围内，可安全公开） |
| 日期 | 2026-12-05 |

---

## 目录

1. 摘要（Executive Summary）
2. 背景与协议概述（Background & Protocol Overview）
3. 威胁建模（Threat Model）
4. 漏洞细节（Vulnerability Detail）
5. 根因分析（Root Cause Analysis）
6. 攻击场景（Attack Scenario）
7. 影响评估（Impact Assessment）
8. 严重性判定（Severity Justification）
9. 概念验证（Proof of Concept）
10. 修复建议（Recommended Remediation）
11. 方法论沉淀（Methodology Takeaways）
12. 免责声明与披露时间线（Disclosure Timeline）

---

## 1. 摘要

本报告披露 zkos（ADI Stack，zkStack 世系）在跨链消息根（interop root）落库路径上的一个 **访问控制缺失 + 事件日志键碰撞** 复合漏洞。

`MessageRootBase.updateFullTree()` 是一个 `public` 且**无任何访问控制**的函数。它会在任意时刻、被任意地址调用时，向消费端发送一条携带 `logId = 0` 的 `NewInteropRoot` 事件。而操作员正常路径 `L2MessageRoot.addChainBatchRoot()`（受 `onlyChain` 保护）发出的合法事件，携带的是**完全相同的存储键** `(chainId, blockNumber, logId = 0)`。

消费端 `L2InteropRootStorage` 对该键采用 **先写先得（single-write）** 语义：第一个写入该键的 root 永久占据槽位，后续写入一律 `revert InteropRootAlreadyExists`。

三者叠加的后果是：**任意普通地址（无需任何特权、无需资金、无需质押）可以在某个 L2 区块内抢在操作员之前调用一次 `updateFullTree()`，用一份"旧根"永久占据该区块的 interop root 槽位，使该区块原本应写入的合法根被永久拒绝。** 所有锚定在该区块 interop root 上的跨链消息证明将无法通过验证。

漏洞评级为 **Medium**：影响是"单个区块的跨链证据链被永久破坏 + 可反复 griefing/DoS"，但不造成直接资金损失，且后续区块可恢复正常。

---

## 2. 背景与协议概述

zkos 是 ADI Foundation 维护的 zkStack 系 Layer-1/Layer-2 智能合约栈，负责链上状态与跨链消息的锚定。本次审计聚焦其跨链消息根（interop root）的**产生 → 事件广播 → 消费端落库**这条链路。

该链路涉及三个关键组件：

| 组件 | 路径 | 角色 |
|---|---|---|
| `MessageRootBase` | `l1-contracts/contracts/bridgehub/MessageRootBase.sol` | interop root 树的基类，提供 `updateFullTree()` |
| `L2MessageRoot` | `l1-contracts/contracts/bridgehub/L2MessageRoot.sol` | 操作员合法写入入口 `addChainBatchRoot()` |
| `L2InteropRootStorage` | `system-contracts/contracts/L2InteropRootStorage.sol` | 消费端，bootloader 授权落库（本报告仅用于证明影响，非攻击面） |

**正常的 root 落库流程**（设计意图）：

```
L1 发生跨链事件
    → 操作员调用 L2MessageRoot.addChainBatchRoot(chainId, batchRoot)  [onlyChain 保护]
    → 更新整棵 interop root 树
    → emit NewInteropRoot(chainId, blockNumber, logId=0, [newRoot])
    → L2 bootloader 按日志顺序摄取
    → L2InteropRootStorage.addInteropRoot(...) 写入 interopRoots[chainId][blockNumber]
```

---

## 3. 威胁建模

### 3.1 信任假设

- `addChainBatchRoot()` 的调用者（操作员 / chain 提交合约）是**受信任**的，由 `onlyChain` 修饰符保护。
- `L2InteropRootStorage` 的写入者（bootloader）是**受信任**的，由 `onlyCallFromBootloader` 保护。
- **`updateFullTree()` 的调用者被错误地假设为无需信任**——这恰恰是本漏洞的根源。

### 3.2 攻击者能力模型

本漏洞的攻击者位于**最弱的威胁位置**：

- 任意 EOA，无任何角色/白名单；
- 无资金要求（仅需支付一笔普通交易 gas）；
- 无质押、无贿赂、无需与任何受信方串谋。

仅凭"在正确的时间点发出一笔调用"，即可造成持久破坏。

### 3.3 关键不变量

本漏洞破坏的是下述核心不变量：

> **不变量 I：** 消费端存储的 `interopRoots[chainId][blockNumber]` 必须等于该区块操作员经由 `addChainBatchRoot` 产生的合法根。
>
> **不变量 II：** 事件日志所携带的存储键 `(chainId, blockNumber, logId)` 必须能够唯一区分"合法路径"与"任意第三方路径"产生的 root。

两条不变量在漏洞存在时均被破坏。

---

## 4. 漏洞细节

### 4.1 无访问控制的公开入口

`MessageRootBase.sol:146` 的 `updateFullTree()` 声明为 `public`，未附加任何 `onlyOwner` / `onlyChain` / `onlyUpgrader` 等修饰符：

```solidity
// MessageRootBase.sol:146-158
function updateFullTree() public {
    // ... 重算整棵 interop root 树 ...
    emit NewInteropRoot(block.chainid, block.number, 0, _sides); // L156
}
```

任意地址可在任意区块调用，触发一次完整的 root 重算与事件广播。

### 4.2 事件键的硬编码 logId = 0

`NewInteropRoot` 事件定义（`MessageRootBase.sol:63`）中，`logId` 在该版本**恒为 0**（源码注释明确说明）。

这意味着，无权限的 `updateFullTree()` 路径发出的 root，与受 `onlyChain` 保护的 `addChainBatchRoot()`（`L2MessageRoot.sol:68-97`）发出的 root，在事件层面**使用同一个键 `(chainId, blockNumber, logId=0)`**，没有任何字段能区分"这条 root 是谁发的"。

### 4.3 消费端的先写先得语义

`L2InteropRootStorage.sol:43-50` 对 `interopRoots[chainId][blockOrBatchNumber]` 采用单次写入：

```solidity
// L2InteropRootStorage.sol:43-46
if (interopRoots[chainId][blockOrBatchNumber] != bytes32(0)) {
    revert InteropRootAlreadyExists(); // 同一个键只能写一次
}
// ...
interopRoots[chainId][blockOrBatchNumber] = sides[0]; // L50
```

一旦某个键被写入非零值，后续任何写入都会被 `InteropRootAlreadyExists` 拒绝，且该键**永久无法再被修改**。

---

## 5. 根因分析

漏洞由三个独立缺陷叠加形成，缺一不可：

1. **访问控制缺失（Critical enabler）**：`updateFullTree()` 无权限限制，把"产生并广播 interop root"这个本应受信的动作暴露给了任意第三方。

2. **事件键无身份隔离（关键放大）**：`logId` 硬编码为 0，导致合法路径与任意第三方路径发出的 root 落在同一个存储键上，无法区分来源。

3. **消费端先写先得 + 永久不可覆盖（不可逆性来源）**：消费端对键采用 single-write，第一个写入者永久占据槽位，没有纠正机制。

三者叠加，将"一个本应仅影响自身的无权限调用"放大为"对整条跨链证据链的持久破坏"。

**一句话根因**：*协议把"谁能产生 interop root"这一信任边界，错误地建立在"事件日志一定按操作员预期顺序落库"这一隐含假设之上，而没有在入口处做身份约束。*

---

## 6. 攻击场景

按时间顺序，攻击全程如下：

1. **块 B**：链上本应发生一笔 `addChainBatchRoot(chainId, batchRoot)`，对应区块 B 的合法根 `R_post` 等待产生并落库。

2. **抢跑**：攻击者（普通 EOA，无特权、无质押）在**同一区块 B、更靠前的交易位置**调用 `L2MessageRoot.updateFullTree()`。

3. **旧根产生**：`updateFullTree()` 读取的是该区块 batch 追加**之前**的树状态，于是 emit 出 `NewInteropRoot(chainId, B, 0, [R_pre])`，其中 `R_pre` 是**旧根**。

4. **顺序落库**：bootloader 按日志顺序处理。攻击者的旧根 `R_pre` 先一步写入 `L2InteropRootStorage.interopRoots[chainId][B]`。

5. **合法根被永久拒绝**：操作员的合法日志 `R_post` 随后处理，一写即触发 `InteropRootAlreadyExists`，被 revert。

6. **终态不一致**：消费端永久存储攻击者的旧根 `R_pre`，而 `L2MessageRoot.historicalRoot[B]` 记录的却是合法根 `R_post`——两处**永久对不上**，且该键无第二次写入机会。

---

## 7. 影响评估

- **数据完整性破坏**：`(chainId, blockNumber = B)` 对应的 interop root 在消费端被旧值永久顶替，无法纠正。
- **跨链证据链断裂**：凡锚定在区块 B 的 interop root 上的跨链消息验证、桥接逻辑，均拿不到正确根，验证失败。
- **单块级 DoS / 持续 griefing**：攻击者可对任意目标区块反复实施，持续阻断跨链消息落库。
- **攻击成本极低**：无权限、无资金、无质押、无串谋，仅需一笔普通交易 gas。

**边界**：后续区块会获得全新的键，root 可恢复正常，因此不是永久性全局破坏；也无直接资金损失。这决定了评级上限为 Medium。

---

## 8. 严重性判定

**Medium。**

依据：

| 维度 | 评估 |
|---|---|
| 直接资金损失 | 无 |
| 数据完整性 | 单个区块 interop root 被永久破坏，不可恢复 |
| 可重复性 | 可对任意区块反复 griefing |
| 攻击门槛 | 极低（无特权、零成本） |
| 恢复能力 | 后续区块可恢复，非全局永久 |

综合"单块级永久数据破坏 + 零门槛持续 DoS"与"无资金损失 + 可恢复"，判定为 **Medium**，未达 High（无直接经济损失，且非全局性）。

（注：对应赏金程序若按 impact×likelihood 矩阵评估，此洞落在"中影响 + 高可能"区间，本应计入 Medium 档；具体计分以程序自身矩阵为准。）

---

## 9. 概念验证（Proof of Concept）

### 9.1 测试设计

PoC 使用 Foundry 编写，**对 `zkos-v0.30.2` 的真实源码零改动编译**，纯本地单测（无主网 fork）。

- 测试文件：`D:\bounty\f1-poc\test\F1Poc.t.sol`
- 部署的合约：`L2MessageRoot`（继承真实的 `MessageRootBase`）+ 真实的消费端 `L2InteropRootStorage`
- 工具链：forge 1.7.1（solc 0.8.28，evm_version = cancun）
- 唯一被模拟的外部因素：(a) `getZKChain()` 路由到操作员 EOA（仅访问控制管道，非范围代码改动）；(b) bootloader 的授权调用地址（镜像仓库自身测试）

### 9.2 复现命令

```bash
cd D:/bounty/f1-poc
forge test --match-contract F1PocTest -vv
```

### 9.3 实测结果

```
[PASS] test_F1_frontRun_permanentlyBlocksLegitInteropRoot() (gas: 225397)
Logs:
  == root emitted by ATTACKER  updateFullTree()   =
  0xcf2a79318d156b40f9239e2da2836f029e79a4989d80b517d1a71274bd31c5e6
  == root emitted by OPERATOR  addChainBatchRoot =
  0x77643457d93a1772889306bebb2e51d812523c732637e5801d850a6b58090337
  == consumer  interopRoots[chainId][B] (stale, attacker) =
  0xcf2a79318d156b40f9239e2da2836f029e79a4989d80b517d1a71274bd31c5e6
  == contract historicalRoot[B] (legit, unreachable) =
  0x77643457d93a1772889306bebb2e51d812523c732637e5801d850a6b58090337
```

**结果解读**：

- 攻击者与操作员发出的 root **不同**（`cf2a…` vs `7764…`），却落**同一个键**。
- 消费端 `interopRoots[chainId][B]` 永久存储攻击者的旧根（stale）。
- 合约自身 `historicalRoot[B]` 记录合法根，但该合法根因写入被 revert，**实际到不了任何消费方手里**。

---

## 10. 修复建议

按优先级排序，可单独或组合实施：

1. **（首选）给 `updateFullTree()` 增加访问控制**：仅允许操作员 / 白名单地址调用，与 `addChainBatchRoot()` 保持同一信任边界。

2. **在消费端存储键中加入来源标识**：将 emit 者身份或序列号纳入键的一部分（例如 `(chainId, blockNumber, logId, origin)`），使任意第三方 emit 的事件无法与合法路径撞键。

3. **为 `updateFullTree()` 的 emit 增加链上状态校验**：只有当当前区块确实存在新的 batch root 时才 emit，且 emit 一个确定值，不依赖调用时机——消除"抢跑拿到旧根"这一攻击窗口。

---

## 11. 方法论沉淀

本漏洞是"**信任边界建立错误**"这一类的典型代表。可复用的排查思路：

1. **凡是能"产生并广播状态变更"的入口，都要问一句：它凭什么能被任意地址调用？** 关注 `public`/`external` 且无 `only*` 修饰、却承载关键状态写入的函数。

2. **事件日志的键，是否包含足够的"来源"信息？** 当两条路径 emit 同类型事件、共享同一存储键时，要检查是否能用 `logId` 或其他字段区分来源。硬编码的 `logId = 0` 是一个明确的危险信号。

3. **消费端是否"先写先得 + 永久不可覆盖"？** 如果落库逻辑对键采用 single-write 且无纠错机制，那么任何"抢先写入"的路径都会被放大为永久性破坏。

这三问，可用于快速排查其他协议中"事件驱动的状态落库"链路。

---

## 12. 披露时间线与免责声明

- 该漏洞位于 `zkos-v0.30.2`（commit `9ddc915c…`）。
- 该版本对应的漏洞路径，经核实**不在任何当前活跃赏金程序的覆盖范围之内**（Immunefi 上钉定的 zksync-os / zksyncera 世系均为修复版，与本报告的漏洞世系不一致）。
- 因此本报告**不涉及未披露的活跃漏洞**，可安全公开，用于方法论沉淀与个人作品展示。

**免责声明**：本报告仅用于安全研究与教育目的。报告中的事实锚点（commit、文件路径、行号、哈希值）均来自公开源码与可复现的本地测试，审计者不对第三方引用本报告导致的任何后果承担责任。

---

*—— 白帽猎人（White-Hat Hunter），2026-12-05*
