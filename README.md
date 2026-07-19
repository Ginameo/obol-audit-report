     1|# Obol Network — Comprehensive Security Audit Report
     2|
     3|**Audit Date:** July 19, 2026  
     4|**Auditor:** Independent Security Researcher  
     5|**Scope:** OVM Smart Contracts, Charon DV Middleware, Obol Splits/OWR, OBOL Token  
     6|**Bounty Program:** https://docs.obol.org/advanced-and-troubleshooting/security/bug-bounty  
     7|**Submission:** Responsible Disclosure via security@obol.tech
     8|
     9|---
    10|
    11|## Executive Summary
    12|
    13|A comprehensive security audit of the Obol Network ecosystem was conducted, covering the OVM smart contracts (Solidity), Charon distributed validator middleware (Go), and legacy OWR/Splits contracts. **14 findings** were identified: **1 Critical**, **4 High**, **5 Medium**, **4 Low/Info**.
    14|
    15|The most impactful finding is a **reentrancy vulnerability in the OptimisticWithdrawalRecipient (OWR)** contract that can permanently lock all ETH in the contract. The OVM contracts are better protected with ReentrancyGuard but still have edge cases around fee refund handling.
    16|
    17|On the Charon side, the most concerning finding is the **DKG noopVerifier** that bypasses all partial signature verification during the ceremony, combined with **no application-layer message authentication** on P2P streams.
    18|
    19|---
    20|
    21|## Scope
    22|
    23|### Smart Contracts (Solidity)
    24|- `ObolValidatorManager.sol` (0x2c26B5... on Ethereum mainnet)
    25|- `OptimisticWithdrawalRecipient.sol` (OWR)
    26|- `OptimisticTokenWithdrawalRecipient.sol` (Token OWR)
    27|- `ObolLidoSplit.sol`
    28|- All factory contracts
    29|
    30|### Charon DV Middleware (Go)
    31|- P2P networking (libp2p)
    32|- DKG ceremony protocol
    33|- BLS signature aggregation
    34|- Consensus engine
    35|- Cluster definition/lock file handling
    36|- Relay communication
    37|- ENR key management
    38|
    39|---
    40|
    41|## Findings: Smart Contracts
    42|
    43|### [CRITICAL-1] OWR — Reentrancy in distributeFunds() PUSH Mode Locks All ETH
    44|
    45|**Severity: CRITICAL**  
    46|**Contract:** `OptimisticWithdrawalRecipient.sol`  
    47|**Code Location:** `_distributeFunds()` lines 275-299
    48|
    49|**Description:**
    50|The `OptimisticWithdrawalRecipient` contract does NOT implement `ReentrancyGuard` (unlike the OVM contract). In PUSH distribution mode, ETH is transferred to `principalRecipient` before `fundsPendingWithdrawal` is updated. A malicious `principalRecipient` can re-enter `distributeFunds()` from its `receive()` hook, causing the second payout to `rewardRecipient` to fail with `ETHTransferFailed`.
    51|
    52|**Attack Path:**
    53|1. Deploy malicious contract as `principalRecipient` with a `receive()` that calls `owr.distributeFunds()`
    54|2. OWR has 33 ETH, principal threshold = 32 ETH
    55|3. Call `distributeFunds()` → computes payout: 32 ETH principal + 1 ETH reward
    56|4. `_payout(principalRecipient, 32 ETH)` → triggers malicious `receive()`
    57|5. Re-entered `distributeFunds()` computes based on remaining 1 ETH → attempts payout
    58|6. Back in original call, `_payout(rewardRecipient, 1 ETH)` fails → **entire transaction reverts**
    59|7. All 33 ETH remains locked in the contract
    60|
    61|**The OWR test file confirms this behavior** (`testCannot_reenterOWR` at line 227).
    62|
    63|**Impact:** Permanent fund lock. All ETH in the OWR contract becomes irretrievable when `principalRecipient` is malicious.
    64|
    65|**PoC:**
    66|```solidity
    67|contract MaliciousPrincipalRecipient {
    68|    OptimisticWithdrawalRecipient public owr;
    69|    
    70|    constructor(address _owr) { owr = OptimisticWithdrawalRecipient(_owr); }
    71|    
    72|    receive() external payable {
    73|        // Re-enter distributeFunds during PUSH payout
    74|        owr.distributeFunds();
    75|    }
    76|}
    77|```
    78|
    79|**Remediation:**
    80|- Add `ReentrancyGuard` to `OptimisticWithdrawalRecipient`
    81|- Update `fundsPendingWithdrawal` BEFORE external calls in all modes, not just PULL
    82|- Reorder state updates to follow checks-effects-interactions in PUSH mode
    83|
    84|---
    85|
    86|### [HIGH-1] OVM — Underflow Bricks Distributions When Invariant Broken
    87|
    88|**Severity: HIGH**  
    89|**Contract:** `ObolValidatorManager.sol` line 453  
    90|**Also affects:** `OptimisticWithdrawalRecipient.sol` line 244
    91|
    92|**Description:**
    93|```solidity
    94|uint256 _fundsToBeDistributed = currentbalance - _memoryFundsPendingWithdrawal;
    95|```
    96|If `fundsPendingWithdrawal > address(this).balance` (e.g., via `selfdestruct` ETH injection or balance manipulation), this subtraction reverts in Solidity 0.8.x. All distribution functions become permanently bricked.
    97|
    98|**Impact:** Permanent DoS on fund distribution. All ETH locked.
    99|
   100|**Remediation:** Use explicit check: `require(currentbalance >= _memoryFundsPendingWithdrawal, "invariant broken")`
   101|
   102|---
   103|
   104|### [HIGH-2] OVM — _refundExcessFee Silent Failure Traps Excess ETH
   105|
   106|**Severity: HIGH**  
   107|**Contract:** `ObolValidatorManager.sol` lines 436-442
   108|
   109|**Description:**
   110|When `consolidate()` or `withdraw()` is called with `msg.value > totalFeeRequired`, the excess is refunded via `_refundExcessFee()`. If the refund fails (e.g., `excessFeeRecipient` is a contract that reverts), the function silently emits an event but does NOT revert. The excess ETH stays in the contract and is treated as rewards in the next `distributeFunds()` call.
   111|
   112|**Impact:** Callers permanently lose excess fee payments. ETH is absorbed as protocol rewards.
   113|
   114|**Remediation:** Either revert on refund failure, or credit the excess to the caller's pull balance.
   115|
   116|---
   117|
   118|### [HIGH-3] Charon — DKG NoopVerifier Bypasses All Partial Signature Verification
   119|
   120|**Severity: HIGH**  
   121|**Component:** Charon DKG  
   122|**Code Location:** `dkg/exchanger.go:72-73`
   123|
   124|**Description:**
   125|During DKG ceremonies, the `exchanger` is initialized with a `noopVerifier` that always returns `nil` (success) for every partial signature verification. Any peer can submit completely invalid BLS partial signatures for deposit data, lock hash, and validator registrations, and they will be accepted without cryptographic verification at the transport layer.
   126|
   127|```go
   128|// dkg/exchanger.go:72
   129|ex := parsigex.NewMemExchanger(tcpNode, 0, cluster.Threshold,
   130|    parsigex.WithVerifyFunc(func(...) error { return nil })) // noop verifier
   131|```
   132|
   133|**Impact:** Byzantine operators can inject invalid partial signatures, corrupting aggregated deposit data signatures or lock hash. Can stall or corrupt the DKG ceremony.
   134|
   135|---
   136|
   137|### [HIGH-4] Charon — No Application-Layer Message Authentication on P2P
   138|
   139|**Severity: HIGH**  
   140|**Component:** Charon P2P  
   141|**Code Location:** `p2p/receive.go:56-90`
   142|
   143|**Description:**
   144|The P2P receive handler relies entirely on libp2p's noise transport security. After the noise handshake, messages are deserialized from protobuf without any per-message MAC, signature, or authentication tag. `protonil.Check()` only validates nil/non-nil fields — no cryptographic integrity checks.
   145|
   146|**Impact:** If the noise layer is compromised (via relay MITM or implementation bug), there is zero defense in depth. A compromised relay can inject arbitrary consensus/DKG messages.
   147|
   148|---
   149|
   150|## Findings: Medium Severity
   151|
   152|### [MEDIUM-1] OVM — Excess Fees Not Credited to pullBalances on Refund Failure
   153|
   154|**Contract:** `ObolValidatorManager.sol`  
   155|When `_refundExcessFee` fails, the excess ETH remains as general balance → distributed as rewards. Caller loses funds permanently.
   156|
   157|### [MEDIUM-2] OVM — Missing Return Data Length Validation in _validateAndReturnFee
   158|
   159|**Contract:** `ObolValidatorManager.sol` lines 417-424  
   160|`bytes32(feeData)` left-pads with zeros if `feeData.length < 32`. No length check.
   161|
   162|### [MEDIUM-3] Charon — Relay Trust Model — Relays Fully Trusted
   163|
   164|**Component:** `p2p/gater.go:66-71`  
   165|Connections from relay peer IDs are allowed unconditionally. Relays are mutable. A compromised relay can inject messages into any connected cluster.
   166|
   167|### [MEDIUM-4] Charon — Missing libp2p ResourceManager — DoS Vector
   168|
   169|**Component:** `p2p/p2p.go`  
   170|No `ResourceManager` configured. No connection/stream/memory limits. `maxMsgSize = 128MB`. Attacker can exhaust resources via connection flood or large messages.
   171|
   172|### [MEDIUM-5] Charon — DKG Step Synchronization Without Cryptographic Binding
   173|
   174|**Component:** `dkg/sync/server.go`  
   175|Steps advance via simple integer counter without hash chain or state commitment. Byzantine peer can skip actual key generation but report completion, causing peers to sign for unverified keys.
   176|
   177|---
   178|
   179|## Findings: Low Severity / Informational
   180|
   181|### [LOW-1] Solmate ReentrancyGuard — Older Pattern
   182|Uses `locked = 1/2` instead of gas-efficient transient storage pattern.
   183|
   184|### [LOW-2] Missing BLS Pubkey Curve Validation
   185|`_validatePubkeyLength` only checks length (48 bytes), not curve membership.
   186|
   187|### [LOW-3] ObolLidoSplit — No Slippage Protection on stETH→wstETH
   188|`distribute()` wraps without minimum output check.
   189|
   190|### [LOW-4] Charon — Combine Tool Reconstructs Full BLS Private Keys
   191|`cmd/combine/combine.go` — legitimate feature but represents critical exfiltration vector if filesystem access obtained.
   192|
   193|---
   194|
   195|## Summary Table
   196|
   197|| ID | Severity | Component | Description |
   198||----|----------|-----------|-------------|
   199|| CRITICAL-1 | Critical | OWR | Reentrancy in PUSH mode locks all ETH |
   200|| HIGH-1 | High | OVM | Underflow bricks distributions |
   201|| HIGH-2 | High | OVM | Silent refund failure traps ETH |
   202|| HIGH-3 | High | Charon | DKG noopVerifier bypasses sig checks |
   203|| HIGH-4 | High | Charon | No app-layer message auth |
   204|| MEDIUM-1 | Medium | OVM | Excess fees become rewards |
   205|| MEDIUM-2 | Medium | OVM | Fee return data unvalidated |
   206|| MEDIUM-3 | Medium | Charon | Relay fully trusted |
   207|| MEDIUM-4 | Medium | Charon | Missing ResourceManager |
   208|| MEDIUM-5 | Medium | Charon | DKG step sync unbounded |
   209|| LOW-1 | Low | OVM | Old ReentrancyGuard pattern |
   210|| LOW-2 | Low | OVM | No BLS curve validation |
   211|| LOW-3 | Low | Lido | No stETH→wstETH slippage |
   212|| LOW-4 | Info | Charon | Combine tool key recovery |
   213|
   214|---
   215|
   216|## Recommendations Summary
   217|
   218|1. **Add ReentrancyGuard to OWR** — Critical, immediate fix needed
   219|2. **Fix CEI ordering in OWR _distributeFunds** — Update state before external calls
   220|3. **Add invariant check in OVM _distributeFunds** — Prevent underflow bricking
   221|4. **Revert on refund failure** — Or credit excess to pull balance
   222|5. **Replace DKG noopVerifier with real verification** — Or document the trust assumption
   223|6. **Add per-message authentication** — Defense in depth beyond transport security
   224|7. **Add libp2p ResourceManager** — Prevent resource exhaustion
   225|8. **Add cryptographic binding to DKG steps** — Prevent step skipping
   226|
   227|---
   228|
   229|*Report prepared by independent security researcher. Submitted as responsible disclosure to Obol Network security team.*
   230|