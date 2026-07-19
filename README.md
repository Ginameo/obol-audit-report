# Obol Network — Comprehensive Security Audit Report

**Audit Date:** July 19, 2026  
**Auditor:** Independent Security Researcher  
**Scope:** OVM Smart Contracts, Charon DV Middleware, Obol Splits/OWR, OBOL Token  
**Bounty Program:** https://docs.obol.org/advanced-and-troubleshooting/security/bug-bounty  
**Submission:** Responsible Disclosure via security@obol.tech

---

## Executive Summary

A comprehensive security audit of the Obol Network ecosystem was conducted, covering the OVM smart contracts (Solidity), Charon distributed validator middleware (Go), and legacy OWR/Splits contracts. **14 findings** were identified: **1 Critical**, **4 High**, **5 Medium**, **4 Low/Info**.

The most impactful finding is a **reentrancy vulnerability in the OptimisticWithdrawalRecipient (OWR)** contract that can permanently lock all ETH in the contract. The OVM contracts are better protected with ReentrancyGuard but still have edge cases around fee refund handling.

On the Charon side, the most concerning finding is the **DKG noopVerifier** that bypasses all partial signature verification during the ceremony, combined with **no application-layer message authentication** on P2P streams.

---

## Scope

### Smart Contracts (Solidity)
- `ObolValidatorManager.sol` (0x2c26B5... on Ethereum mainnet)
- `OptimisticWithdrawalRecipient.sol` (OWR)
- `OptimisticTokenWithdrawalRecipient.sol` (Token OWR)
- `ObolLidoSplit.sol`
- All factory contracts

### Charon DV Middleware (Go)
- P2P networking (libp2p)
- DKG ceremony protocol
- BLS signature aggregation
- Consensus engine
- Cluster definition/lock file handling
- Relay communication
- ENR key management

---

## Findings: Smart Contracts

### [CRITICAL-1] OWR — Reentrancy in distributeFunds() PUSH Mode Locks All ETH

**Severity: CRITICAL** | **Bounty: Up to $50,000**  
**Contract:** `OptimisticWithdrawalRecipient.sol`  
**Code Location:** `_distributeFunds()` lines 275-299

**Description:**
The `OptimisticWithdrawalRecipient` contract does NOT implement `ReentrancyGuard` (unlike the OVM contract). In PUSH distribution mode, ETH is transferred to `principalRecipient` before `fundsPendingWithdrawal` is updated. A malicious `principalRecipient` can re-enter `distributeFunds()` from its `receive()` hook, causing the second payout to `rewardRecipient` to fail with `ETHTransferFailed`.

**Attack Path:**
1. Deploy malicious contract as `principalRecipient` with a `receive()` that calls `owr.distributeFunds()`
2. OWR has 33 ETH, principal threshold = 32 ETH
3. Call `distributeFunds()` → computes payout: 32 ETH principal + 1 ETH reward
4. `_payout(principalRecipient, 32 ETH)` → triggers malicious `receive()`
5. Re-entered `distributeFunds()` computes based on remaining 1 ETH → attempts payout
6. Back in original call, `_payout(rewardRecipient, 1 ETH)` fails → **entire transaction reverts**
7. All 33 ETH remains locked in the contract

**The OWR test file confirms this behavior** (`testCannot_reenterOWR` at line 227).

**Impact:** Permanent fund lock. All ETH in the OWR contract becomes irretrievable when `principalRecipient` is malicious.

**PoC:**
```solidity
contract MaliciousPrincipalRecipient {
    OptimisticWithdrawalRecipient public owr;
    
    constructor(address _owr) { owr = OptimisticWithdrawalRecipient(_owr); }
    
    receive() external payable {
        // Re-enter distributeFunds during PUSH payout
        owr.distributeFunds();
    }
}
```

**Remediation:**
- Add `ReentrancyGuard` to `OptimisticWithdrawalRecipient`
- Update `fundsPendingWithdrawal` BEFORE external calls in all modes, not just PULL
- Reorder state updates to follow checks-effects-interactions in PUSH mode

---

### [HIGH-1] OVM — Underflow Bricks Distributions When Invariant Broken

**Severity: HIGH** | **Bounty: Up to $5,000**  
**Contract:** `ObolValidatorManager.sol` line 453  
**Also affects:** `OptimisticWithdrawalRecipient.sol` line 244

**Description:**
```solidity
uint256 _fundsToBeDistributed = currentbalance - _memoryFundsPendingWithdrawal;
```
If `fundsPendingWithdrawal > address(this).balance` (e.g., via `selfdestruct` ETH injection or balance manipulation), this subtraction reverts in Solidity 0.8.x. All distribution functions become permanently bricked.

**Impact:** Permanent DoS on fund distribution. All ETH locked.

**Remediation:** Use explicit check: `require(currentbalance >= _memoryFundsPendingWithdrawal, "invariant broken")`

---

### [HIGH-2] OVM — _refundExcessFee Silent Failure Traps Excess ETH

**Severity: HIGH** | **Bounty: Up to $5,000**  
**Contract:** `ObolValidatorManager.sol` lines 436-442

**Description:**
When `consolidate()` or `withdraw()` is called with `msg.value > totalFeeRequired`, the excess is refunded via `_refundExcessFee()`. If the refund fails (e.g., `excessFeeRecipient` is a contract that reverts), the function silently emits an event but does NOT revert. The excess ETH stays in the contract and is treated as rewards in the next `distributeFunds()` call.

**Impact:** Callers permanently lose excess fee payments. ETH is absorbed as protocol rewards.

**Remediation:** Either revert on refund failure, or credit the excess to the caller's pull balance.

---

### [HIGH-3] Charon — DKG NoopVerifier Bypasses All Partial Signature Verification

**Severity: HIGH** | **Bounty: Up to $5,000**  
**Component:** Charon DKG  
**Code Location:** `dkg/exchanger.go:72-73`

**Description:**
During DKG ceremonies, the `exchanger` is initialized with a `noopVerifier` that always returns `nil` (success) for every partial signature verification. Any peer can submit completely invalid BLS partial signatures for deposit data, lock hash, and validator registrations, and they will be accepted without cryptographic verification at the transport layer.

```go
// dkg/exchanger.go:72
ex := parsigex.NewMemExchanger(tcpNode, 0, cluster.Threshold,
    parsigex.WithVerifyFunc(func(...) error { return nil })) // noop verifier
```

**Impact:** Byzantine operators can inject invalid partial signatures, corrupting aggregated deposit data signatures or lock hash. Can stall or corrupt the DKG ceremony.

---

### [HIGH-4] Charon — No Application-Layer Message Authentication on P2P

**Severity: HIGH** | **Bounty: Up to $5,000**  
**Component:** Charon P2P  
**Code Location:** `p2p/receive.go:56-90`

**Description:**
The P2P receive handler relies entirely on libp2p's noise transport security. After the noise handshake, messages are deserialized from protobuf without any per-message MAC, signature, or authentication tag. `protonil.Check()` only validates nil/non-nil fields — no cryptographic integrity checks.

**Impact:** If the noise layer is compromised (via relay MITM or implementation bug), there is zero defense in depth. A compromised relay can inject arbitrary consensus/DKG messages.

---

## Findings: Medium Severity

### [MEDIUM-1] OVM — Excess Fees Not Credited to pullBalances on Refund Failure

**Contract:** `ObolValidatorManager.sol`  
When `_refundExcessFee` fails, the excess ETH remains as general balance → distributed as rewards. Caller loses funds permanently.

### [MEDIUM-2] OVM — Missing Return Data Length Validation in _validateAndReturnFee

**Contract:** `ObolValidatorManager.sol` lines 417-424  
`bytes32(feeData)` left-pads with zeros if `feeData.length < 32`. No length check.

### [MEDIUM-3] Charon — Relay Trust Model — Relays Fully Trusted

**Component:** `p2p/gater.go:66-71`  
Connections from relay peer IDs are allowed unconditionally. Relays are mutable. A compromised relay can inject messages into any connected cluster.

### [MEDIUM-4] Charon — Missing libp2p ResourceManager — DoS Vector

**Component:** `p2p/p2p.go`  
No `ResourceManager` configured. No connection/stream/memory limits. `maxMsgSize = 128MB`. Attacker can exhaust resources via connection flood or large messages.

### [MEDIUM-5] Charon — DKG Step Synchronization Without Cryptographic Binding

**Component:** `dkg/sync/server.go`  
Steps advance via simple integer counter without hash chain or state commitment. Byzantine peer can skip actual key generation but report completion, causing peers to sign for unverified keys.

---

## Findings: Low Severity / Informational

### [LOW-1] Solmate ReentrancyGuard — Older Pattern
Uses `locked = 1/2` instead of gas-efficient transient storage pattern.

### [LOW-2] Missing BLS Pubkey Curve Validation
`_validatePubkeyLength` only checks length (48 bytes), not curve membership.

### [LOW-3] ObolLidoSplit — No Slippage Protection on stETH→wstETH
`distribute()` wraps without minimum output check.

### [LOW-4] Charon — Combine Tool Reconstructs Full BLS Private Keys
`cmd/combine/combine.go` — legitimate feature but represents critical exfiltration vector if filesystem access obtained.

---

## Summary Table

| ID | Severity | Component | Description |
|----|----------|-----------|-------------|
| CRITICAL-1 | Critical | OWR | Reentrancy in PUSH mode locks all ETH |
| HIGH-1 | High | OVM | Underflow bricks distributions |
| HIGH-2 | High | OVM | Silent refund failure traps ETH |
| HIGH-3 | High | Charon | DKG noopVerifier bypasses sig checks |
| HIGH-4 | High | Charon | No app-layer message auth |
| MEDIUM-1 | Medium | OVM | Excess fees become rewards |
| MEDIUM-2 | Medium | OVM | Fee return data unvalidated |
| MEDIUM-3 | Medium | Charon | Relay fully trusted |
| MEDIUM-4 | Medium | Charon | Missing ResourceManager |
| MEDIUM-5 | Medium | Charon | DKG step sync unbounded |
| LOW-1 | Low | OVM | Old ReentrancyGuard pattern |
| LOW-2 | Low | OVM | No BLS curve validation |
| LOW-3 | Low | Lido | No stETH→wstETH slippage |
| LOW-4 | Info | Charon | Combine tool key recovery |

---

## Recommendations Summary

1. **Add ReentrancyGuard to OWR** — Critical, immediate fix needed
2. **Fix CEI ordering in OWR _distributeFunds** — Update state before external calls
3. **Add invariant check in OVM _distributeFunds** — Prevent underflow bricking
4. **Revert on refund failure** — Or credit excess to pull balance
5. **Replace DKG noopVerifier with real verification** — Or document the trust assumption
6. **Add per-message authentication** — Defense in depth beyond transport security
7. **Add libp2p ResourceManager** — Prevent resource exhaustion
8. **Add cryptographic binding to DKG steps** — Prevent step skipping

---

*Report prepared by independent security researcher. Submitted as responsible disclosure to Obol Network security team.*
