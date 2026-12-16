# Portable smart account migrations

**ERC working draft for [issue #4](https://github.com/kassandraoftroy/lean-account/issues/4).**
This proposal has no assigned ERC number. The requirements below are for review.
[Setup timing and caller identity](#setup-in-leanaccount) still need agreement across implementations.

## Abstract

An [ERC-1967](https://eips.ethereum.org/EIPS/eip-1967) account proxy can change implementations on one
chain while keeping its address and ordered signers. Each migration advances a local update nonce.
Before switching, the account asks the destination whether it can use the exact list it will inherit.

## Motivation

Alice receives funds at an account controlled by key A, rotates to B, then wants to install a wallet
from another team. The new wallet needs to accept B and let B migrate again. Reconstructing the account
from its deployment credentials would give A control again. Sharing a storage slot alone is also
insufficient if the new wallet cannot verify B.

## Specification

The requirement keywords in capitals follow [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)
and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174). The same rules apply to an initial implementation
(bootloader) and to each installed wallet.

### Interfaces and shared state

Call `signers`, `updateNonce` and `migrate` on the **account proxy**. Call `checkSigners` directly on the
**destination implementation**. This standalone ABI uses `address` for the verifier contract.

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

bytes32 constant SIGNER_STORAGE = 0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00;

interface IPortableAccountCore {
    struct Signer {
        address verifier;
        bytes key;
    }

    /// @custom:storage-location erc7201:leanaccount.storage.LeanAccount
    struct Layout {
        Signer[] signers;
        uint256 updateNonce;
    }

    function signers() external view returns (Signer[] memory);
    function updateNonce() external view returns (uint256);
    function migrate(address implementation, bytes calldata initData) external;
}

interface IPortableImplementation {
    function checkSigners(IPortableAccountCore.Signer[] calldata current) external view returns (bytes32);
}
```

- The [ERC-7201](https://eips.ethereum.org/EIPS/eip-7201) namespace ID is `leanaccount.storage.LeanAccount`.
  Implementations MUST use [Solidity's storage layout](https://docs.soliditylang.org/en/latest/internals/layout_in_storage.html)
  for `Layout` at `SIGNER_STORAGE`. The root slot holds the array length and the next slot holds
  the nonce. Array elements start at
  `keccak256(abi.encode(SIGNER_STORAGE))` with two slots per signer. Wallet-specific settings
  SHOULD use separate namespaces.
- An initialized account MUST have a nonempty, ordered list of distinct `(verifier, key)` pairs.
  Each verifier is an [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) contract and each key is a
  nonempty byte string in that verifier's encoding. A migration MUST preserve every byte and the
  order of the list it inherits.
- The proxy MUST expose the live list and nonce and support authorized migration out. Initialization
  starts `updateNonce` at zero. Each rotation and each migration increments it once, including two
  increments for a combined update. Ordinary payments and proof registration leave it unchanged.
  A deployment index, a UserOperation nonce and a Frames transaction nonce are independent of it.

### Compatibility check

The source MUST call `checkSigners((address,bytes)[])` (selector `0x76429de9`) by `STATICCALL` on the
destination during every portable migration. A wallet can run the same query before signing. The
on-chain check is still required.

The destination MUST evaluate the supplied list without relying on its own stored signers. It MUST
revert for an invalid list or any key it cannot support. For example, LeanAccount requires each key
to map to a distinct, nonzero [Frames claim](../src/interfaces/IFrameVerifier.sol).
An ERC-7913 verifier alone may lack that mapping.

Success returns the ABI-encoded `bytes32 SIGNER_STORAGE`, identifying the shared layout. A failed call,
undecodable result or different slot MUST abort the update. A different layout requires a separate
migration protocol.

### Atomic update

1. The source MUST obtain authorization from **every pre-update signer** for the entire operation,
   including the destination, exact `initData` and any replacement list. The authorization mechanism
   MUST protect against replay. Proofs of possession follow the source's rotation rules.
2. If rotating, install the authorized replacement list and increment `updateNonce`. Check the
   destination against this **post-rotation list**. Without rotation, check the current list unchanged.
3. After the check succeeds, increment `updateNonce` for the migration. Skip setup for empty
   `initData`. Otherwise the destination setup MUST see the proxy's storage, the checked list and the
   incremented nonce. Setup MUST revert to signal failure.
4. The update MUST leave the proxy pointing to the destination with exactly that list and nonce.
   Returning to a previous implementation MUST NOT reopen first-use authorization.
   A failed check, failed setup, changed list or unexpected nonce MUST revert the entire update,
   including rotation, setup writes and consumption of any staged proofs.

### Setup in LeanAccount

[LeanAccount's migration code](../src/PortableAccountCore.sol) runs nonempty `initData` by
`DELEGATECALL` into the destination **before** writing the ERC-1967 implementation slot.
Implementers targeting LeanAccount today should test these observations inside setup.

| Observation | Value during setup |
| --- | --- |
| Executing code | Destination |
| `address(this)` and storage | Account proxy |
| ERC-1967 implementation slot and calls back through the proxy | Source |
| `msg.sender` | Proxy for signed installation or a self-call, EntryPoint for a direct ERC-4337 migration UserOperation |
| Signers and nonce | Checked list and nonce including the migration increment |

The source checks the list and nonce again after setup, then switches implementations.
For ERC-4337, use the execution path for custom setup. `LeanAccountWith4337` always passes empty
`initData` during [validation updates](../README.md#validation-updates-on-erc-4337).

[AccountModular.activate at `5f35cad`](https://github.com/leekt/Bootloader/blob/5f35cad400c9f1b06c7fafc36c0069a0b2b348df/src/examples/AccountModular.sol#L46-L55)
requires a self-call with the destination already active. Its setup would revert here even if
`checkSigners` succeeded. The [open question](https://github.com/kassandraoftroy/lean-account/issues/4#issuecomment-7770570630)
is which calling convention independent wallets should implement for nonempty setup.

## Rationale

A direct query lets a wallet check a candidate before installation. Checking again after any rotation
allows a destination to accept the new keys even if it cannot use the old ones. Advancing the nonce
before setup lets the source detect a nested update even if it restores the same signer list.

## Backwards compatibility

The proposal leaves deployment, signature packing, incoming-key proofs and transport selection to
implementations. [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) contract signatures and
[ERC-7710](https://eips.ethereum.org/EIPS/eip-7710) delegation are optional. Delegated EOAs, permanent
retirement of one-time keys and cross-chain history import are outside this proposal.

## Test cases

Start with a proxy on V1 with signer list `[A]` and nonce zero. A, B and C are distinct signer records.
Both wallets accept `[B, C]`, but V2 rejects `[A]`. Run the following sequence at one address.

| Step | Expected result |
| --- | --- |
| A authorizes rotation to `[B, C]` and migration to V2 | V2 receives `checkSigners([B, C])`. Setup sees `[B, C]` and nonce 2. |
| Read the proxy after setup | V2 is active with `[B, C]` and nonce 2. A alone cannot authorize another migration. |
| B and C authorize a return to V1 without rotation | V1 is active with `[B, C]` and nonce 3. Initial setup cannot be replayed. |

Repeat each direction with empty and nonempty setup. For nonempty setup, record the caller and
implementation slot. Try a rejected key, wrong slot, reverting setup, setup that reorders keys and
a nested migration separately. After each failed update, verify the original implementation, list, nonce,
wallet settings and staged proofs. Retry with a valid update.

## Reference implementation

To build on [`PortableAccountCore`](../src/PortableAccountCore.sol), implement `_authorizeMigration`
for your wallet's authenticated calls and `IPortableImplementation.checkSigners` for its supported keys.
LeanAccount restricts `checkSigners` to direct calls on the implementation. It rejects migration targets
without code and targets whose code starts with `0xef`.

- [Shared layout](../src/interfaces/IPortableAccountCore.sol) and [destination interface](../src/interfaces/IPortableImplementation.sol)
- [Key and claim checks](../src/LeanAccountBase.sol) and [signed installation](../src/LeanAccount.sol)
- [Setup rollback](../test/GenericBootloader.t.sol), [combined updates](../test/Updates.t.sol)
  and [round trips between LeanAccount wallets](../test/frame/Bootloader.t.sol)

## Security considerations

A destination can return the expected slot and still take full control of the account. Review its
code, verifiers and available transports on the intended chain before signing. Protect setup against
later unauthorized calls. Isolate wallet-specific permissions so returning to an old implementation
cannot silently restore stale authority.

A failed migration rolls back its own changes. A [separate application call](../test/Validation4337.t.sol)
can still fail after a successful validation-time migration. Equal addresses on two chains also give
no assurance that either the active keys or the local update nonces match.
