# leanAccount

> [!IMPORTANT]
> **WARNING: REPO IS EXPERIMENTAL AND UNDER ACTIVE DEVELOPMENT. NOT SECURE. EXPECT BREAKING CHANGES.**

A wallet predicts one address from the initial credentials and an index. The owner chooses how
to activate it on each chain. A single leanSPHINCS key can take either path.

```text
                UniversalAccountFactory
                          │
                 CREATE2 Bootloader
                   (creation only)
                 ┌────────┴────────┐
          Frames transaction    ERC-4337 UserOperation
                 │                 │
           Native default     ERC-1967 proxy
           one claim key      LeanAccountWith4337
                              one or more signers
```

[`Bootloader.sol`](src/Bootloader.sol) runs once. On the native path the protocol supplies the
account behavior. On the proxy path [`LeanAccountWith4337`](src/LeanAccountWith4337.sol)
supports ERC-4337, Frames, ERC-1271, rotation and portable migration. Neither path requires a
separate keystore contract.

## Fresh accounts

### How the address is derived

Use [`UniversalAccountFactory.getAddress`](src/UniversalAccountFactory.sol) with the ordered
`(verifier, key)` list and a wallet-selected index. Reproduce the [CREATE2](https://eips.ethereum.org/EIPS/eip-1014)
computation offchain with the exact compiler settings, dependencies and creation bytecode.

```solidity
bytes memory creation = abi.encodePacked(type(Bootloader).creationCode, abi.encode(initial));
address account = Create2.computeAddress(bytes32(deploymentNonce), keccak256(creation), address(factory));
```

Both paths use **identical creation bytes**. The factory and adapter addresses, key encodings, order
and index must match across chains. The factory pins the helper and one ERC-4337 implementation address.
It passes the selected route to the constructor through a sender-scoped [transient](https://eips.ethereum.org/EIPS/eip-1153)
value, cleared immediately after creation. There is no public raw deploy function, chain-ID list or fallback
on a failed Frame instruction. The choice is fixed by the first authorized deployment on that chain.

**Before funding the address**, check the adapter code and key encoding on every intended chain.
`getAddress` checks basic structure, verifier presence and duplicate records. For the proxy path also
call `implementation4337.checkSigners(initial)`. For the native path verify the adapter's claim mapping
and chain support for that exact proof scheme. Use one credential if you want to keep both options open.

**Address change.** This version changes the factory, salt and creation code. Keep the old factory
and derivation for old predictions. An existing proxy cannot turn into a native default account
under [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851#setselfdelegate). A proxy can use the Frames
transport directly on a compatible chain.

### First ERC-4337 UserOperation

The predicted address is the sender. Prefund it or use a paymaster. Build the operation before signing.

```solidity
op.sender = factory.getAddress(initial, deploymentNonce);
op.initCode = abi.encodePacked(address(factory), abi.encodeCall(factory.create4337, (initial, deploymentNonce)));
// Set callData, nonce, fees, gas limits and any paymaster data.
bytes32 digest = entryPoint.getUserOpHash(op);
```

Each signer signs this digest once. Pack the signatures [in signer order](#erc-4337). The UserOperation
hash commits to the chain, EntryPoint, sender, factory call and first action. The pinned v0.9 EntryPoint
calls the factory through its SenderCreator, checks the returned sender, and invokes `validateUserOp`
on the initialized proxy. A failed validation rolls back creation. A failed execution can leave the
account deployed with its nonce consumed. Inspect the UserOperation result before retrying.
Use empty `initCode` for later operations.

The [tests](test/AccountBootloader.t.sol) use the real EntryPoint locally with a verification gas limit of
499,999. These sizes measure `abi.encode(op)` for the packed operation. Additional call or paymaster
data can put it over the [8,192-byte limit](https://eips.ethereum.org/EIPS/eip-7562#limitations).

| First UserOperation | Bytes |
| --- | ---: |
| leanSPHINCS and one ETH transfer | 7,904 |
| ECDSA + leanSPHINCS and one ETH transfer | 8,128 |
| ECDSA + leanSPHINCS, test paymaster, no action | 7,840 |

**Public bundlers.** [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#storage-rules) rules OP-070
and STO-031 require a stake for the factory's own transient storage access. This sketch has no
staking mechanism. Use direct `handleOps` or a compatible private bundler for experiments.

### First Frame transaction

This path targets the proposed [default account](https://github.com/ethereum/EIPs/pull/12975),
[creation-time delegation](https://github.com/ethereum/EIPs/pull/12947) and, for the current 40-byte
leanSPHINCS key, [the updated verifier](https://github.com/ethereum/EIPs/pull/12932). Check all of
these on the target chain before signing. The delegation address alone cannot establish compatibility.

```text
PROOF    transaction proof under the single credential
DEFAULT  factory.createNative(initial, deploymentNonce)
VERIFY   predicted sender, empty data, native approval of execution and payment
SENDER   first application call
```

The factory requires the Frame entry point. The constructor checks that the transaction sender is
the predicted account and queries `HASCLAIM` for its resolved key. It uses that same proof for
activation that the protocol will check during VERIFY. The constructor writes the draft's
`verifier || keyLength || key` row at `KEY_SLOT`, calls `SETSELFDELEGATE(0x8141)` through the
helper and returns empty data. Creation must deposit exactly `0xef0101 || DEFAULT_ACCOUNT`.
The native route rejects lists with more than one signer. Use the programmable wallet for
multiple independent signers, ERC-1271 or receiver hooks.

The [default-account draft](https://github.com/lightclient/EIPs/blob/441aaabadc22f18811908b9c446d4301a32e3927/EIPS/eip-8141.md#account-key)
and the 40-byte leanSPHINCS proposal are modeled together. Public propagation still needs a client
test, including how the deploy trace handles the transient read in the factory.

The native key is local to the account. The programmable wallet keeps the existing portable signer
layout. Native rotation and exit use the protocol's set-key and set-delegate operations. Pair
delegation to wallet code with compatible initialization in an atomic batch. Bootstrapping old
wallet storage a second time and synchronizing keys across chains are outside this sketch.

### Standalone relay and ERC-6492

An [ERC-6492 checker](test/ERC6492.t.sol) operates outside the EntryPoint. For this path only, ask
every signer for a separate, time-limited authorization to deploy the proxy. Use
`factory.deploymentHash(predicted, deadline)` with EIP-712 domain name `UniversalAccountFactory`,
version `1`, the chain ID and factory address. The type is
`Deploy4337(address account,address implementation,uint256 deadline)`. The implementation is
`factory.implementation4337()`. Wrap `factory.createWithSig(initial, index, deadline, signatures)`
and the separate ERC-1271 message proof. Anyone holding this authorization can install the proxy
until expiry, so signing it commits to that choice. Ordinary deployment UserOperations skip this step.

### Default credential and address

[`DefaultVerifiers.hybridSigners(owner, pkSeed, pkRoot)`](src/libraries/DefaultVerifiers.sol)
builds the list below. `leanSphincsSigners(pkSeed, pkRoot)` builds the PQ-only list. These optional Solidity
library helpers check the key encodings and pinned verifier runtime hashes, including the underlying
leanSPHINCS EVM verifier. Clients constructing the list themselves should make the same checks.

| Signer | EVM verifier address | Key bytes | Frames proof verifier |
| --- | --- | --- | --- |
| [`EcdsaVerifier`](src/verifiers/EcdsaVerifier.sol) | `0xA4D8b5E9518Aa5969b713bc2d2F61aFA72857C7c` | 20-byte nonzero address | `0x81a1` |
| [`LeanSphincsVerifier`](src/verifiers/LeanSphincsVerifier.sol) | `0x8B65d154C18d2C7c6657D96aD402AEB2f4F79091` | `bytes20 pkSeed` followed by `bytes20 pkRoot`, with a nonzero root | `0x81a3` |

The 40-byte key format differs from the older 36-byte scheme. The same seed derives a different
public key. Existing wallets and their signers need a compatible transition path.

**What stays local?** Each chain has its own code, signers and nonces. Rotating keys on L1 leaves the original
keys in control of first use on untouched chains. Keep track of the initial public keys for address discovery
and of the original signing authority for future deployments. Check the actual implementation and signer list on
each chain before using the address. Deploying a new bootloader cannot recover an account whose keys are lost.

## Wallets and portability

[`LeanAccountWith4337`](src/LeanAccountWith4337.sol) inherits Frames validation, message signatures,
delegated EOA setup and migration from [`LeanAccountBase`](src/LeanAccountBase.sol). Both transports
read the same list. When compatible Frames instructions and verifiers become available, the proxy
can use either path with no upgrade.

**Changing the proxy's keys through Frames** takes one `SENDER` self-call to `setSigners(next)` with claims from every
current and proposed signer. For example, Alice can drop her ECDSA co-signer by proving both original keys
and keeping just the leanSPHINCS entry. The address, original CREATE2 salt and implementation stay the same.

[`IPortableAccountCore`](src/interfaces/IPortableAccountCore.sol) defines `migrate(implementation, initData)`, `signers()`,
`updateNonce()` and the ERC-7201 layout at `leanaccount.storage.LeanAccount`. Each entry is a verifier address and key bytes.
The ordered list must be nonempty and every signer is required. The programmable wallet can select other
schemes, including a single PQ key. Losing any required key blocks authorized rotation and migration.
There is no threshold recovery.

[`PortableAccountCore`](src/PortableAccountCore.sol) implements the common migration procedure.

1. All current signers authorize a
   [validation update](#validation-updates-on-erc-4337), an explicit execution-time `migrate` call,
   or a `SENDER` self-call for Frames.
2. The destination implementation must accept the live list through
   [`IPortableImplementation.checkSigners`](src/interfaces/IPortableImplementation.sol)
   and return `SIGNER_STORAGE`. The supplied implementation performs this check only when called directly.
3. If supplied, `initData` runs by delegatecall into the new code **before** switching. It sees the account's
   storage and the caller of `migrate` (the account for a self-call, the EntryPoint
   for a direct migration UserOperation).
   A revert or change to the signer list or update nonce during setup rolls back migration. Wallets should
   reserve separate storage namespaces for their settings and protect setup functions against later calls.
4. A proxy updates its ERC-1967 implementation slot. A delegated EOA requests `SETSELFDELEGATE`. Its new code
   takes effect at the end of the top-level frame under [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851).

The check catches mismatched storage identifiers and rejected keys. It cannot establish that an arbitrary
verifier implements ERC-7913 correctly or that a third-party wallet will honor future migrations. **Choosing the destination grants it full control.**
Verify the actual code and supported transports on that chain before signing. Installing a Frames-only
destination on a chain without compatible Frames can strand the account. The factory retains no upgrade
authority and the wallet exposes no separate UUPS upgrade function.

Each Frames signer adapter must map its key to a unique native claim via
[`IFrameVerifier.frameClaim`](src/interfaces/IFrameVerifier.sol). Dual-wallet adapters also need
[`IVerifier.isKey` and `verify`](src/interfaces/IVerifier.sol) for the same authority, even before Frames activates.
The checks cannot prove the adapter authenticates the same key on both paths or that a native verifier is active.
Use trusted adapters. `hybridSigners` and `leanSphincsSigners` also work for generic creation, rotations
and EOA initialization.

### ERC-1271 message signatures

The programmable wallet supports [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) through `LeanAccountBase`.
This is optional for other portable wallets. Every current signer signs `account.messageHash(hash)`.
The app calls `account.isValidSignature(hash, signature)` with the **original** application hash.

| Mode | `signature` | How the account verifies it |
| --- | --- | --- |
| Inline (default) | Each proof with its two-byte big-endian length, in `signers()` order | Calls every ERC-7913 verifier. Works in an ordinary `eth_call` without Frames or an EntryPoint. |
| Frames | Exactly `0x01` | Checks one distinct native claim per signer over the same wrapped digest in this transaction. |

For example, a filler can verify an order inline offchain, then submit the same signatures in
[`PROOF` frames](#frames) with the wrapped digest as the explicit message (append eight zero bytes for leanSPHINCS). Convert inline ECDSA
`r || s || v` to `(v - 27) || r || s` and reuse the leanSPHINCS signature unchanged.
Each settlement check can then pass `0x01`. The sender's transaction proof alone cannot authorize an order.
Checking a message neither approves execution nor pays fees. Signers with only a Frames adapter
cannot verify inline.

Success returns `0x1626ba7e`. Missing or invalid proofs return `0xffffffff`. Outside Frames, the marker
can consume most of the gas forwarded to the helper before returning failure. It never falls back to inline verification.

The wallet uses the EIP-712 type `AccountMessage(bytes32 hash)` with domain name `LeanAccount`,
version `1`, the chain ID and the account address as `verifyingContract`. Any caller can verify a signature.
The digest stays the same across rotations and migrations to wallets using the same domain and message type.

Verification always uses the current signer list. Removing a key stops its proof from counting.
Restoring the same list can make an old signature valid again. If a hybrid account drops ECDSA,
the original leanSPHINCS proof alone can satisfy the new policy. Apps must enforce their own replay
protection and cancellation rules, for example with nonces and deadlines bound to the application hash.

### Atomic rotation and migration

`migrate` always carries the active signer list forward. To change both keys and code in one authorized
operation, use one of the calls below. The current signers authorize the complete call.
The wallet verifies the incoming keys, rotates the list, then checks the destination against the new list.
A failed step reverts both changes, including consumption of any staged proofs.

| Path | Call |
| --- | --- |
| Frames | `setSignersAndMigrate(next, implementation, initData)` as a `SENDER` self-call with claims from both lists |
| ERC-4337 validation | [Signed rotation and migration](#validation-updates-on-erc-4337) with optional independent application |
| ERC-4337 execution | `setSignersAndMigrate4337(next, proofs, implementation, initData)` directly as UserOperation `callData` |

For ERC-4337, pass an empty proof array after [staging proofs](#erc-4337) if the combined signatures
would exceed the public mempool limit. The migration is last. A delegated EOA continues to run its
previous implementation until the top-level frame commits.

The shared ERC-7201 layout keeps `signers` at its original slot and appends `uint256 updateNonce`.
Initialization starts at zero. Each successful rotation or migration increments the nonce once,
so a combined update increments it twice.
Ordinary payments, proof registration and reverted updates leave it unchanged. It is independent of
the EntryPoint and transaction nonces. This release has no cross-chain history replay.

All destinations must support the shared layout and `checkSigners`. A modular wallet with a different
storage layout needs to implement this interface and preserve the signer list and nonce before it can
be used directly. There is no separate arbitrary installation path.

## Existing EOAs skip the factory

Bob can use the proposed native set-key operation with proofs of his original ECDSA key and his new
leanSPHINCS key. This disables the original authority on that chain. Carter can choose the programmable
wallet directly.

Under the [Frames default-code migration proposal](https://eips.ethereum.org/EIPS/eip-8141#example-1c-moving-an-account-without-code-to-a-wallet),
an EOA with no code supplies claims for its original ECDSA key and all incoming signers. Default code
approves the operation. An atomic pair of `SENDER` frames installs the ECDSA-disabled delegation to the
chosen wallet and self-calls `initialize(signers)`. Initialization checks every incoming claim, so failure
must also roll back installation. Use a fresh ECDSA co-signer if keeping a hybrid policy. The legacy EOA
key authorizes the transition. [EIP-8151](https://eips.ethereum.org/EIPS/eip-8151) separately addresses
application-level `ecRecover` signatures.

Once delegated to `LeanAccountWith4337` via `0xef0101`, Carter uses empty `initCode` for normal operations.
The pinned EntryPoint's `0x7702` marker recognizes `0xef0100` only. With empty `initCode` the UserOperation hash
does not bind the delegate. Verify the current designation before signing. Native `0xef0101` dispatch and
bundler support remain untested.

### Carter · sponsored setup before Frames

An [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegation and initialization can be sponsored
even when the EOA holds zero ETH. With the [test paymaster](test/SponsoredSetup.t.sol), hybrid setup
alone takes **7,968 bytes**. Send the first action in a subsequent UserOperation. PQ-only setup with
the example counter increment takes **8,128 bytes**. Larger calls or paymaster data may need a separate operation.

1. The original EOA signs the delegation to `LeanAccountWith4337` and separately signs
   `implementation.sponsoredSetupHash(eoa, signers)`. The EIP-712 domain remains `LeanAccount` version `1`
   with the chain ID and EOA as `verifyingContract`. The message binds the implementation and ordered keys.
2. Set `initCode` to the 20-byte `bytes20(hex"7702")` marker followed by the ABI call to
   `initializeSponsored4337(signers, setupSignature)`. Include the paymaster. Leave `callData` empty for setup alone.
   Every incoming signer signs the UserOperation hash, which substitutes the delegate for the marker.
3. Submit the operation with [`eip7702Auth`](https://eips.ethereum.org/EIPS/eip-4337#support-for-eip-7702-authorizations).
   Only the EntryPoint's `SenderCreator` may invoke the sponsored initializer on the delegated EOA.
   A self-funded EOA can still use a self-call to `initialize4337(signers)`.

**EIP-7702 alone leaves legacy ECDSA authority active.** On chains with EIP-7851, Carter can use a direct
`migrate(address(implementation), "")` as the first action to request retirement while retaining the same
wallet. This route needs no Frames. If execution fails, setup can persist with legacy delegation intact.
Check the UserOperation result, the actual `0xef0101` designation and `signers()` before treating retirement
as complete. See [the sponsored setup tests](test/SponsoredSetup.t.sol).

## Signing and rotation

The programmable wallet inherits `setSigners` and `setSignersAndMigrate` from [`LeanAccountBase`](src/LeanAccountBase.sol).
Frames uses native claims. `LeanAccountWith4337` also accepts inline or staged proofs through ERC-4337.
Both paths call [`PortableAccountCore._replaceSigners`](src/PortableAccountCore.sol) to replace the same
list, emit signer events and advance the same update nonce.

### ERC-4337

For application calls, set UserOperation `callData` to
[`execute(bytes32,bytes)`](https://eips.ethereum.org/EIPS/eip-7821) on `LeanAccountWith4337`.
Only its EntryPoint can execute a batch. Use `bytes32(bytes1(0x01))` for the atomic batch mode
and `abi.encode(calls)` for an array of `(address target, uint256 value, bytes callData)` tuples.
Use a one-element array for a single call. A zero target calls the account itself.
Check `supportsExecutionMode(mode)` before signing. The wallet does not support `opData`.

Each signer signs the EntryPoint's `userOpHash` for ordinary operations or the
[validation update digest](#validation-updates-on-erc-4337) for mandatory changes. Both bind the chain,
account and EntryPoint. Encode a two-byte big-endian length and signature per signer in `signers()` order.
ECDSA uses `r || s || v` over the digest. leanSPHINCS signs `digest || bytes8(0)`. Before any update
prefix, hybrid signatures occupy 6,841 bytes and PQ-only signatures occupy 6,774 bytes.

**Gas estimation.** Following [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337#smart-contract-account-interface),
validation checks each complete length-prefixed proof even if an earlier signer fails. The default adapters
also attempt signature verification for invalid keys. A failed check still invalidates the entire signature.
Missing lengths and truncated proofs stop parsing.

Use the actual keys and representative proof data for each signer. An all-zero placeholder can still
underestimate gas. The underlying leanSPHINCS verifier can reject a malformed proof before completing
all layers, and zero calldata bytes cost less than nonzero bytes.

`setSigners4337(next, proofs)` replaces the whole list in a self-call authorized by the current signers. Every
proposed signer supplies a proof of possession over `setSignersHash(next)`, an EIP-712 digest that binds the
account, chain and ordered list. There are two ways to provide the proofs.

- **Inline.** Include the proofs in the rotation UserOperation. A current and a proposed leanSPHINCS signature
  alone exceed the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#limitations) 8,192-byte limit for a packed
  UserOperation. A direct `handleOps` transaction can still execute an oversized operation if it fits the
  chain's transaction limits.
- **Staged.** Submit `proveSigners4337(next, proofs)` as a separate ordinary transaction. Anyone may relay it.
  It verifies the proofs for the exact proposed list and leaves the active signers unchanged. Then send a
  UserOperation authorized by all current signers with an empty proof array in the validation update,
  or a self-call to `setSigners4337(next, [])` for execution-time rotation. Both consume the recorded proof.
  Alice can drop ECDSA this way by proposing only her existing leanSPHINCS signer. This reduces the
  size of the UserOperation at the cost of a separate proof-registration transaction.

### Validation updates on ERC-4337

[`LeanAccountWith4337`](src/LeanAccountWith4337.sol) can commit a rotation, migration or both during
UserOperation validation. If the subsequent application call fails, the update persists as long as the
outer transaction succeeds.

For a mandatory update, `op.signature` starts with the four ASCII bytes `BL01`, then the four-byte big-endian
update length, the update bytes and the usual length-prefixed signatures.

| Mandatory change | Update bytes |
| --- | --- |
| Migrate | `bytes20(target)` |
| Rotate | `bytes.concat(bytes20(0), abi.encode(next, proofs))` |
| Rotate and migrate | `bytes.concat(bytes20(target), abi.encode(next, proofs))` |

The source implementation's `validationUpdateHash` uses EIP-712 domain `LeanAccount`, version `1`,
the chain ID and the account address. The type is
`ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)`.
Use `BL01` for `version`, `keccak256(abi.encode(sourceImplementation, updateNonce, currentSigners))`
for `state` and the full update bytes for `execution`. The EntryPoint's `userOpHash` covers the application
and remains the receipt identifier. It excludes `op.signature`. Paymasters that restrict updates must
also inspect and bind the update bytes.

A migration checks the destination against the resulting signers. With empty `callData`, any compatible
portable destination can be installed, including a Frames-only wallet. A follow-up application requires
the destination to accept the EntryPoint and selector via
[`supportsExecution4337`](src/interfaces/IExecution4337.sol). For `LeanAccountWith4337`, use the
[ERC-7821 batch](#erc-4337) above. A transient flag blocks later validation updates for the same account once
a call is pending in the bundle. This prevents a second update from redirecting the first call.
Third-party wallets accepting the handoff must work immediately with the shared signers and reject
later validation updates while the account's transient slot `keccak256("leanaccount.storage.PendingExecution")`
is set. The selector check alone cannot guarantee either property.

Validation updates never run arbitrary `initData`. For custom setup that must succeed together with
migration, sign the ordinary `userOpHash` with `migrate(target, initData)` as `callData`. That explicit
execution-time route keeps the old implementation on setup failure. Delegated EOAs also use the
execution-time migration route because `SETSELFDELEGATE` takes effect at the end of the outer transaction.

### Frames

The native path models [EIP-8141 PR #12932](https://github.com/ethereum/EIPs/pull/12932)
at [`4cebdca`](https://github.com/soispoke/EIPs/blob/4cebdca7c381465dfe83f761be46786e8c63489c/EIPS/eip-8141.md).
The [published draft](https://eips.ethereum.org/EIPS/eip-8141#protocol-verifiers) still assigns
`0x81a3` the older scheme. Check support on the target chain before using a Frames-only wallet.

[`IFrameVerifier.frameClaim(key)`](src/interfaces/IFrameVerifier.sol) returns
`(proofVerifier, messageLength, claimKey)`. The key must be 32–64 bytes and nonzero.
The helper passes `HASCLAIM` the verifier and the claim, including both length bytes.
Claim errors identify the key by its Keccak-256 hash.

| Purpose | ECDSA message (32 bytes) | leanSPHINCS message (40 bytes) |
| --- | --- | --- |
| Frame transaction | First 32 bytes of the signing hash | Full 40-byte signing hash |
| Explicit ERC-1271 claim | EIP-712 digest | EIP-712 digest followed by eight zero bytes |

Wallets compute the [transaction signing hash](https://github.com/ethereum/EIPs/pull/12954) using
SHAKE256 with 40 bytes of output. In both `PROOF` and [`HASCLAIM`](https://github.com/ethereum/EIPs/pull/12958),
32 or 40 zero bytes select the corresponding prefix of that hash. For transaction approval the account
queries with zeros and the protocol resolves the hash. For ERC-1271 it queries with
the explicit digest above and rejects a zero digest. See the [mixed-signature vector](https://github.com/soispoke/EIPs/blob/4cebdca7c381465dfe83f761be46786e8c63489c/assets/eip-8141/mixed-signatures.json).

The resolved claims followed by their proofs have these encodings. ECDSA uses recovery ID 0 or 1.

```text
0x81a1   0x2020 || leftpad32(owner) || message32 || v || r || s
0x81a3   0x2828 || pkSeed || pkRoot || message40 || signature (6,772 bytes)
```

To rotate keys on `LeanAccountWith4337`, supply claims from every current and proposed signer, then call
`setSigners(next)` in a `SENDER` frame targeting the account itself.

For a mandatory update, place `setSigners`, `migrate` or `setSignersAndMigrate` in its own `SENDER` frame.
To run an application only after a successful update, start the next atomic batch with a call to
`requireUpdateSuccess()` directly on the trusted source implementation. This stays callable even after migration.
The guard checks that the preceding frame targeted the sender and succeeded. An application revert leaves
the earlier update intact. See [the modeled update sequences](test/frame/Updates.t.sol).

## Build and test

Clone with `--recurse-submodules`, or run `git submodule update --init --recursive` in an existing checkout.
The build uses Solidity 0.8.33, via IR, with a Cancun EVM target. [`foundry.toml`](foundry.toml) pins the
import remappings because auto-detecting nested test dependencies can change metadata and CREATE2 addresses.

```sh
forge test
forge test --isolate -vv
python3 script/kat.py --check
# Only needed to reproduce the checked-in Frames bytecode
go install github.com/fjl/geas/cmd/geas@v0.3.3
GEAS="$(go env GOPATH)/bin/geas" python3 script/yul.py --check
```

If needed, pass `forge test --use /path/to/solc-0.8.33` and set `SOLC` to that executable for `script/yul.py`.
Both the pinned upstream reference signer and a Solidity test signer are used. The Solidity signer is for tests
only and derives different keys from upstream for the same seed.

[`test/LeanAccount.t.sol`](test/LeanAccount.t.sol) runs the ERC-4337 path against an actual EntryPoint v0.9 in
Foundry. It covers execution and signer replacement, including staged rotation within the UserOperation
size limit. [`test/AccountBootloader.t.sol`](test/AccountBootloader.t.sol) covers deployment with
a first payment, sponsorship, failed validation and failed execution. [Validation update tests](test/Validation4337.t.sol)
cover stale authority, mixed bundles and rollback. [Factory tests](test/GenericBootloader.t.sol) check
CREATE2 predictions, caller restrictions and generic credentials. [Native boot tests](test/frame/Bootloader.t.sol)
use the same creation bytes on two simulated chains and model the deposited code hash at creation.
[ERC-4337](test/Updates.t.sol) and [Frames](test/frame/Updates.t.sol) update tests cover atomic rotation,
nonce continuity and migration failure for proxies and delegated EOAs.
[ERC-1271 tests](test/ERC1271.t.sol) reuse a hybrid signature inline and in native claims, and
exercise the deployed helper on an EVM without Frames.

[`test/frame`](test/frame) models the Frame instructions, proof verification, approvals and delegated execution.
It separately checks the generated instruction helper and contract proof verifier. The model supplies the
transaction signing hash and uses Prague delegation for dispatch. It does not validate network transaction
encoding, actual `0xef0101` dispatch, live inclusion or live Frame gas budgets.

The standalone Geas verifier and reference signer come from
[`ethereum/lean-sphincs` at `99e1585`](https://github.com/ethereum/lean-sphincs/tree/99e1585a063599c699666c7aadd11cca65e14eed).
The pinned profile is `leanSPHINCS:160-v1`. Upstream labels it under audit and unsuitable for production.
Upstream specifies **130,687 signing requests per standard key** or **33,981,680 per automated key**.
Count requests across devices and transports, including repeats, failures and proofs of possession.
The verifier does not enforce these limits.

[`script/yul.py`](script/yul.py) checks the upstream Geas source hash and reproduces both shipped
bytecode files. It builds the [Frames proof verifier](yul/LeanSphincsProof.eas) from the same
verification logic with compact input and revert-on-failure semantics. Tests use that code to model
the proposed protocol verifier. The deployment script only needs the checked-in bytecode.

## Deployment

After checking the chain and using a test key, run the deployment script for the required profile.

```sh
forge script script/Deploy.s.sol --rpc-url "$RPC_URL" --broadcast --slow --private-key "$KEY"
```

[`Deploy.s.sol`](script/Deploy.s.sol) first deploys or reuses `EcdsaVerifier`, the upstream Geas verifier and
`LeanSphincsVerifier` through the shared [CREATE2 deployer](https://eips.ethereum.org/EIPS/eip-7997) with zero
salt. It checks all three addresses and code hashes, including on reruns. To deploy only these dependencies,
add `--sig "deployVerifiers()"` to the command above.

The full script deploys the Frame helper and factory, and deploys the wallet when the canonical
EntryPoint is present. The factory always pins the predicted wallet address. Verify the deterministic
deployer, EntryPoint, SenderCreator, implementation and adapter code on each chain. The script does
not authenticate every dependency. [`DeployFrames.s.sol`](script/DeployFrames.s.sol) deploys only the
helper and factory. Supply the adapters separately.

[`script/e2e.py`](script/e2e.py) uses throwaway account keys and a funded `PRIVATE_KEY`. Set `RPC_URL`,
`UNIVERSAL_ACCOUNT_FACTORY` and optionally `DEPLOYMENT_NONCE` (default `0`). The script reads the wallet
address from the factory. It prefunds the predicted account, deploys and pays in one hybrid UserOperation,
stages a rotation to leanSPHINCS alone, and sends a PQ-only payment. It submits directly to `handleOps`
by default and can try `BUNDLER_URL` first. It sends real transactions and stores test keys in
`script/.e2e.json` or `E2E_STATE`. Use a disposable environment.

## License

[MIT](LICENSE). The upstream leanSPHINCS submodule and its generated proof-verifier code are available under
the upstream MIT or Apache-2.0 licenses.
