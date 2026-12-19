# leanAccount

> [!IMPORTANT]
> **WARNING: REPO IS EXPERIMENTAL AND UNDER ACTIVE DEVELOPMENT. NOT SECURE. EXPECT BREAKING CHANGES.**

A wallet predicts one address from the initial credential and an index. With one leanSPHINCS
key, the owner chooses the initial account on each chain by signing one of three factory calls.

| Signed transport | Factory call | Initial account |
| --- | --- | --- |
| Frame transaction | `createNative` | Protocol default account |
| Frame transaction | `createProxyWithFrame` | `LeanAccountWith4337` behind an ERC-1967 proxy |
| ERC-4337 UserOperation | `create4337` | The same `LeanAccountWith4337` proxy |

[`Bootloader.sol`](src/Bootloader.sol) runs once. The native path models the
[single-PQ-key draft of the SCA-compatible default account](https://github.com/forshtat/EIPs/blob/3a7dea6a0c2aad8a1b3e80175ad31d4df3f33b9c/EIPS/EIP-0000.md#account-representation).
The protocol supplies the native account behavior. On either proxy path,
[`LeanAccountWith4337`](src/LeanAccountWith4337.sol) supports ERC-4337, Frames, ERC-1271,
rotation and portable migration. All three routes use the same [mock PACE keystore](#shared-pace-keystore).

```text
                  Initial credential + index
                              │
     ┌─────────────────────────────────────────────────┐
     │ 1. UniversalAccountFactory                      │
     │    Derive one address and accept a signed route │
     └────────────────────────┬────────────────────────┘
                              ▼
     ┌─────────────────────────────────────────────────┐
     │ 2. Bootloader · CREATE2 initcode only           │
     │    Install the chosen account at that address   │
     └───────────┬────────────────────────┬────────────┘
              Frames              Frames or ERC-4337
                 ▼                        ▼
     ┌──────────────────────┬──────────────────────────┐
     │ 3. Native default    │ 3. LeanAccountWith4337   │
     │    Protocol handler  │    ERC-1967 proxy        │
     │    Fixed key in mock │    Key rotation          │
     └───────────┬──────────┴─────────────┬────────────┘
                 ▼                        ▼
     ┌─────────────────────────────────────────────────┐
     │ 4. Portable Account Core (PACE) · sketch        │
     │    One external key record per account          │
     │    Shared key encoding and handoff rules        │
     └─────────────────────────────────────────────────┘
```

Layer 4 is shared infrastructure. The native account uses the PACE key record and the
protocol's set-delegate operation. Programmable wallets also implement `migrate` and `updateNonce`.

> [!IMPORTANT]
> **Hypothetical addition to the protocol.** For this sketch we assume the EVM exposes a read-only
> `isFrameTransaction()` flag, including in initcode. It returns true in a Frame transaction
> and false otherwise, with no storage access. [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141#introspection)
> does not define this flag. Its introspection instructions halt outside Frame transactions.
> A new opcode on Frames chains alone would leave the opcode undefined on older chains.
> The same creation code needs a safe way to obtain false there too.
> The [factory](src/UniversalAccountFactory.sol) currently returns false, so **only ERC-4337
> creation works with this build**. The [Frame deployment tests](test/frame/Bootloader.t.sol)
> supply the hypothetical flag and a test address for the unassigned native delegate.
> A deployed factory will not gain these features automatically when a chain activates Frames.

## Fresh accounts

### Address derivation

Call [`UniversalAccountFactory.getAddress`](src/UniversalAccountFactory.sol) with one `(verifier, key)`
and a wallet-selected index. Reproduce the [CREATE2](https://eips.ethereum.org/EIPS/eip-1014) calculation
with the same compiler, build settings and dependencies.

```solidity
bytes memory creation = abi.encodePacked(type(Bootloader).creationCode, abi.encode(initial));
address account = Create2.computeAddress(bytes32(deploymentNonce), keccak256(creation), address(factory));
```

All three routes use **identical creation bytes**. The factory and adapter addresses, key encoding
and index must match across chains. The factory pins the helper and one ERC-4337 implementation address.
The signed factory call selects the route. The choice never enters the constructor arguments
or factory storage. Only the Frame entry point can call the two Frame methods. Only SenderCreator
can call `create4337`, outside a Frame transaction. The first authorized deployment fixes the
choice of native account or proxy on that chain.

The ERC-4337 proxy starts with `LeanAccountWith4337`. The owner can keep it or select another
compatible wallet [in the first UserOperation](#choosing-another-wallet-on-first-use).
The choice of destination never enters the CREATE2 inputs.

**Before funding the address**, check the keystore, adapter code and public key on every intended chain.
`getAddress` checks verifier presence and a nonempty key. Also call `implementation4337.checkSigner(initial)`
on the programmable path. For native activation check the claim mapping and proof scheme on that chain.

**Address change.** The updated factory and Bootloader bytecode change prior predictions on all routes. Keep the
original factory and derivation for old addresses. An existing proxy cannot become a native default
account under [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851#setselfdelegate). It can use Frames
directly on compatible chains.

### First ERC-4337 UserOperation

**One signature covers deployment and the first action.** Alice can fund the predicted address
before deployment. The bundler pays the outer transaction up front. EntryPoint v0.9 deploys the
proxy during validation, then the proxy uses Alice's ETH to cover the required prefund. EntryPoint
pays the bundle beneficiary and credits unused prefund to Alice's deposit. A paymaster can cover
gas if the predicted address is empty.

```solidity
op.sender = factory.getAddress(initial, deploymentNonce);
op.initCode = abi.encodePacked(
    address(factory),
    abi.encodeCall(factory.create4337, (initial, deploymentNonce))
);
// Set nonce, callData, fees, gas limits and any paymaster data before signing.
bytes32 digest = entryPoint.getUserOpHash(op);
```

Sign the digest with the initial key. Set `op.signature` to `0x00 || rawSignature`. The digest
binds the factory call, sender, chain, EntryPoint and first action. Only the pinned EntryPoint's
[SenderCreator](https://eips.ethereum.org/EIPS/eip-4337#factory-contracts) can call `create4337`.
The newly created account verifies the signature in `validateUserOp`. There is no separate
deployment authorization or deadline.

The [tests](test/AccountBootloader.t.sol) use the pinned EntryPoint. Failed validation rolls back
creation in that bundle. Failed application execution can leave the account deployed with its nonce
consumed. Check the operation result and actual account state before retrying. Later operations
use empty `initCode`.

**Public mempool limits.** One leanSPHINCS deployment with a payment measures **7,840 bytes**
as `abi.encode(op)`. The sponsored counter call in the tests measures **7,936 bytes**.
Both fit the [ERC-7562 size limit](https://eips.ethereum.org/EIPS/eip-7562#limitations) of 8,192
bytes with a verification gas limit of 499,999. Different call data or sponsorship may exceed
the limit. These measurements come from local `handleOps` tests.

**Assumed keystore exception.** We assume ERC-7562 lets a deployment UserOperation read and
initialize the sender's own [PACE keystore record](#shared-pace-keystore) without a factory
stake. The factory therefore stays unstaked. Today's [ERC-7562 storage rules](https://eips.ethereum.org/EIPS/eip-7562#storage-rules)
require a staked factory for this access during deployment (STO-022) and already permit an
existing account to access its associated slots (STO-021). Tests submit directly to EntryPoint.
Public bundler acceptance remains unverified, including for sponsored EIP-7702 setup.

### Choosing another wallet on first use

The factory pins the implementation that authenticates the first UserOperation. Letting a
caller choose this validator would let untrusted code approve its own installation. The owner
chooses the **destination** by signing a [validation update](#validation-updates-on-erc-4337).
This keeps the same factory, predicted account address and signer.

1. Use the same `create4337` call in `initCode`. Leave `callData` empty to install only,
   or encode a call the destination accepts from this EntryPoint.
2. Set `update = abi.encodePacked(address(destination))`. The proxy has no code yet, so call
   `validationUpdateHash(op.sender, 0, initial, entryPoint.getUserOpHash(op), update)` on
   the factory's pinned `LeanAccountWith4337` implementation. Sign that digest once and use
   the `BL01` signature encoding below.
3. During validation, the proxy verifies the signature and switches to the destination.
   The destination handles the first action. If that action reverts, the migration can persist.

The destination must accept the [shared signer layout](#wallets-and-portability) and work
immediately without setup. Executing a first action also requires `supportsExecution4337`.
The [first-use test](test/Validation4337.t.sol) installs an independent
[payment wallet](test/utils/PaymentWallet.sol), calls its own `pay` method and verifies
that a substituted destination invalidates the signature.

### First Frame transaction

The wallet signs the chosen factory method in the `DEFAULT` deployment frame. Both routes use
the same proof for deployment and verification.

| Frame | Protocol default | Programmable proxy |
| --- | --- | --- |
| `PROOF` | Transaction proof | Transaction proof |
| `DEFAULT` | `factory.createNative(initial, index)` | `factory.createProxyWithFrame(initial, index)` |
| `VERIFY` | Predicted sender, empty data | Predicted sender, `verifyFrame()` |
| `SENDER` | First action | First action |

The constructor checks the predicted sender and `HASCLAIM` for the initial key. It reads the
current frame index with `TXPARAM(0x0a)` and the signed factory selector with
[`FRAMEDATALOAD`](https://eips.ethereum.org/EIPS/eip-8141#framedataload-instruction-0xb1).
This works inside CREATE2. It still needs the hypothetical `isFrameTransaction()` check before
any Frame instruction can run. Unknown selectors and failed deployments revert.

- **Protocol default.** The new account registers the proved leanSPHINCS key in the keystore,
  checks the returned verifier and key, calls `SETSELFDELEGATE(MIMIC_SCA_DELEGATE)` through
  the helper and returns empty data. Failed installation rolls back the registration.
  [Creation-time delegation](https://eips.ethereum.org/EIPS/eip-7851#setselfdelegate) must deposit
  exactly `0xef0101 || MIMIC_SCA_DELEGATE`.
- **Programmable proxy.** The constructor runs the same initializer as the UserOperation route.
  The pinned implementation and compatible EVM verifier must be deployed. The proxy can use
  ERC-1271, receiver hooks and both transports. No UserOperation or bundler is involved in this
  Frame deployment.

Both examples model the [40-byte leanSPHINCS proposal](https://github.com/ethereum/EIPs/pull/12932)
and the hypothetical context flag. Frame validation and public propagation still need client testing.

### Shared PACE keystore

**This is a minimal mock.** The native account and the programmable wallet share one
[`IPACEKeystore`](src/interfaces/IPACEKeystore.sol) record per address on each chain.
The [native draft](https://github.com/forshtat/EIPs/blob/3a7dea6a0c2aad8a1b3e80175ad31d4df3f33b9c/EIPS/EIP-0000.md#keystore)
leaves the ABI, storage layout and addresses open. The [linked keystore proposal](https://github.com/oxshaman/lean-account/blob/57cda4b748e8bf49be2950497c0222f65b1f048d/ERC.md#rows)
uses key IDs and authenticators. Here we retain the full key so an empty native `VERIFY` can
identify the required proof. The mock omits discovery, composite policies and recovery.

[`MockPACEKeystore`](src/mocks/MockPACEKeystore.sol) stores the protocol verifier, message
length, public key, ERC-7913 adapter and original adapter input length. The four words start at
`keccak256(abi.encode(account, uint256(0)))`. The native model reads the proof fields. The
programmable account reconstructs `signer()` by removing any left padding and checks the
enrolled proof mapping during Frame validation. It keeps only the activation flag and update
nonce from PACE in its own storage.

| Credential | Frames verifier | Shared public key | ERC-7913 adapter input |
| --- | --- | --- | --- |
| leanSPHINCS | `0x81a3` | 20-byte seed followed by 20-byte root | Same 40 bytes |
| ECDSA (programmable only) | `0x81a1` | Address left-padded to 32 bytes | Original 20 bytes |

The caller can write only its own row. During creation it can register once. For a live wallet
the mock checks `isKeyUpdateAuthorized()`, a transient permission held only during a checked
wallet write. This keeps a direct call from a batch from bypassing the wallet's rotation checks.

**Rotation and handoff.** The native key is fixed in this mock. The draft leaves rotation to
the eventual keystore. To switch to the programmable wallet, authorize set-delegate and
self-call `initialize(initial)` in one atomic Frame batch. The wallet verifies the transaction
claim and adopts the exact existing row without rewriting it. A prior registration alone cannot
activate a delegated wallet. After activation either transport can rotate the signer. Each
chain maintains its own state.

**Assumed mempool rules.** For both Frames and ERC-4337 we treat the sender's own record in
the designated PACE keystore like sender storage. For Frames this would extend the
[EIP-8141 validation rules](https://eips.ethereum.org/EIPS/eip-8141#validation-trace-rules)
to allow reads during validation and initial registration in the first deployment frame.
The exception excludes other accounts' records and unrelated external storage. All other
relay limits, including UserOperation size, still apply.

For [native ERC-1271](https://github.com/forshtat/EIPs/blob/3a7dea6a0c2aad8a1b3e80175ad31d4df3f33b9c/EIPS/EIP-0000.md#native-handler),
the draft requires a message proof in the submitting Frame transaction. Inline verification is
specific to `eth_call`. The [programmable wallet's two modes](#erc-1271-message-signatures)
use a different signing domain. This repository models native activation, approval and handoff.

The [default profile](src/libraries/DefaultVerifiers.sol) uses `leanSphincsSigner(pkSeed, pkRoot)`.
It checks the pinned EVM code and key encoding. The 40-byte scheme differs from the earlier
36-byte scheme. The same seed derives a different public key. Chains keep independent keys and
nonces. Keep the original credentials available for first use on other chains.

### ERC-6492

**Counterfactual ERC-6492 deployment is unsupported in this sketch.** The native draft permits
permissionless creation for a fixed destination. Here, the same address can become either account
type. The factory requires the owner's signed choice so a third party cannot force that decision.
Only SenderCreator can call `create4337`, and the pinned EntryPoint v0.9 rejects `handleOps`
calls from contracts. A checker cannot activate a new address from an application signature.
The [test checker](test/ERC6492.t.sol)
verifies the same message after the owner activates the account with a signed UserOperation.
Applications can then use ERC-1271 directly.

## Wallets and portability

[`LeanAccountWith4337`](src/LeanAccountWith4337.sol) inherits Frames validation, message signatures,
delegated EOA setup and migration from [`LeanAccountBase`](src/LeanAccountBase.sol). Both transports
read the same signer. When compatible Frames instructions and verifiers become available, the proxy
can use either path with no upgrade.

[`IPortableAccountCore`](src/interfaces/IPortableAccountCore.sol) defines `migrate(implementation, initData)`,
`signer()` and `updateNonce()`. This version supports one signer. Losing it blocks rotation and migration.
Wallets that keep keys in account-local storage need a separate transition to the shared keystore.

[`PortableAccountCore`](src/PortableAccountCore.sol) implements the common migration procedure.

1. The current signer authorizes a
   [validation update](#validation-updates-on-erc-4337), an explicit execution-time `migrate` call,
   or a `SENDER` self-call for Frames.
2. The destination implementation must accept the current signer through
   [`IPortableImplementation.checkSigner`](src/interfaces/IPortableImplementation.sol)
   and return [`PACE_ID`](src/libraries/AccountKey.sol), which binds the wallet storage namespace
   and the shared keystore address. The supplied implementation checks this only when called directly.
3. If supplied, `initData` runs by delegatecall into the new code **before** switching. It sees the account's
   storage and the caller of `migrate` (the account for a self-call, the EntryPoint
   for a direct migration UserOperation).
   A revert or change to the signer or update nonce during setup rolls back migration. Wallets should
   reserve separate storage namespaces for their settings and protect setup functions against later calls.
4. A proxy updates its ERC-1967 implementation slot. A delegated EOA requests `SETSELFDELEGATE`. Its new code
   takes effect at the end of the top-level frame under [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851).

The check catches mismatched storage identifiers and rejected keys. It cannot establish that an arbitrary
verifier implements ERC-7913 correctly or that a third-party wallet will honor future migrations. **Choosing the destination grants it full control.**
Verify the actual code and supported transports on that chain before signing. Installing a Frames-only
destination on a chain without compatible Frames can strand the account. The factory retains no upgrade
authority and the wallet exposes no separate UUPS upgrade function.

Each adapter maps its key to a claim via [`IFrameVerifier.frameClaim`](src/interfaces/IFrameVerifier.sol).
The programmable wallet also requires [`IVerifier.isKey` and `verify`](src/interfaces/IVerifier.sol).
Use trusted adapters. These checks cannot establish that the adapter authenticates the same key
through both transports or that a native verifier is active on a particular chain.

### ERC-1271 message signatures

The programmable wallet supports [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) through `LeanAccountBase`.
This is optional for other portable wallets. Sign `account.messageHash(hash)` with the current key.
The app calls `account.isValidSignature(hash, signature)` with the **original** application hash.

| Mode | `signature` | How the account verifies it |
| --- | --- | --- |
| Inline (default) | Raw signature | Calls the ERC-7913 verifier. Works in an ordinary `eth_call` without Frames or an EntryPoint. |
| Frames | Exactly `0x01` | Checks a native claim over the same wrapped digest in this transaction. |

For example, a filler can verify an order inline offchain, then submit the same signature in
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

Rotating a key stops its old proof from counting. Reinstating a key can make an old signature
valid again. Applications must enforce replay protection and cancellation rules.

### Atomic rotation and migration

`migrate` preserves the active signer. To change the signer and implementation together, authorize
the complete operation with the current key and prove possession of the new one. The wallet checks
the destination against the new signer. Failure at any step reverts both changes.

| Path | Call |
| --- | --- |
| Frames | `setSignerAndMigrate(next, implementation, initData)` in a `SENDER` self-call with both claims |
| ERC-4337 validation | [Signed rotation and migration](#validation-updates-on-erc-4337) with optional independent application |
| ERC-4337 execution | `setSignerAndMigrate4337(next, proof, implementation, initData)` directly as UserOperation `callData` |

`updateNonce` starts at zero. Each rotation and each migration increments it once, so a combined update
increments it twice. It is independent of the EntryPoint and transaction nonces. This release has no
cross-chain history replay.

## Existing EOAs skip the factory

Under the [native account proposal](https://github.com/forshtat/EIPs/blob/3a7dea6a0c2aad8a1b3e80175ad31d4df3f33b9c/EIPS/EIP-0000.md#keystore),
Bob proves his original ECDSA key and his new PQ key. After approval, an atomic pair of `SENDER`
frames registers the new key and sets the native delegate. This disables the original authority
on that chain. This proposal still needs a keystore rule for the incoming proof. The mock covers
registration during creation and the programmable wallet's setup flows. Carter can choose the
programmable wallet directly.

Under the [Frames default-code migration proposal](https://eips.ethereum.org/EIPS/eip-8141#example-1c-moving-an-account-without-code-to-a-wallet),
an EOA with no code supplies claims for its original ECDSA key and the incoming signer. Default code
approves the operation. An atomic pair of `SENDER` frames installs the ECDSA-disabled delegation to the
chosen wallet and self-calls `initialize(initial)`. Initialization checks the incoming claim, so failure
must also roll back installation. The legacy EOA key authorizes the transition. [EIP-8151](https://eips.ethereum.org/EIPS/eip-8151) separately addresses
application-level `ecRecover` signatures.

Once delegated to `LeanAccountWith4337` via `0xef0101`, Carter uses empty `initCode` for normal operations.
The pinned EntryPoint's `0x7702` marker recognizes `0xef0100` only. With empty `initCode` the UserOperation hash
does not bind the delegate. Verify the current designation before signing. Native `0xef0101` dispatch and
bundler support remain untested.

### Carter · sponsored setup before Frames

An [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegation and initialization can be sponsored
even when the EOA holds zero ETH. The [test paymaster](test/SponsoredSetup.t.sol) covers setup and
a first action in the same 8,064-byte UserOperation. This flow uses the EOA’s ECDSA authorization and
one PQ signature from the incoming signer.

1. The original EOA signs the delegation to `LeanAccountWith4337` and separately signs
   `implementation.sponsoredSetupHash(eoa, initial)`. The EIP-712 domain remains `LeanAccount` version `1`
   with the chain ID and EOA as `verifyingContract`. The message binds the implementation and initial signer.
2. Set `initCode` to the 20-byte `bytes20(hex"7702")` marker followed by the ABI call to
   `initializeSponsored4337(initial, setupSignature)`. Include the paymaster. Leave `callData` empty for setup alone.
   The incoming signer signs the UserOperation hash, which substitutes the delegate for the marker.
3. Submit the operation with [`eip7702Auth`](https://eips.ethereum.org/EIPS/eip-4337#support-for-eip-7702-authorizations).
   Only the EntryPoint's `SenderCreator` may invoke the sponsored initializer on the delegated EOA.
   A self-funded EOA can still use a self-call to `initialize4337(initial)`.

**EIP-7702 alone leaves legacy ECDSA authority active.** On chains with EIP-7851, Carter can use a direct
`migrate(address(implementation), "")` as the first action to request retirement while retaining the same
wallet. This route needs no Frames. If execution fails, setup can persist with legacy delegation intact.
Check the UserOperation result, the actual `0xef0101` designation and `signer()` before treating retirement
as complete. See [the sponsored setup tests](test/SponsoredSetup.t.sol).

## Signing and rotation

The programmable wallet inherits `setSigner` and `setSignerAndMigrate` from
[`LeanAccountBase`](src/LeanAccountBase.sol). Frames uses native claims. The ERC-4337 path uses
inline proofs. Both write the same shared key, emit signer events and advance the same update nonce.

### ERC-4337

For application calls, set UserOperation `callData` to
[`execute(bytes32,bytes)`](https://eips.ethereum.org/EIPS/eip-7821) on `LeanAccountWith4337`.
Only its EntryPoint can execute a batch. Use `bytes32(bytes1(0x01))` for the atomic batch mode
and `abi.encode(calls)` for an array of `(address target, uint256 value, bytes callData)` tuples.
Use a one-element array for a single call. A zero target calls the account itself.
Check `supportsExecutionMode(mode)` before signing. The wallet does not support `opData`.

For ordinary operations, use `0x00 || rawSignature` over the EntryPoint's `userOpHash`. ECDSA
uses `r || s || v` over the digest. leanSPHINCS signs `digest || bytes8(0)`. The signature field
occupies 6,773 bytes for leanSPHINCS, including the mode byte. Use representative signature data
for gas estimation. All-zero placeholders can underestimate gas for both calldata and verification.

To rotate, the proposed key signs `account.setSignerHash(next)`. This EIP-712 digest binds the
account, chain and proposed signer. Put the raw proof in a self-call to `setSigner4337(next, proof)`
or a validation update. The current signer authorizes the operation containing this proof.
PQ-to-PQ rotation still carries two inline proofs and exceeds the public mempool size limit.

### Validation updates on ERC-4337

[`LeanAccountWith4337`](src/LeanAccountWith4337.sol) can commit a rotation, migration or both during
UserOperation validation. If the subsequent application call fails, the update persists as long as the
outer transaction succeeds.

For a mandatory update, `op.signature` starts with the four ASCII bytes `BL01`, then the four-byte big-endian
update length, the update bytes and the current key’s raw signature.

| Mandatory change | Update bytes |
| --- | --- |
| Migrate | `bytes20(target)` |
| Rotate | `bytes.concat(bytes20(0), abi.encode(next, proof))` |
| Rotate and migrate | `bytes.concat(bytes20(target), abi.encode(next, proof))` |

The source implementation's `validationUpdateHash` uses EIP-712 domain `LeanAccount`, version `1`,
the chain ID and the account address. The type is
`ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)`.
Use `BL01` for `version`, `keccak256(abi.encode(sourceImplementation, updateNonce, currentSigner))`
for `state` and the full update bytes for `execution`. The EntryPoint's `userOpHash` covers the application
and remains the receipt identifier. It excludes `op.signature`. Paymasters that restrict updates must
also inspect and bind the update bytes.

A migration checks the destination against the resulting signer. With empty `callData`, any compatible
portable destination can be installed, including a Frames-only wallet. A follow-up application requires
the destination to accept the EntryPoint and selector via
[`supportsExecution4337`](src/interfaces/IExecution4337.sol). For `LeanAccountWith4337`, use the
[ERC-7821 batch](#erc-4337) above. A transient flag blocks later validation updates for the same account once
a call is pending in the bundle. This prevents a second update from redirecting the first call.
Third-party wallets accepting the handoff must work immediately with the shared signer and reject
later validation updates while the account's transient slot `keccak256("leanaccount.storage.PendingExecution")`
is set. The selector check alone cannot guarantee either property.

Validation updates never run arbitrary `initData`. For custom setup that must succeed together with
migration, sign the ordinary `userOpHash` with `migrate(target, initData)` as `callData`. That explicit
execution-time route keeps the old implementation on setup failure. Delegated EOAs also use the
execution-time migration route because `SETSELFDELEGATE` takes effect at the end of the outer transaction.

### Frames

Both Frames paths model [EIP-8141 PR #12932](https://github.com/ethereum/EIPs/pull/12932)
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

To rotate on the programmable wallet, supply claims from the current and new signer and call
`setSigner(next)` in a `SENDER` frame targeting the account itself.

For a mandatory update, place `setSigner`, `migrate` or `setSignerAndMigrate` in its own `SENDER` frame.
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

[`test/LeanAccount.t.sol`](test/LeanAccount.t.sol) exercises ERC-4337 against EntryPoint v0.9.
[Deployment tests](test/AccountBootloader.t.sol) check self-funding, sponsorship, failed validation
and reverted execution. [Storage tests](test/frame/AccountKey.t.sol) cover key encoding, rotation
and the activation of an existing row. [Frame deployment tests](test/frame/Bootloader.t.sol)
check the same address and key across all three routes, model the deposited delegation indicator
and exercise an empty native `VERIFY` and first payment with the registered key. The handoff test
models a move to the programmable wallet, rotates through Frames and then pays through ERC-4337.
[ERC-1271 tests](test/ERC1271.t.sol) reuse a PQ signature inline and as a native claim.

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

The full script deploys the mock PACE keystore, Frame helper and factory, and deploys the wallet
when the canonical EntryPoint is present. It checks the mock's pinned address and runtime code hash.
The factory always pins the predicted wallet address. Verify the deterministic
deployer, EntryPoint, SenderCreator, implementation and adapter code on each chain. The script does
not authenticate every dependency. [`DeployFrames.s.sol`](script/DeployFrames.s.sol) deploys the
same mock, helper and factory. Supply the adapters separately.
The factory currently implements only the non-Frames case of the assumed transaction flag.

[`script/e2e.py`](script/e2e.py) uses throwaway account keys and a funded `PRIVATE_KEY`. Set `RPC_URL`,
`UNIVERSAL_ACCOUNT_FACTORY` and optionally `DEPLOYMENT_NONCE` (default `0`). It prefunds the
predicted account, deploys and pays in one UserOperation, rotates to a fresh leanSPHINCS key and
sends a payment with it. It submits directly to `handleOps` by default and can try a compatible
private `BUNDLER_URL` first. It sends real transactions and stores test keys in `script/.e2e.json`
or `E2E_STATE`. Use a disposable environment. Keep old key files separate.

For an undeployed address, set `FIRST_WALLET` to a trusted, already deployed portable implementation
to try the signed installation. The script checks signer compatibility before funding, installs the
wallet in the first UserOperation, verifies the ERC-1967 implementation slot and stops. It skips
the payment and rotation demo because other wallets may have different execution interfaces.
Review the destination code before signing. It will control the account.

## License

[MIT](LICENSE). The upstream leanSPHINCS submodule and its generated proof-verifier code are available under
the upstream MIT or Apache-2.0 licenses.
