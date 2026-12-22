# leanAccount

> [!IMPORTANT]
> **WARNING: REPO IS EXPERIMENTAL AND UNDER ACTIVE DEVELOPMENT. NOT SECURE. EXPECT BREAKING CHANGES.**

A wallet can use **the same address** for the protocol default account on one chain and a programmable
account on another. The initial credential and index determine the address. The owner signs the
choice of account separately on each chain.

This branch builds on [PR #24](https://github.com/kassandraoftroy/lean-account/pull/24) to explore
[ethereum/EIPs#12993](https://github.com/ethereum/EIPs/pull/12993). Our `createNative` route delegates
to the proposed [Solidity system contract](https://github.com/ethereum/EIPs/blob/43de195169861a40fde56fa9bed45bf132610dca/EIPS/eip-0000.md#default-account-contract).
Only a hard fork can change its code. Both routes use a [shared PACE keystore](#shared-pace-keystore).
The [EIP-8141 draft](https://eips.ethereum.org/EIPS/eip-8141#account-key) targeted by #24 stores the key
directly at the account address.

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
     │ 3. createNative      │ 3. createProxy           │
     │    DefaultAccount    │    LeanAccount           │
     │    System contract   │    ERC-1967 proxy        │
     └───────────┬──────────┴─────────────┬────────────┘
                 ▼                        ▼
     ┌─────────────────────────────────────────────────┐
     │ 4. Portable Account Core · shared keystore      │
     │    One signer row per account on each chain     │
     └─────────────────────────────────────────────────┘
```

[Bootloader](src/Bootloader.sol) runs once. Both accounts can rotate their key. The default account
uses Frames and can delegate to a wallet. [LeanAccount](src/LeanAccount.sol) supports both Frames
and ERC-4337 and implements a [migration interface](#wallets-and-portability) for programmable wallets.

> [!IMPORTANT]
> **Hypothetical addition to the protocol.** For this sketch we assume the EVM exposes a read-only
> `isFrameTransaction()` flag, including in initcode. It returns true in a Frame transaction
> and false otherwise, with no storage access. [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141#introspection)
> does not define this flag. Its introspection instructions halt outside Frame transactions.
> A new opcode on Frames chains alone would leave the opcode undefined on older chains.
> The same creation code needs a safe way to obtain false there too.
> In the [factory](src/UniversalAccountFactory.sol), the flag returns false and `nativeDelegate()`
> returns zero pending a protocol address assignment. **Only ERC-4337 creation works with this build.**
> The [Frame deployment tests](test/frame/Bootloader.t.sol) supply the flag and a test delegate.
> Activating Frames on a chain will not change a deployed factory's behavior.

## Fresh accounts

### Address derivation

Call [`UniversalAccountFactory.getAddress`](src/UniversalAccountFactory.sol) with one `(verifier, key)`
and a wallet-selected index. Here `verifier` is the ERC-7913 adapter address. Reproduce the
[CREATE2](https://eips.ethereum.org/EIPS/eip-1014) calculation with the same compiler, build
settings and dependencies.

```solidity
bytes memory creation = abi.encodePacked(type(Bootloader).creationCode, abi.encode(initial));
address account = Create2.computeAddress(bytes32(deploymentNonce), keccak256(creation), address(factory));
```

Both methods use **identical creation bytes**. The factory, keystore and adapter addresses, key encoding
and index must match across chains. The factory pins the helper and the initial proxy implementation.
The signed selector stays out of the constructor arguments and factory storage.

The [default account draft](https://github.com/ethereum/EIPs/blob/43de195169861a40fde56fa9bed45bf132610dca/EIPS/eip-0000.md#address-derivation)
allows any initcode to install the system contract as delegate. Its canonical recipe uses the EIP-7997
factory with `ACCOUNT_INITCODE || key_data`. Our universal factory and Bootloader derive a different
address that both routes share.

- `createNative(initial, index)` accepts only a deployment frame from the Frame entry point.
- `createProxy(initial, index)` accepts the same caller in Frames and the pinned EntryPoint's
  SenderCreator outside Frames. The proxy starts with `LeanAccount`. The owner can keep it or
  [select a compatible wallet in the first UserOperation](#choosing-another-wallet-on-first-use).

**Before funding the address**, check the keystore, adapter code and public key on every intended chain.
`getAddress` checks verifier presence and a nonempty key. On the programmable path also call
`checkSigner(initial)` on the implementation at `factory.implementation()`. For native activation,
check the claim mapping and proof scheme on that chain.

**Address change.** The new mock keystore bytecode changes its CREATE2 address and the
account addresses predicted on every route, including earlier builds of this branch.
Keep the original factory, adapters and derivation for old addresses. An existing proxy
cannot become a default account under [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851#setselfdelegate).
It can use Frames directly on compatible chains.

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
    abi.encodeCall(factory.createProxy, (initial, deploymentNonce))
);
// Set nonce, callData, fees, gas limits and any paymaster data before signing.
bytes32 digest = entryPoint.getUserOpHash(op);
```

Sign the digest with the initial key. Set `op.signature` to `0x00 || rawSignature`. The digest
binds the factory call, sender, chain, EntryPoint and first action. Outside Frames, only the pinned EntryPoint's
[SenderCreator](https://eips.ethereum.org/EIPS/eip-4337#factory-contracts) can call `createProxy`.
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

**Assumed ERC-7562 exception.** We assume the sender's own rows in the designated keystore
count as sender storage, including writes during deployment. This lets the sketch use an unstaked
factory. The current [ERC-7562 storage rules](https://eips.ethereum.org/EIPS/eip-7562#storage-rules)
do not grant this exception. The tests submit directly to EntryPoint. Public bundler acceptance
remains unverified, including for sponsored EIP-7702 setup.

### Choosing another wallet on first use

The factory pins the implementation that authenticates the first UserOperation. Letting a
caller choose this validator would let untrusted code approve its own installation. The owner
chooses the **destination** by signing a [validation update](#validation-updates-on-erc-4337).
This keeps the same factory, predicted account address and signer.

1. Use the same `createProxy` call in `initCode`. Leave `callData` empty to install only,
   or encode a call the destination accepts from this EntryPoint.
2. Set `update = abi.encodePacked(address(destination))`. The proxy has no code yet, so call
   `validationUpdateHash(op.sender, 0, initial, entryPoint.getUserOpHash(op), update)` on
   the factory's pinned `LeanAccount` implementation. Sign that digest once and use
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
| `DEFAULT` | `factory.createNative(initial, index)` | `factory.createProxy(initial, index)` |
| `VERIFY` | Predicted sender, [`key_data`](#shared-pace-keystore) | Predicted sender, `verifyFrame()` |
| `SENDER` | First action | First action |

The constructor checks the predicted sender and `HASCLAIM` for the initial key. It reads the
current frame index with `TXPARAM(0x0a)` and the signed factory selector with
[`FRAMEDATALOAD`](https://eips.ethereum.org/EIPS/eip-8141#framedataload-instruction-0xb1).
This works inside CREATE2. It still needs the hypothetical `isFrameTransaction()` check before
any Frame instruction can run. Unknown selectors and failed deployments revert.

- **Protocol default.** The account under construction registers its own signer in the keystore,
  calls `SETSELFDELEGATE(DEFAULT_PQ_ACCOUNT_DELEGATE)` through the helper and returns empty data.
  [Creation-time delegation](https://eips.ethereum.org/EIPS/eip-7851#setselfdelegate) must deposit
  exactly `0xef0101 || DEFAULT_PQ_ACCOUNT_DELEGATE`. Failed installation rolls back registration.
  During `VERIFY`, [DefaultAccount.sol](https://github.com/ethereum/EIPs/blob/43de195169861a40fde56fa9bed45bf132610dca/assets/eip-0000/DefaultAccount.sol)
  checks the supplied key data against the keystore row and transaction proof using its own Frame
  helper. The system contract also implements ERC-165, ERC-1271 and token receiver hooks.
- **Programmable proxy.** The constructor runs the same initializer as the UserOperation route.
  The pinned implementation and compatible EVM verifier must be deployed. This Frame deployment
  needs no UserOperation or bundler.

Both examples use [EIP-8141's 40-byte leanSPHINCS format](#frames) and assume the hypothetical
context flag. Frame validation and public propagation still need client testing.

**Public propagation.** Assume private or local inclusion for both Frames routes.
[EIP-8141's current mempool rules](https://eips.ethereum.org/EIPS/eip-8141#mempool) exclude deployment
before approval and restrict calls in `VERIFY` to static calls to certain precompiles. The default
account draft proposes exceptions for [the sender's keystore rows](https://github.com/ethereum/EIPs/blob/43de195169861a40fde56fa9bed45bf132610dca/EIPS/eip-0000.md#keystore).
Even after deployment, the rules still need to cover the system contract's calls to the keystore
and Frame helper. The proxy also uses `DELEGATECALL`.

### Shared PACE keystore

The [mock keystore](src/mocks/MockPACEKeystore.sol) supports **one row with one key** per account
on each chain. The [default account draft](https://github.com/ethereum/EIPs/blob/43de195169861a40fde56fa9bed45bf132610dca/EIPS/eip-0000.md#key-data)
allows several rows with `config == 0`. Any one of those rows can authorize a transaction.
Every key within the chosen row must sign.

The ERC-7913 adapter address serves as the mock authenticator. The verifier inside the entry is
the Frames proof verifier. The packed encoding uses one-byte lengths for the key (`k`) and message (`m`).

```text
entry    = verifier (20 bytes) || k || m || key (k bytes)
key_data = authenticator (20 bytes) || entry
id       = keccak256(entry)
row      = (id, config = 0, authenticator)
```

| Credential | Frames verifier | `k` | `m` | Claim key | ERC-7913 adapter input |
| --- | --- | --- | --- | --- | --- |
| leanSPHINCS | `0x81a3` | 40 | 40 | 20-byte seed followed by 20-byte root | Same 40 bytes |
| ECDSA | `0x81a1` | 32 | 32 | Address left-padded to 32 bytes | Original 20 bytes |

The account registers its row through [`setSigners`](src/interfaces/IPACEKeystore.sol).
Both implementations call `keystore.signer(account, id)` and require zero config and the expected
authenticator. This lookup reads only the requested row. The proof must match the verifier, key
and message width.

**Keep the public key data.** The ID alone cannot reconstruct `key_data` for the default account's
`VERIFY`. The default account has no local copy. [LeanAccount](src/LeanAccount.sol) caches the verifier and
key at [`KEY_SLOT`](src/libraries/AccountKey.sol) in the EIP-8141 layout. It keeps the adapter,
original key length, message width and update nonce at `PACE_STORAGE`. This lets UserOperations
and inline ERC-1271 signatures omit the public key. The keystore remains authoritative.
Wallets can derive the ID from a known key and check the row through `signer(account, id)`, as the
[example client](script/e2e.py) does. The mock also exposes `rowCount` for wallet initialization.

**Write authorization.** Only the account can replace its own row. During construction the mock
allows initial registration. For a live programmable wallet, it checks `isKeyUpdateAuthorized()`
so a direct call from a batch cannot bypass signer rotation. This guard is specific to the mock.

**Default account rotation.** Prove the current and new keys. Supply the current `key_data` to `VERIFY`,
then send a `SENDER` frame to the account itself with `REGISTER_SELECTOR || new_key_data`.
The four-byte selector is derived from `register(bytes)`. The remaining bytes are packed.
Use this route for proof of possession. The draft also allows a default account to call
`setSigners` directly, which can install a key the owner cannot use.

**Moving from the default account to LeanAccount.** This wallet can adopt exactly one existing
row with a single supported key. After approval, send two `SENDER` frames to the
account itself in an [atomic batch](https://github.com/ethereum/EIPs/blob/43de195169861a40fde56fa9bed45bf132610dca/EIPS/eip-0000.md#migrating-from-default-account-to-a-programmable-account).
The first sets `ATOMIC_BATCH_FLAG` and carries the four-byte `setDelegate(address)` selector
followed by the 20-byte LeanAccount address. The second runs the new code and calls
`initialize(initial)` with the current signer. Initialization verifies the proof, adopts the
existing row without rewriting it and activates the wallet at the same address. A failure
rolls back the delegation. No proxy is created.

The [default profile](src/libraries/DefaultVerifiers.sol) uses `leanSphincsSigner(pkSeed, pkRoot)`.
It checks the pinned EVM code and key encoding. The 40-byte scheme differs from the earlier
36-byte scheme. The same seed derives a different public key. Chains keep independent keys and
nonces. Keep the original credentials available for first use on other chains.

### ERC-6492

**Counterfactual ERC-6492 deployment is unsupported in this sketch.** The factory requires the
owner's signed choice so a third party cannot force the account type. Outside Frames only
SenderCreator can call `createProxy`, and the pinned EntryPoint v0.9 rejects `handleOps` calls
from contracts. A checker cannot activate a new address from an application signature.
The [test checker](test/ERC6492.t.sol) verifies the same message after the owner activates the
proxy with a signed UserOperation. Applications can then use ERC-1271 directly.

## Wallets and portability

[`LeanAccount`](src/LeanAccount.sol) inherits Frames validation, message signatures,
delegated EOA setup and migration from [`LeanAccountBase`](src/LeanAccountBase.sol). Both transports
read the same signer. When compatible Frames instructions and verifiers become available, the proxy
can use either path with no upgrade.

[`IPortableAccountCore`](src/interfaces/IPortableAccountCore.sol) defines `migrate(implementation, initData)`
and `updateNonce()`. This version supports one signer. Losing it blocks rotation and migration.
The default account shares the keystore and uses the system contract's set-delegate operation to switch wallets.

[`PortableAccountCore`](src/PortableAccountCore.sol) implements the common migration procedure.

1. The current signer authorizes a
   [validation update](#validation-updates-on-erc-4337), an explicit execution-time `migrate` call,
   or a `SENDER` self-call for Frames.
2. The source wallet checks its own migration policy. The destination must accept the current signer through
   [`IPortableImplementation.checkSigner`](src/interfaces/IPortableImplementation.sol)
   and return [`PACE_ID`](src/libraries/AccountKey.sol), which binds the wallet layout and keystore.
   The supplied implementation performs this check only when called directly.
3. If supplied, `initData` runs by delegatecall into the new code **before** switching. It sees the account's
   storage and the caller of `migrate` (the account for a self-call, the EntryPoint
   for a direct migration UserOperation).
   A revert or change to the signer or update nonce during setup rolls back migration. Wallets should
   reserve separate storage namespaces for their settings and protect setup functions against later calls.
4. A proxy updates its ERC-1967 implementation slot. A delegated account requests `SETSELFDELEGATE`. Its new code
   takes effect at the end of the top-level frame under [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851).

The check catches mismatched storage identifiers and rejected keys. It cannot establish that an arbitrary
verifier implements ERC-7913 correctly or that a third-party wallet will honor future migrations. **Choosing the destination grants it full control.**
Verify the actual code and supported transports on that chain before signing. Installing a Frames-only
destination on a chain without compatible Frames can strand the account. The factory retains no upgrade
authority and the wallet exposes no separate UUPS upgrade function.

**Outstanding commitments.** Two wallets can accept the same key yet enforce different rights
over the account's assets. As discussed in [issue #4](https://github.com/kassandraoftroy/lean-account/issues/4#issuecomment-7919688745),
a programmable wallet can override `_checkMigration(address)` to reject a destination while a
commitment is open. [The example](test/MigrationPolicy.t.sol) restricts migration to a trusted
successor and keeps independent key rotation available. The base wallet has no payment-rights
policy. Any future route back to the default account would need the same check in the source wallet.

On both deployment routes the adapter must accept the key via [`isKey`](src/interfaces/IVerifier.sol)
and map it to a claim via [`IFrameVerifier.frameClaim`](src/interfaces/IFrameVerifier.sol).
The programmable wallet also needs ERC-7913 `verify` to validate UserOperations and inline messages.
Use trusted adapters. These checks cannot establish that the adapter authenticates the same key
through both transports or that a native verifier is active on a particular chain.

### ERC-1271 message signatures

The programmable wallet supports [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) through `LeanAccountBase`.
This is optional for other portable wallets. Sign `account.messageHash(hash)` with the current key.
The app calls `account.isValidSignature(hash, signature)` with the **original** application hash.

The table gives **LeanAccount's** signature format. The [default account contract](https://github.com/ethereum/EIPs/blob/43de195169861a40fde56fa9bed45bf132610dca/EIPS/eip-0000.md#isvalidsignature)
uses the same digest with a different envelope. It encodes a proof-frame signature as
`bytes20(0) || key_data` and prefixes inline data with the authenticator address. Inline
verification on the default account requires `keystore.authenticate`, which the mock omits.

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

For an EOA without code, the [proposed migration](https://github.com/ethereum/EIPs/blob/43de195169861a40fde56fa9bed45bf132610dca/EIPS/eip-0000.md#existing-account-migration)
starts with proofs of the original ECDSA key and the incoming signer, followed by an empty
`VERIFY` frame. The original key approves the transaction. Two atomic `SENDER` frames to the
account itself switch the delegate and initialize it.

- **Bob chooses the protocol default.** The first frame carries
  `SET_DELEGATE_SELECTOR || DEFAULT_PQ_ACCOUNT_DELEGATE`. The second carries
  `REGISTER_SELECTOR || key_data`, registers the row and checks the incoming proof.
- **Carter delegates directly to LeanAccount.** The first carries
  `SET_DELEGATE_SELECTOR || implementation`. The second calls `initialize(initial)`.
  The wallet verifies the incoming claim and registers the signer. If the EOA already has a
  keystore row, the initial signer must match it.

If setup fails, the batch undoes the switch. On success both paths disable the original
EOA authority on that chain. [EIP-8151](https://eips.ethereum.org/EIPS/eip-8151)
separately addresses application-level `ecRecover` signatures. The proposed system contract also
supports [`VOUCH`](https://github.com/ethereum/EIPs/blob/43de195169861a40fde56fa9bed45bf132610dca/EIPS/eip-0000.md#vouch)
for individual signatures within one transaction.

Once delegated to `LeanAccount` via `0xef0101`, Carter uses empty `initCode` for normal operations.
The pinned EntryPoint's `0x7702` marker recognizes `0xef0100` only. With empty `initCode` the UserOperation hash
does not bind the delegate. Verify the current designation before signing. Native `0xef0101` dispatch and
bundler support remain untested.

### Carter · sponsored setup before Frames

An [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegation and initialization can be sponsored
even when the EOA holds zero ETH. The [test paymaster](test/SponsoredSetup.t.sol) covers setup and
a first action in the same 8,064-byte UserOperation. This flow uses the EOA’s ECDSA authorization and
one PQ signature from the incoming signer.

1. The original EOA signs the delegation to `LeanAccount` and separately signs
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
Check the UserOperation result, the actual `0xef0101` designation and active keystore row before treating retirement
as complete. See [the sponsored setup tests](test/SponsoredSetup.t.sol).

## Signing and rotation

The programmable wallet inherits `setSigner` and `setSignerAndMigrate` from
[`LeanAccountBase`](src/LeanAccountBase.sol). Frames uses native claims. The ERC-4337 path uses
inline proofs. Both replace the same keystore row, emit signer events and advance the same update nonce.

### ERC-4337

For application calls, set UserOperation `callData` to
[`execute(bytes32,bytes)`](https://eips.ethereum.org/EIPS/eip-7821) on `LeanAccount`.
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

[`LeanAccount`](src/LeanAccount.sol) can commit a rotation, migration or both during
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
[`supportsExecution4337`](src/interfaces/IExecution4337.sol). For `LeanAccount`, use the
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

Both Frames paths use the [EIP-8141 verifier format](https://github.com/ethereum/EIPs/blob/4f04861db98989304507e1bce87ae11e0de4f33f/EIPS/eip-8141.md#protocol-verifiers)
merged in [#12932](https://github.com/ethereum/EIPs/pull/12932). The leanSPHINCS verifier at
`0x81a3` takes a 40-byte public key and a 40-byte message directly, without adding padding.
Check support on the target chain before using a Frames-only wallet.

[`IFrameVerifier.frameClaim(key)`](src/interfaces/IFrameVerifier.sol) returns
`(proofVerifier, messageLength, claimKey)`. The key must be 32–64 bytes and nonzero.
The helper passes `HASCLAIM` the verifier and the claim, including both length bytes.
Claim errors identify the key by its Keccak-256 hash.

| Purpose | ECDSA message (32 bytes) | leanSPHINCS message (40 bytes) |
| --- | --- | --- |
| Frame transaction | First 32 bytes of the signing hash | Full 40-byte signing hash |
| Explicit ERC-1271 claim | EIP-712 digest | EIP-712 digest followed by eight zero bytes |

Wallets compute the [transaction signing hash](https://github.com/ethereum/EIPs/blob/4f04861db98989304507e1bce87ae11e0de4f33f/EIPS/eip-8141.md#signature-hash) using
SHAKE256 with 40 bytes of output. In both `PROOF` and [`HASCLAIM`](https://github.com/ethereum/EIPs/blob/4f04861db98989304507e1bce87ae11e0de4f33f/EIPS/eip-8141.md#hasclaim-instruction-0xb4),
32 or 40 zero bytes select the corresponding prefix of that hash. For transaction approval the account
queries with zeros and the protocol resolves the hash. For ERC-1271 it queries with
the explicit digest above and rejects a zero digest. See the [mixed-signature vector](https://github.com/ethereum/EIPs/blob/4f04861db98989304507e1bce87ae11e0de4f33f/assets/eip-8141/mixed-signatures.json).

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
and reverted execution. [Storage tests](test/frame/AccountKey.t.sol) cover registration and rotation.
[Frame deployment tests](test/frame/Bootloader.t.sol) check the same address and keystore row across
all three routes. They run `VERIFY` with `key_data` against [DefaultAccount.sol](test/fixtures/DefaultAccount.sol)
from [ethereum/EIPs at `43de195`](https://github.com/ethereum/EIPs/blob/43de195169861a40fde56fa9bed45bf132610dca/assets/eip-0000/DefaultAccount.sol).
The fixture relaxes only the Solidity pragma from `0.8.30` to `^0.8.30` for the pinned compiler.
Both accounts accept the same ERC-1271 message proof at the same address using their respective
signature formats. The handoff test runs the default account's `register`, models the delegate
change, rotates through Frames and then pays through ERC-4337.
[ERC-1271 tests](test/ERC1271.t.sol) reuse a PQ signature inline and as a native claim.

[`test/frame`](test/frame) models the Frame instructions, proof verification, approvals and delegated execution.
It separately checks the generated instruction helper and contract proof verifier. The model supplies the
transaction signing hash and uses Prague delegation for dispatch. The test substitutes the keystore's
marker check for registration and checks that `setDelegate` rejects the Prague marker. It does
not validate actual `0xef0101` dispatch, `VOUCH`, network encoding, live inclusion or live Frame gas budgets.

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

The full script deploys the mock keystore, Frame helper and factory, and deploys the wallet when the canonical
EntryPoint is present. The factory always pins the predicted wallet address. Verify the deterministic
deployer, EntryPoint, SenderCreator, implementation and adapter code on each chain. The script does
not authenticate every dependency. [`DeployFrames.s.sol`](script/DeployFrames.s.sol) deploys the
same mock keystore, helper and factory. Supply the adapters separately.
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
the upstream MIT or Apache-2.0 licenses. The [DefaultAccount test fixture](test/fixtures/DefaultAccount.sol)
is distributed under CC0-1.0.
