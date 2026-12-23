# leanAccount

> [!IMPORTANT]
> **WARNING: REPO IS EXPERIMENTAL AND UNDER ACTIVE DEVELOPMENT. NOT SECURE. EXPECT BREAKING CHANGES.**

[`LeanAccount`](src/LeanAccount.sol) is the default Frames wallet and the bootloader. You can receive ETH
at a predicted address, send and pay for the first Frame transaction from that address, and rotate keys
without changing wallets. On a chain without Frames, anyone can relay a signed migration to a compatible
wallet such as [`LeanAccountWith4337`](src/LeanAccountWith4337.sol).

Every initial signer is required. The default profile uses one ECDSA key and one leanSPHINCS key.
Other ordered lists of verifier and key pairs are supported.

This branch uses **40-byte leanSPHINCS keys**. Its native Frames path targets the
[proposed EIP-8141 update](https://github.com/ethereum/EIPs/pull/12932). A chain implementing the
older 36-byte verifier cannot validate these claims. The ERC-4337 path uses the standalone EVM verifier.

```text
    Initial signers + index → UniversalAccountFactory
                                │
                                ▼
                   1. LeanAccount at the proxy
                  Native Frames · Key rotation
                  Stay here or change wallets
                                │
                migrate(implementation, initData)
                                ▼
                2. Optional wallet implementations

            LeanAccountWith4337            Other wallet
        Frames + 4337 + rotation          e.g. 4337 only

                 3. Minimal portable account core

                migrate(implementation, initData)

           One ordered list at a known storage location
                 Every signer required for migration
              Migration retains address and signers
                   Shared account update nonce
```

## Fresh accounts

[`UniversalAccountFactory`](src/UniversalAccountFactory.sol) is the common entry point for creating accounts
across compatible EVM chains. **Every proxy starts on `LeanAccount`.** The factory deploys that shared
implementation in its constructor. The signers can stay on it or choose any compatible wallet, including
a third-party implementation, at creation or later.

Wallets can use the same credentials for independent accounts, for example one for savings and one for
payments. The wallet chooses a `uint256 deploymentNonce` for each account. Use **0** as the default index.
The [ERC-1967 proxy](https://eips.ethereum.org/EIPS/eip-1967) uses the CREATE2 salt
`keccak256(abi.encode(initial, deploymentNonce))`. The factory has no counter, so wallets can predict
and prefund addresses before deployment and create them in any order on each chain.

```solidity
address primary = factory.getAddress(initial, 0);
address secondary = factory.getAddress(initial, 1);

factory.create(initial, 1);
factory.create(initial, 0);
```

Keep the index with the original ordered signer list to recover the address and initialize the proxy.
Neither the factory nor the account stores the index. Each account starts with `updateNonce() == 0`
regardless of its index. Rotation and migration advance that local nonce and leave the address unchanged.
The EntryPoint's ERC-4337 nonce and the native Frames transaction nonce order transactions independently.

**Breaking changes.** Even index zero uses the indexed salt and gives a different address from the previous
signer-only derivation. Pass the index directly after `initial` in `getAddress`, `create`, both installation
methods, `verifyInitialFrame` and `initializeProxy`. Replace calls to the former `createAndMigrate` with
`createAndMigrateWithSig`, or use `createAndMigrateWithClaim` for native claims. Keep the old factory,
ABI and derivation for addresses predicted with a previous version, including prefunded addresses.

Build `initial` from unique `(verifier, key)` pairs.
[`factory.getAddress(initial, deploymentNonce)`](src/interfaces/IUniversalAccountFactory.sol) checks for deployed
verifier code, nonempty keys, a nonempty list and exact duplicate records. It also calls the optional `isKey`
extension with caller-supplied gas and rejects an explicit `false`. Missing methods, reverts and malformed
responses are ignored so plain ERC-7913 verifiers remain supported. Supply enough gas for the probe and address
calculation. No fixed probe cap is used because fork repricing must not silently disable the safety check.

Before sending funds, check the actual verifier code, key encoding and the intended wallet's
`checkSigners(initial)`. A key accepted by its verifier may still be incompatible with the wallet. For native
Frames use, each key must resolve to a distinct, supported proof claim. For a plain ERC-7913 signed installation,
simulate the complete installation before prefunding.

### Use the address directly with Frames

In the [draft deployment sequence](https://eips.ethereum.org/EIPS/eip-8141#example-1b-simple-account-deployment),
set `tx.sender` to `factory.getAddress(initial, deploymentNonce)` and prefund it for gas. Every signer proves the same
transaction signing hash, which covers these frames. No separate installation signature is needed.

```text
PROOF    One native claim for each signer
DEFAULT  factory.deploy(keccak256(abi.encode(initial, deploymentNonce)))  if no code yet
VERIFY   account.verifyInitialFrame(initial, deploymentNonce)             execution + payment
SENDER   account.initializeProxy(initial, deploymentNonce)                store the keys
```

The deployment writes only the proxy's implementation slot. During `VERIFY`, `LeanAccount` recomputes
the address through its immutable factory, checks the claims and approves the requested scope without
writing storage. For sponsorship, approve execution only and add the payer's `VERIFY` before `SENDER`.
Use `verifyFrame()` on subsequent transactions once the list is stored.

Anyone can record the committed list with the correct index. Repeating that step is harmless.
If the storage step failed, check `signers()` and retry `initializeProxy(initial, deploymentNonce)`. Until then,
`verifyInitialFrame(initial, deploymentNonce)` still works. If deployment already happened, omit `DEFAULT` and sign the
updated transaction. The first successful rotation or migration closes `initializeProxy`,
`verifyInitialFrame`, `migrateSigned` and `migrateWithClaim` on that chain. Restoring the original keys
or returning to `LeanAccount` does not reopen them.

The [deployment test](test/GenericBootloader.t.sol) measures one nonzero slot and 141 runtime bytes.
Under [draft EIP-8037](https://eips.ethereum.org/EIPS/eip-8037#specification), deployment costs an estimated
`(64 + 141) × 1,530 = 313,650` state gas at a prefunded address or `497,250` at an empty address.
The [draft validation limits](https://eips.ethereum.org/EIPS/eip-8141#mempool) are 500,000 state gas and
100,000 execution gas including proofs. The [Frames tests](test/frame/Bootloader.t.sol) model approval
and storage behavior. Execution gas, fee settlement and public mempool acceptance need client testing.

### Install a wallet by relay

Every initial signer authorizes the same installation digest. A relay can deliver the authorization
as packed signatures or native Frames claims. Both factory calls require a fresh address. Deployment,
key storage and migration succeed or revert together. Use empty `initData` for the supplied wallets.
A third-party wallet can define its own setup call.

```solidity
address account = factory.getAddress(initial, deploymentNonce);
LeanAccount initialImplementation = factory.initialImplementation();
bytes32 digest = initialImplementation.migrationHash(account, implementation, initData, deadline);
```

The EIP-712 domain uses name `Bootloader`, version `1`, the chain ID and the predicted account as
`verifyingContract`. This binds the signature to the selected index through the account address.
The type remains `Migrate(address bootloader,address implementation,bytes initData,uint256 deadline)`.
The `bootloader` field is `address(factory.initialImplementation())`. The deadline is a Unix timestamp in seconds.
Anyone can submit **that exact installation** until expiry or the first rotation or migration.
Setup sees the account itself as `msg.sender`. Avoid competing authorizations.

**Packed signatures.** ECDSA signs `digest` and leanSPHINCS signs `digest || bytes8(0)`.
Concatenate the big-endian `uint16` length and proof
for each signer in order. This route works without Frames, including for plain ERC-7913 verifiers
accepted by the destination.

```solidity
factory.createAndMigrateWithSig(initial, deploymentNonce, implementation, initData, deadline, signatures);
```

[`SignerValidation`](src/libraries/SignerValidation.sol) requires the ABI-encoded [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913)
`verify` magic value `0x024ad318` from every verifier. A legacy boolean response fails.

**Native Frames claims.** Each initial signer supplies a [`PROOF` frame](https://eips.ethereum.org/EIPS/eip-8141#proof-frames)
with the same explicit message it signed for packed verification. Use the encoding described under
[Frames](#frames). A relay paying its own gas can use the following sequence.

```text
PROOF   One claim per initial signer over digest (append eight zero bytes for leanSPHINCS)
PROOF   Relay's own claims with message = 0
VERIFY  Relay approves execution and payment
SENDER  factory.createAndMigrateWithClaim(initial, deploymentNonce, implementation, initData, deadline)
```

`LeanAccount` checks `HASCLAIM` for every distinct signer claim over `digest`. A zero message selects
the transaction signing hash and cannot authorize this installation. No packed signatures are passed
to the factory. The [modeled relay tests](test/frame/Bootloader.t.sol) cover both delivery methods.

**Already deployed?** `factory.create(initial, deploymentNonce)` records the keys only for a new proxy.
If code exists, it simply returns the address. Verify the proxy still uses the original `LeanAccount`
and has update nonce zero. If its list is empty, call `initializeProxy(initial, deploymentNonce)` first.
Then call `migrateSigned(implementation, initData, deadline, signatures)` or
`migrateWithClaim(implementation, initData, deadline)` directly on the proxy. The installation digest
stays the same. Include the claims in the transaction that calls `migrateWithClaim`.

### Who submits and who pays?

| Delivery | Sender | Gas payment |
| --- | --- | --- |
| Native Frames | The new account | Its own balance or an approved sponsor |
| Ordinary relay | An existing EOA calls the factory | The EOA |
| [ERC-4337 relay](https://eips.ethereum.org/EIPS/eip-4337) | An existing account executes the factory call in its UserOperation | That account or its paymaster reimburses the bundler |
| Frames relay | An existing account calls the factory in a `SENDER` frame | The approved payer |

The relay signs its outer transaction separately. In the 4337 path, installation runs during execution of
the relay's operation. Check the operation result and installed code even if the bundle succeeded.
Alice's own first UserOperation can still use nonce zero.

The [relay tests](test/AccountBootloader.t.sol) measure `abi.encode(op).length` for an ECDSA-only
relay account using an ERC-7821 batch with empty wallet setup data. The
[ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#limitations) limit is 8,192 bytes.

| Initial signers | Call inside the relay's UserOperation | Bytes |
| --- | --- | ---: |
| Hybrid | `createAndMigrateWithSig` | 8,416 |
| Hybrid | `createAndMigrateWithSig` with test paymaster | 8,480 |
| Hybrid | `migrateSigned` with test paymaster after separate `factory.create` | 8,032 |
| PQ only | `createAndMigrateWithSig` without paymaster | 8,192 |

For a hybrid account, use an ordinary relay transaction for atomic installation or deploy and
initialize the proxy separately before relaying `migrateSigned`. The latter uses the same signed
authorization. A direct `handleOps` transaction can also deliver the larger operations.
The PQ-only example has no room for extra data. Check the final encoding and the bundler's policy.

### Default credential and address

[`DefaultVerifiers.hybridSigners(owner, pkSeed, pkRoot)`](src/libraries/DefaultVerifiers.sol)
builds the list below. `leanSphincsSigners(pkSeed, pkRoot)` builds the PQ-only list. These optional Solidity
library helpers check the key encodings and pinned verifier runtime hashes, including the underlying
leanSPHINCS EVM verifier. Clients constructing the list themselves should make the same checks.

| Signer | EVM verifier address | Key bytes | Frames proof verifier |
| --- | --- | --- | --- |
| [`EcdsaVerifier`](src/verifiers/EcdsaVerifier.sol) | `0xA4D8b5E9518Aa5969b713bc2d2F61aFA72857C7c` | 20-byte nonzero address | `0x81a1` |
| [`LeanSphincsVerifier`](src/verifiers/LeanSphincsVerifier.sol) | `0x8B65d154C18d2C7c6657D96aD402AEB2f4F79091` | `bytes20 pkSeed` followed by `bytes20 pkRoot`, with a nonzero root | `0x81a3` |

The [CREATE2](https://eips.ethereum.org/EIPS/eip-1014) address commits to the ordered list and index in
the salt. The proxy constructor always receives the shared implementation and empty initialization data.

```solidity
LeanAccount initialImplementation = factory.initialImplementation();
IPortableAccountCore.Signer[] memory initial = DefaultVerifiers.hybridSigners(owner, pkSeed, pkRoot);
bytes32 salt = keccak256(abi.encode(initial, deploymentNonce));
bytes32 hash = keccak256(abi.encodePacked(
    type(ERC1967Proxy).creationCode, abi.encode(address(initialImplementation), "")
));
address account = Create2.computeAddress(salt, hash, address(factory));
```

**What must match across chains?** Reusing the same ordered signers and index gives the same address
when the factory address and proxy init code (including the initial implementation address) match.
Deploy the same verifiers, Frame helper and `UniversalAccountFactory` through the same
deterministic deployer with the same salt. Pin the build, including compiler settings, metadata and dependencies.
Both default adapters now report the signed message length, so both adapter addresses change.
The factory and initial implementation also change, which changes the proxy init code hash.
**Keep the original factory and verifier addresses for existing predictions.** The new wallets require
the new `frameClaim` response. A 36-byte key cannot be converted to the new profile by padding it.
Even the same seed derives a different public key. Existing wallets and their signers need a compatible
transition path. A direct migration with the old adapters fails `checkSigners`.
The chain ID, wallet choice, setup data, payer and transport are absent from the creation inputs.

**What stays local?** Each chain has its own code, signers and nonces. Rotating keys on L1 leaves the original
keys in control of first use on untouched chains. Keep track of the initial public keys for address discovery
and of the original signing authority for future deployments. Check the actual implementation and signer list on
each chain before using the address. Deploying a new bootloader cannot recover an account whose keys are lost.

## Wallets and portability

| Implementation | Frames | ERC-4337 | Rotate keys | Migrate preserving keys |
| --- | --- | --- | --- | --- |
| [`LeanAccount`](src/LeanAccount.sol) | Yes | No | Yes | Yes |
| [`LeanAccountWith4337`](src/LeanAccountWith4337.sol) | Yes | Yes | Yes | Yes |

Both wallets inherit Frames validation, signer rotation, delegated EOA setup and migration from
[`LeanAccountBase`](src/LeanAccountBase.sol). Both accept ETH and token transfers. Only `LeanAccount`
handles first use of a factory proxy. Both transports on `LeanAccountWith4337` read the same signer list.
When compatible Frames instructions and verifiers become available, it can use either path with no account upgrade.

**Changing the default keys** takes one `SENDER` self-call to `setSigners(next)` with claims from every
current and proposed signer. For example, Alice can drop her ECDSA co-signer by proving both original keys
and keeping just the leanSPHINCS entry. The address, original CREATE2 salt and implementation stay the same.

[`IPortableAccountCore`](src/interfaces/IPortableAccountCore.sol) defines `migrate(implementation, initData)`, `signers()`,
`updateNonce()` and the ERC-7201 layout at `leanaccount.storage.LeanAccount`. Each entry is a verifier address and key bytes.
The ordered list must be nonempty and every signer is required. Both wallets can select other
schemes, including a single PQ key. Losing any required key blocks authorized rotation and migration.
There is no threshold recovery.

[`PortableAccountCore`](src/PortableAccountCore.sol) implements the common migration procedure.

1. All current signers authorize an installation by signature or claim, a
   [validation update](#validation-updates-on-erc-4337), an explicit execution-time `migrate` call,
   or a `SENDER` self-call for Frames.
2. The destination implementation must accept the live list through
   [`IPortableImplementation.checkSigners`](src/interfaces/IPortableImplementation.sol)
   and return `SIGNER_STORAGE`. Our implementations perform this check only when called directly.
3. If supplied, `initData` runs by delegatecall into the new code **before** switching. It sees the account's
   storage and the caller of `migrate` (the account for installation or a self-call, the EntryPoint
   for a direct migration UserOperation).
   A revert or change to the signer list or update nonce during setup rolls back migration. Wallets should
   reserve separate storage namespaces for their settings and protect setup functions against later calls.
4. A proxy updates its ERC-1967 implementation slot. A delegated EOA requests `SETSELFDELEGATE`. Its new code
   takes effect at the end of the top-level frame under [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851).

The check catches mismatched storage identifiers and rejected keys. It cannot establish that an arbitrary
verifier implements ERC-7913 correctly or that a third-party wallet will honor future migrations. **Choosing the destination grants it full control.**
Verify the actual code and supported transports on that chain before signing. Installing a Frames-only
destination on a chain without compatible Frames can strand the account. The factory retains no upgrade
authority and the wallets expose no separate UUPS upgrade function.

Each Frames signer adapter must map its key to a unique native claim via
[`IFrameVerifier.frameClaim`](src/interfaces/IFrameVerifier.sol). Dual-wallet adapters also need
[`IVerifier.isKey` and `verify`](src/interfaces/IVerifier.sol) for the same authority, even before Frames activates.
The checks cannot prove the adapter authenticates the same key on both paths or that a native verifier is active.
Use trusted adapters. `hybridSigners` and `leanSphincsSigners` also work for generic creation, rotations
and EOA initialization.

### ERC-1271 message signatures

Both wallets support [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) through `LeanAccountBase`.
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
returns failure through a gas-limited helper call. It never falls back to inline verification.

Both wallets use the EIP-712 type `AccountMessage(bytes32 hash)` with domain name `LeanAccount`,
version `1`, the chain ID and the account address as `verifyingContract`. Any caller can verify a signature.
The digest stays the same across rotations and migrations, so a signature survives a switch between
the two wallets with the same signers.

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

## Four account flows

| User | Starting point | Active wallet | Code changes |
| --- | --- | --- | --- |
| Alice | Fresh proxy | `LeanAccount` on Frames or a relayed migration to `LeanAccountWith4337` | `migrate` through the active wallet |
| Bob | Existing EOA via Frames default code | `LeanAccount` | `migrate` by Frames with EIP-7851 |
| Carter | Existing EOA via Frames or sponsored EIP-7702 | `LeanAccountWith4337` | `migrate` by ERC-4337 or Frames with EIP-7851 |
| Dan | Standalone deployment with constructor signers | `LeanAccount` | Fixed code, signer rotation by Frames |

Dan's standalone version takes a nonempty signer list and the helper address in its constructor. Only
the proxy and delegated EOA forms can change implementations.

### Bob and Carter · existing EOAs skip the factory

Bob can delegate directly to the same `LeanAccount` implementation used by the factory. The EOA keeps
its address and initializes once by self-call with claims from every incoming signer. The proxy-only
initialization and relayed installation functions are unavailable to EOAs. Bob can rotate keys directly
with `setSigners(next)`. Carter can delegate directly to the dual account.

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

Both wallets inherit `setSigners` and `setSignersAndMigrate` from [`LeanAccountBase`](src/LeanAccountBase.sol).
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
| Explicit installation or ERC-1271 claim | EIP-712 digest | EIP-712 digest followed by eight zero bytes |

Wallets compute the [transaction signing hash](https://github.com/ethereum/EIPs/pull/12954) using
SHAKE256 with 40 bytes of output. In both `PROOF` and [`HASCLAIM`](https://github.com/ethereum/EIPs/pull/12958),
32 or 40 zero bytes select the corresponding prefix of that hash. For transaction approval the account
queries with zeros and the protocol resolves the hash. For installation and ERC-1271 it queries with
the explicit digest above and rejects a zero digest. See the [mixed-signature vector](https://github.com/soispoke/EIPs/blob/4cebdca7c381465dfe83f761be46786e8c63489c/assets/eip-8141/mixed-signatures.json).

The resolved claims followed by their proofs have these encodings. ECDSA uses recovery ID 0 or 1.

```text
0x81a1   0x2020 || leftpad32(owner) || message32 || v || r || s
0x81a3   0x2828 || pkSeed || pkRoot || message40 || signature (6,772 bytes)
```

To rotate keys on either wallet, supply claims from every current and proposed signer, then call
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
size limit. [`test/AccountBootloader.t.sol`](test/AccountBootloader.t.sol) covers relayed hybrid installation,
sponsorship and a separate first UserOperation. [Validation update tests](test/Validation4337.t.sol)
cover stale authority, mixed bundles, rollback of invalid updates and continued control by the new keys
after a failed application.
[`test/GenericBootloader.t.sol`](test/GenericBootloader.t.sol) checks CREATE2 predictions and deploys the same
indices in opposite orders on two modeled chains. It also covers PQ-only installation, an ERC-7913 P-256
verifier, typed relay signatures, destination checks and rollback.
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

The full script deploys or reuses the Frame helper and `UniversalAccountFactory`, which creates the shared
`LeanAccount`. It also deploys `LeanAccountWith4337` if code exists at the canonical EntryPoint address.
Check the deployer and EntryPoint code on each network. The script does not authenticate those deployments.

[`DeployFrames.s.sol`](script/DeployFrames.s.sol) deploys or reuses the same helper and factory and returns
`factory.initialImplementation()`. This address also works as the EOA delegation target. Supply the signer
adapters separately when using this script.

[`script/e2e.py`](script/e2e.py) uses throwaway account keys and a funded `PRIVATE_KEY`. Set `RPC_URL`,
`UNIVERSAL_ACCOUNT_FACTORY` and `IMPLEMENTATION` (the dual wallet). Set `DEPLOYMENT_NONCE` to select an index
(default `0`). Reuse the same index and key file to return to that account. The script checks `updateNonce()` before
signing an installation for a predeployed proxy. The funded key submits the signed installation, then
funds the new account. Separate UserOperations make a hybrid payment, rotate to leanSPHINCS alone
after staging the proof, and make a PQ-only payment. The script submits directly to `handleOps` by default
and can try `BUNDLER_URL` first. It sends real transactions and stores test keys in `script/.e2e.json` or
`E2E_STATE`. Use a disposable environment.

## Keystore accounts

A `KeystoreAccount` holds assets and delegates authority to a `LeanAccount` or
`LeanAccountWith4337` keystore. In a self-funded Frames transaction, the keystore
is `tx.sender` and its VERIFY frame approves execution and payment. A SENDER
frame then calls the account's ERC-7821 `execute`. For a sponsored transaction,
the keystore approves execution, the payer's VERIFY frame approves payment,
and the SENDER frame follows. An ERC-4337 keystore can instead call the account
from its own batch through the EntryPoint.

Deploy `KeystoreAccountFactory` and use `create(keystore, index)` to deploy an
account, or `getAddress(keystore, index)` to find it. Equal addresses across
chains require the same factory address, implementation and keystore address.
The account's ERC-1271 signature digest is
`keystore.messageHash(account.messageHash(hash))`. Both inline proofs and
native claims use this digest. Current keystore keys govern every linked account.
Upgrades require a destination that reports the same keystore layout, as migration
does on `LeanAccount`. An authorized upgrade gives the new implementation
full control of the account. Validation reads only the keystore's storage when
every verifier obeys the storage rules, as the bundled ECDSA and leanSPHINCS
verifiers do.

Accounts linked to one keystore share its one pending frame transaction.
`tx.origin` is the keystore, and the link to its accounts is visible on chain.
The stale first key set (M7) applies to the keystore address. Transaction fees
and ERC-4337 prefund come from the keystore, its EntryPoint deposit, or a
paymaster. ETH held only by a KeystoreAccount cannot pay the outer transaction.

## License

[MIT](LICENSE). The upstream leanSPHINCS submodule and its generated proof-verifier code are available under
the upstream MIT or Apache-2.0 licenses.
