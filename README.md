# leanAccount

> [!IMPORTANT]
> **WARNING: REPO IS EXPERIMENTAL AND UNDER ACTIVE DEVELOPMENT. NOT SECURE. EXPECT BREAKING CHANGES.**

[`LeanAccount`](src/LeanAccount.sol) is the default Frames wallet and the bootloader. You can receive ETH
at a predicted address, send and pay for the first Frame transaction from that address, and rotate keys
without changing wallets. On a chain without Frames, anyone can relay a signed migration to a compatible
wallet such as [`LeanAccountWith4337`](src/LeanAccountWith4337.sol).

The account holds a list of keys. A key is an `id`, a `config` and an `authenticator`, and each key
controls the account on its own. A policy over several keys is an authenticator like any other. The default
profile is one key under [`AllOf`](src/verifiers/AllOf.sol), which signs when both an ECDSA key and a
leanSPHINCS key have signed. Other lists are supported.

```text
            Initial signers → UniversalAccountFactory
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

           One list of keys at a known storage location
                  Any one key authorizes migration
              Migration retains address and signers
                   Shared account update nonce
```

## Fresh accounts

[`UniversalAccountFactory`](src/UniversalAccountFactory.sol) is the common entry point for creating accounts
across compatible EVM chains. **Every proxy starts on `LeanAccount`.** The factory deploys that shared
implementation in its constructor. The signers can stay on it or choose any compatible wallet, including
a third-party implementation, at creation or later.

The ordered initial signer list determines the CREATE2 salt for an [ERC-1967 proxy](https://eips.ethereum.org/EIPS/eip-1967).
With matching deployments across chains, the same list gives the same address even when users choose
different wallets or transaction types on each chain.

Build `initial` from unique `(id, config, authenticator)` entries.
[`factory.getAddress(initial)`](src/interfaces/IUniversalAccountFactory.sol) checks for deployed
authenticator code, nonzero ids and a nonempty list. Before sending funds, check the actual authenticator
code, id encoding, and the intended wallet's `checkSigners(initial)`. The factory cannot check
scheme-specific key validity. For native Frames use, each key must resolve to supported proof claims.

### Use the address directly with Frames

In the [draft deployment sequence](https://eips.ethereum.org/EIPS/eip-8141#example-1b-simple-account-deployment),
set `tx.sender` to `factory.getAddress(initial)` and prefund it for gas. One signer proves the
transaction signing hash, which covers these frames. No separate installation signature is needed.

```text
PROOF    One native claim for each claim of that signer
DEFAULT  factory.deploy(keccak256(abi.encode(initial)))     if no code yet
VERIFY   account.verifyInitialFrame(initial, signer, data)  execution + payment
SENDER   account.initializeProxy(initial)                   store the keys
```

`signer` is the index of the key in the list. `data` is what its authenticator needs to name the claims:
nothing for a single key, the members for an `AllOf` key.

The deployment writes only the proxy's implementation slot. During `VERIFY`, `LeanAccount` recomputes
the address through its immutable factory, checks the claims and approves the requested scope without
writing storage. For sponsorship, approve execution only and add the payer's `VERIFY` before `SENDER`.
Use `verifyFrame(signer, data)` on subsequent transactions once the list is stored.

Anyone can record the exact committed list. Repeating that step with the same keys is harmless.
If the storage step failed, check `signers()` and retry `initializeProxy(initial)`. Until then,
`verifyInitialFrame` still works. If deployment already happened, omit `DEFAULT` and sign the
updated transaction. The first successful rotation or migration closes all three activation paths
(`initializeProxy`, `verifyInitialFrame` and `migrateSigned`) on that chain. Restoring the original keys
or returning to `LeanAccount` does not reopen them.

The [deployment test](test/GenericBootloader.t.sol) measures one nonzero slot and 141 runtime bytes.
Under [draft EIP-8037](https://eips.ethereum.org/EIPS/eip-8037#specification), deployment costs an estimated
`(64 + 141) × 1,530 = 313,650` state gas at a prefunded address or `497,250` at an empty address.
The [draft validation limits](https://eips.ethereum.org/EIPS/eip-8141#mempool) are 500,000 state gas and
100,000 execution gas including proofs. The [Frames tests](test/frame/Bootloader.t.sol) model approval
and storage behavior. Execution gas, fee settlement and public mempool acceptance need client testing.

### Install a wallet by signed relay

Without Frames, one initial signer can still authorize a migration with its signature. This also
works for [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) verifiers without native claims, provided the
destination accepts them. Use empty `initData` for the supplied wallets. A third-party wallet can define
its own setup call. Deployment, key storage and installation succeed or revert together for a fresh address.

```solidity
address account = factory.getAddress(initial);
LeanAccount initialImplementation = factory.initialImplementation();
bytes32 digest = initialImplementation.migrationHash(account, implementation, initData, deadline);
// One signer signs digest. The signature is its index in `initial` on one byte, then its proof.
factory.createAndMigrate(initial, implementation, initData, deadline, signature);
```

The EIP-712 domain uses name `Bootloader`, version `1`, the chain ID and the predicted account as
`verifyingContract`. The type is `Migrate(address bootloader,address implementation,bytes initData,uint256 deadline)`.
The `bootloader` field is `address(factory.initialImplementation())`. The deadline is a Unix timestamp in seconds.
[`SignerValidation`](src/libraries/SignerValidation.sol) requires the ABI-encoded [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913)
`verify` magic value `0x024ad318` from the authenticator. A legacy boolean response fails.

The signature binds the wallet, setup and expiry. Anyone who sees it can submit **that exact installation**
before expiry. Setup sees the account itself as `msg.sender`. Avoid competing authorizations. A signed
installation remains usable until expiry or the first successful signer rotation or migration.
Ordinary Frame transactions leave `updateNonce()` unchanged.

**Already deployed?** `factory.create(initial)` deploys and records the keys for a new proxy. If code exists
it simply returns the address. `createAndMigrate` refuses to forward signatures into an existing wallet.
Verify the expected proxy still uses the original `LeanAccount` and has update nonce zero. If its list is
empty, call `initializeProxy(initial)` first. Then call
`migrateSigned(implementation, initData, deadline, signature)` directly on the proxy with the same proof.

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

The [relay tests](test/AccountBootloader.t.sol) encode a hybrid installation inside an ECDSA-only sender's
UserOperation in 6,976 bytes, or 7,040 with the test paymaster. A second leanSPHINCS proof for the outer
sender would exceed the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#limitations) 8,192-byte limit.
These measurements do not establish public bundler acceptance.

### Default credential and address

[`DefaultVerifiers.hybridSigners(owner, pkSeed, pkRoot)`](src/libraries/DefaultVerifiers.sol)
builds a list of one key: `AllOf` over the ECDSA key and the leanSPHINCS key. `hybridMembers` returns the
two members, which every signature and Frames check of that key carries. `leanSphincsSigners(pkSeed, pkRoot)`
builds the PQ-only list. These optional Solidity library helpers check the id encodings and pinned
authenticator runtime hashes, including the underlying leanSPHINCS EVM verifier. Clients constructing the
list themselves should make the same checks.

| Authenticator | EVM address | `id` | Frames proof verifier |
| --- | --- | --- | --- |
| [`EcdsaVerifier`](src/verifiers/EcdsaVerifier.sol) | `0x8A6D9307693b0eDF1F5338FD879D23b733CD8408` | The nonzero address in a 32-byte word | `0x81a1` |
| [`LeanSphincsVerifier`](src/verifiers/LeanSphincsVerifier.sol) | `0x2f15aD84cff3598fd4B4Ff4a8bEffbF110DF918a` | `keccak256(pkSeed \|\| pkRoot)`, 18 bytes each, with a nonzero root | `0x81a3` |
| [`AllOf`](src/verifiers/AllOf.sol) | `0x83d1e77c2dDFB51B4a29ac5362953f81d7cdD07a` | `keccak256(members)`, each member `authenticator (20 bytes) \|\| id (32 bytes)` | The claims of its members |

`config` is zero in every entry.

The [CREATE2](https://eips.ethereum.org/EIPS/eip-1014) address depends on the initial list and deployment recipe.

```solidity
LeanAccount initialImplementation = factory.initialImplementation();
IPortableAccountCore.Signer[] memory initial = DefaultVerifiers.hybridSigners(owner, pkSeed, pkRoot);
bytes32 salt = keccak256(abi.encode(initial));
bytes32 hash = keccak256(abi.encodePacked(
    type(ERC1967Proxy).creationCode, abi.encode(address(initialImplementation), "")
));
address account = Create2.computeAddress(salt, hash, address(factory));
```

**What must match across chains?** Deploy the same verifiers, Frame helper and `UniversalAccountFactory` through the same
deterministic deployer with the same salt. Pin the build, including compiler settings, metadata and dependencies.
The address commits to the authenticator addresses, ids, configs and order. The factory deploys the initial
implementation in its constructor, so changes to either contract's creation code change the deterministic
factory address and the predicted account addresses. Keep the original deployment recipe for previously
derived addresses, including undeployed ones. The `(id, config, authenticator)` key record changes
both adapter addresses and adds `AllOf`. The underlying leanSPHINCS EVM verifier is unchanged.
Wallets using boolean verifiers must transition to ERC-7913 records before relying on this release's signature validation.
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

**Changing the default keys** takes one `SENDER` self-call to `setSigners(next, data)` in a transaction that
one current key approved, with claims from every key that joins the list. For example, Alice can drop ECDSA
by replacing her `AllOf` key with the leanSPHINCS key alone. Both original keys prove the transaction, and
the leanSPHINCS claim is also the proof of the key that joins. The address, original CREATE2 salt and
implementation stay the same.

[`IPortableAccountCore`](src/interfaces/IPortableAccountCore.sol) defines `migrate(implementation, initData)`, `signers()`,
`updateNonce()` and the ERC-7201 layout at `leanaccount.storage.LeanAccount`. Each entry is a 32-byte `id`,
12 bytes of `config` and the `authenticator` address, in two storage slots. The list must be nonempty and
any one key authorizes the account, so every key added to the list is a full owner. A key that needs
several signatures is one entry under an authenticator such as `AllOf`. `config` belongs to the account.
These wallets define no meaning for it and accept zero only. Both wallets can select other schemes,
including a single PQ key. Losing one member of an `AllOf` key blocks that key.
There is no threshold recovery or ERC-1271 message validation.

### `AllOf`

[`AllOf`](src/verifiers/AllOf.sol) makes several keys one key that signs when every one of them has signed.
A member is `authenticator (20 bytes) || id (32 bytes)`, and the `id` of the key is the Keccak-256 hash of
the members in their order. The account stores only that hash, so every use carries the members. `AllOf`
keeps no storage. Under the draft's public mempool rules, validation may read only the sender's storage.

A member is a single key: it names exactly one Frames claim and takes no data of its own. `AllOf` refuses
two members that name the same claim, on both transports, so one proof never counts twice. A key that
validates through ERC-4337 therefore also names valid Frames claims. `checkSigners` has no members to read
and cannot look inside an `AllOf` key.

[`PortableAccountCore`](src/PortableAccountCore.sol) implements the common migration procedure.

1. One current signer authorizes a first signed installation, a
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

Each Frames authenticator maps its key to native claims via
[`IFrameVerifier.frameClaims(key, data)`](src/interfaces/IFrameVerifier.sol): one claim for a single key,
one per member for `AllOf`. The call reverts for a key that is not the authenticator's own, which is how
`checkSigners` refuses it. Dual-wallet adapters also need
[`IVerifier.isKey` and `verify`](src/interfaces/IVerifier.sol) for the same authority, even before Frames activates.
The checks cannot prove the adapter authenticates the same key on both paths or that a native verifier is active.
Use trusted adapters. `hybridSigners` and `leanSphincsSigners` also work for generic creation, rotations
and EOA initialization.

### Atomic rotation and migration

`migrate` always carries the active signer list forward. To change both keys and code in one authorized
operation, use one of the calls below. One current signer authorizes the complete call.
The wallet verifies the incoming keys, rotates the list, then checks the destination against the new list.
A failed step reverts both changes, including consumption of any staged proofs.

| Path | Call |
| --- | --- |
| Frames | `setSignersAndMigrate(next, data, implementation, initData)` as a `SENDER` self-call with claims from every key that joins |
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
| Alice | Fresh proxy | `LeanAccount` on Frames or a signed migration to `LeanAccountWith4337` | `migrate` through the active wallet |
| Bob | Existing EOA via Frames default code | `LeanAccount` | `migrate` by Frames with EIP-7851 |
| Carter | Existing EOA via Frames or sponsored EIP-7702 | `LeanAccountWith4337` | `migrate` by ERC-4337 or Frames with EIP-7851 |
| Dan | Standalone deployment with constructor signers | `LeanAccount` | Fixed code, signer rotation by Frames |

Dan's standalone version takes a nonempty signer list and the helper address in its constructor. Only
the proxy and delegated EOA forms can change implementations.

### Bob and Carter · existing EOAs skip the factory

Bob can delegate directly to the same `LeanAccount` implementation used by the factory. The EOA keeps
its address and initializes once by self-call with claims from every incoming signer. The proxy-only
initialization and signed installation functions are unavailable to EOAs. Bob can rotate keys directly
with `setSigners(next, data)`. Carter can delegate directly to the dual account.

Under the [Frames default-code migration proposal](https://eips.ethereum.org/EIPS/eip-8141#example-1c-moving-an-account-without-code-to-a-wallet),
an EOA with no code supplies claims for its original ECDSA key and all incoming signers. Default code
approves the operation. An atomic pair of `SENDER` frames installs the ECDSA-disabled delegation to the
chosen wallet and self-calls `initialize(signers, data)`. Initialization checks every incoming claim, so failure
must also roll back installation. Use a fresh ECDSA co-signer if keeping a hybrid policy. The legacy EOA
key authorizes the transition. [EIP-8151](https://eips.ethereum.org/EIPS/eip-8151) separately addresses
application-level `ecRecover` signatures.

Once delegated to `LeanAccountWith4337` via `0xef0101`, Carter uses empty `initCode` for normal operations.
The pinned EntryPoint's `0x7702` marker recognizes `0xef0100` only. With empty `initCode` the UserOperation hash
does not bind the delegate. Verify the current designation before signing. Native `0xef0101` dispatch and
bundler support remain untested.

### Carter · sponsored setup before Frames

An [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegation, initialization and first action can be
sponsored in one bundle even when the EOA holds zero ETH.

1. The original EOA signs the delegation to `LeanAccountWith4337` and separately signs
   `implementation.sponsoredSetupHash(eoa, signers)`. The EIP-712 domain remains `LeanAccount` version `1`
   with the chain ID and EOA as `verifyingContract`. The message binds the implementation and ordered keys.
2. Set `initCode` to the 20-byte `bytes20(hex"7702")` marker followed by the ABI call to
   `initializeSponsored4337(signers, setupSignature)`. Include the paymaster and first action.
   One incoming signer signs the UserOperation hash, which substitutes the delegate for the marker.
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

One signer signs the EntryPoint's `userOpHash` for ordinary operations or the
[validation update digest](#validation-updates-on-erc-4337) for mandatory changes. Both bind the chain,
account and EntryPoint. The signature is the signer's index in `signers()` on one byte, then that signer's proof.

| Authenticator | Proof |
| --- | --- |
| `EcdsaVerifier` | `r \|\| s \|\| v` over the digest |
| `LeanSphincsVerifier` | The 36-byte public key, then the signature of `digest \|\| 0x00000000`. This is also the Frames proof |
| `AllOf` | The member count on one byte, the members, then a two-byte big-endian length and proof per member in order |

Before any update prefix, hybrid signatures occupy 5,857 bytes and PQ-only signatures occupy 5,683 bytes.

`setSigners4337(next, proofs)` replaces the whole list in a self-call authorized by one current signer. Every
signer that joins the list supplies a proof of possession over `setSignersHash(next)`, an EIP-712 digest that
binds the account, chain and ordered list. A signer that stays in the list has an empty proof. There are two
ways to provide the proofs.

- **Inline.** Include the proofs in the rotation UserOperation. A current and a proposed leanSPHINCS signature
  alone exceed the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#limitations) 8,192-byte limit for a packed
  UserOperation. A direct `handleOps` transaction can still execute an oversized operation if it fits the
  chain's transaction limits.
- **Staged.** Submit `proveSigners4337(next, proofs)` as a separate ordinary transaction. Anyone may relay it.
  It verifies a proof from every signer of the exact proposed list and leaves the active signers unchanged.
  Then send a UserOperation authorized by one current signer with an empty proof array in the validation update,
  or a self-call to `setSigners4337(next, [])` for execution-time rotation. Both consume the recorded proof.
  Alice can drop ECDSA this way by proposing only her existing leanSPHINCS signer. This reduces the
  size of the UserOperation at the cost of a separate proof-registration transaction.

### Validation updates on ERC-4337

[`LeanAccountWith4337`](src/LeanAccountWith4337.sol) can commit a rotation, migration or both during
UserOperation validation. If the subsequent application call fails, the update persists as long as the
outer transaction succeeds.

For a mandatory update, `op.signature` starts with the four ASCII bytes `BL01`, then the four-byte big-endian
update length, the update bytes and the usual signature.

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
[`supportsExecution4337`](src/interfaces/IExecution4337.sol). The dual wallet accepts
`execute` and `executeBatch`. A transient flag blocks later validation updates for the same account once
a call is pending in the bundle. This prevents a second update from redirecting the first call.
Third-party wallets accepting the handoff must work immediately with the shared signers and reject
later validation updates while the account's transient slot `keccak256("leanaccount.storage.PendingExecution")`
is set. The selector check alone cannot guarantee either property.

Validation updates never run arbitrary `initData`. For custom setup that must succeed together with
migration, sign the ordinary `userOpHash` with `migrate(target, initData)` as `callData`. That explicit
execution-time route keeps the old implementation on setup failure. Delegated EOAs also use the
execution-time migration route because `SETSELFDELEGATE` takes effect at the end of the outer transaction.

### Frames

A `PROOF` frame proves a `(verifier, key, message)` claim. For an operation, its zero message selects the
canonical transaction signing hash. `verifyFrame(signer, data)` asks the authenticator of the signer at that
index for its claims, checks `HASCLAIM` for each against that hash and calls `APPROVE` for the scope requested
by the frame. The protocol then executes the `SENDER` frames as the account. The account adapters define which
claims to check through [`IFrameVerifier`](src/interfaces/IFrameVerifier.sol).

The ECDSA adapter uses the protocol's secp256k1 proof verifier at `0x81a1`, with `v || r || s` and `v` equal to
0 or 1. The leanSPHINCS adapter uses `keccak256(pkSeed || pkRoot)` as its claim key. Its proof is the 36-byte
public key followed by the 5,646-byte signature. The default adapter targets the draft native proof
verifier at `0x81a3`.

To rotate keys on either wallet, supply the claims of one current signer and of every signer that joins the
list, then call `setSigners(next, data)` in a `SENDER` frame targeting the account itself. `data` has one
entry per signer of `next`, used only for a signer that joins.

A `SENDER` self-call relies on the approval given in `VERIFY`. It does not check the current signer's claims
a second time. Outside a frame transaction the Frame instructions halt, so `setSigners` and a delegated EOA's
`migrate` revert there.

For a mandatory update, place `setSigners`, `migrate` or `setSignersAndMigrate` in its own `SENDER` frame.
To run an application only after a successful update, start the next atomic batch with a call to
`requireUpdateSuccess()` directly on the trusted source implementation. This stays callable even after migration.
The guard checks that the preceding frame targeted the sender and succeeded. An application revert leaves
the earlier update intact. See [the modeled update sequences](test/frame/Updates.t.sol).

## Build and test

Clone with `--recurse-submodules`, or run `git submodule update --init --recursive` in an existing checkout.
The build uses Solidity 0.8.33, via IR, with a Cancun EVM target.

```sh
forge test
forge test --isolate -vv
python3 script/kat.py --check
python3 script/yul.py --check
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
[`test/GenericBootloader.t.sol`](test/GenericBootloader.t.sol) covers deterministic creation, PQ-only
installation, an ERC-7913 P-256 verifier, typed relay signatures, destination checks and rollback.
[ERC-4337](test/Updates.t.sol) and [Frames](test/frame/Updates.t.sol) update tests cover atomic rotation,
nonce continuity and migration failure for proxies and delegated EOAs.

[`test/frame`](test/frame) models the Frame instructions, proof verification, approvals and delegated execution.
It separately checks the generated instruction helper and contract proof verifier. The model supplies the
transaction signing hash and uses Prague delegation for dispatch. It does not validate network transaction
encoding, actual `0xef0101` dispatch, live inclusion or live Frame gas budgets.

The upstream verifier and reference signer come from
[`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs) at
`79f5ff35279a9925965e460dd00649b293465926`. The pinned profile is `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`.
Upstream labels this revision under audit and unsuitable for production. The scheme specifies 340,000 signatures
for a standard key and 32,610,000 for an automated key. Distinct signed digests count across transports,
including operations that never land and signer-possession proofs.

The test suite checks the upstream verifier hash against the one pinned in [`script/yul.py`](script/yul.py).
That script generates an optional contract `PROOF` verifier for the same scheme and embeds the Yul helper used
to issue Frame instructions.

## Deployment

After checking the chain and using a test key, run the deployment script for the required profile.

```sh
forge script script/Deploy.s.sol --rpc-url "$RPC_URL" --broadcast --slow --private-key "$KEY"
```

[`Deploy.s.sol`](script/Deploy.s.sol) first deploys or reuses `EcdsaVerifier`, `LeanSphincs`,
`LeanSphincsVerifier` and `AllOf` through the shared [CREATE2 deployer](https://eips.ethereum.org/EIPS/eip-7997)
with zero salt. It checks all four addresses and code hashes, including on reruns. To deploy only these dependencies,
add `--sig "deployVerifiers()"` to the command above.

The full script deploys or reuses the Frame helper and `UniversalAccountFactory`, which creates the shared
`LeanAccount`. It also deploys `LeanAccountWith4337` if code exists at the canonical EntryPoint address.
Check the deployer and EntryPoint code on each network. The script does not authenticate those deployments.

[`DeployFrames.s.sol`](script/DeployFrames.s.sol) deploys or reuses the same helper and factory and returns
`factory.initialImplementation()`. This address also works as the EOA delegation target. Supply the signer
adapters separately when using this script.

[`script/e2e.py`](script/e2e.py) uses throwaway account keys and a funded `PRIVATE_KEY`. Set `RPC_URL`,
`UNIVERSAL_ACCOUNT_FACTORY` and `IMPLEMENTATION` (the dual wallet). The script checks `updateNonce()` before
signing an installation for a predeployed proxy. The funded key submits the signed installation, then
funds the new account. Separate UserOperations make a hybrid payment, rotate to leanSPHINCS alone
after staging the proof, and make a PQ-only payment. The script submits directly to `handleOps` by default
and can try `BUNDLER_URL` first. It sends real transactions and stores test keys in `script/.e2e.json` or
`E2E_STATE`. Use a disposable environment.

## License

[MIT](LICENSE). The upstream leanSPHINCS submodule and its generated proof-verifier code are available under
the upstream MIT or Apache-2.0 licenses.
