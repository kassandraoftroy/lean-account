# leanAccount

> [!IMPORTANT]
> **WARNING: REPO IS EXPERIMENTAL AND UNDER ACTIVE DEVELOPMENT. NOT SECURE. EXPECT BREAKING CHANGES.**

[LeanAccount4337](src/LeanAccount4337.sol) is an [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337)
wallet for leanSPHINCS and other authenticators. It uses ERC-7821 batches, ERC-1271 message
signatures and the external [EIP-8571 Keystore](src/Keystore.sol). The account has no local
signer list, key ID or public key cache.

## One factory, two deployment routes

[UniversalAccountFactory](src/UniversalAccountFactory.sol) predicts **the same address** for
an ERC-4337 proxy on one chain and an EIP-8573 Default Account on another.
`createAccount(initial, index)` returns that address on either route. The authorized caller
selects the route. Only the Frames route checks for the Default Account precompile.

```text
          SenderCreator        Frames entry point (0xaa)
                │                     │
 UniversalAccountFactory.createAccount(initial, index)
                │                     │
         ERC-1967 proxy        Native delegation
                │                     │
         LeanAccount4337       Default Account
                │                     │
                └──────────┬──────────┘
                    EIP-8571 Keystore
```

> [!WARNING]
> **The Frames route assumes [Alex's EIP-8573 proposal](https://github.com/ethereum/EIPs/pull/12993).**
> Its Default Account precompile must use the same Keystore as LeanAccount4337.
> The address is unassigned. [`0x8573`](src/libraries/DefaultAccount.sol) is a test placeholder.
> Do not fund these predictions. The ERC-4337 route works without Frames or the precompile.

## Portability

| Interface | Contents |
| --- | --- |
| [IPortableAccountCore](src/interfaces/IPortableAccountCore.sol) | `Signer` enrollment input and `keystore()` |
| [IPortableAccountClassic](src/interfaces/IPortableAccountClassic.sol) | Core plus `migrate(implementation, initData)` |
| [IPortableAccountFrames](src/interfaces/IPortableAccountFrames.sol) | Core plus `setDelegate(delegate)` |

LeanAccount4337 implements the classic interface. Its proxy can migrate to another compatible
implementation at the same address. It has no Frames validation or delegation entry points.
The Frames interface describes a proposed wallet API. EIP-8573 provides `setDelegate`
but does not specify a `keystore()` getter.

## Keystore and authenticators

The deployment script installs or reuses the
[draft EIP-8571 reference implementation](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8571.md#reference-implementation).
The draft has yet to assign a canonical address. LeanAccount4337 pins the instance and checks its
runtime code when the implementation is deployed.

The factory enrolls one full key. The Keystore indexes rows by **account address and key ID**.
Each row holds a 12-byte config and an authenticator address. Look up a known ID with
`keystore.signer(account, id)`. To list rows, replay `SignerAdded` and `SignerRemoved` from the
Keystore, check each live row and compare totals with `signerCount(account)`. Wallets need the
public key or policy data to construct proofs for hashed IDs.

- **Each full row can authorize the whole account.** Two full rows give either credential independent
  control, including rotation and migration. Adding an ECDSA-only row reintroduces an ECDSA-only path.
- **Hybrid uses one row.** Its authenticator requires both ECDSA and leanSPHINCS. Rotation can replace
  this row without changing other rows.
- LeanAccount4337 accepts only a nonzero authenticated ID with `config == 0`. Other configs are reserved.

All bundled authenticators implement [IAuthenticator](src/interfaces/IAuthenticator.sol).
LeanAccount4337 calls `keystore.authenticate(account, digest, auth)` with
`auth = authenticator (20 bytes) ‖ key ‖ optional inline proof`. The Keystore checks that the
authenticator returning the ID matches the registered row for this account.

### Choosing a proof mode

| Mode | ECDSA | leanSPHINCS |
| --- | --- | --- |
| Inline only | [EcdsaAuthenticator](src/authenticators/EcdsaAuthenticator.sol) | [LeanSphincsAuthenticator](src/authenticators/LeanSphincsAuthenticator.sol) |
| Inline or Frame claim (default) | [FrameEcdsaAuthenticator](src/authenticators/FrameEcdsaAuthenticator.sol) | [FrameLeanSphincsAuthenticator](src/authenticators/FrameLeanSphincsAuthenticator.sol) |

[DefaultAuthenticators](src/libraries/DefaultAuthenticators.sol) pins the dual-mode contracts
and their [hybrid](src/authenticators/HybridAuthenticator.sol) across chains. The wallet selects
the proof mode by what it supplies. A key alone requests `HASCLAIM` for the digest. Appending
a signature selects inline verification, which works for off-chain ERC-1271 checks and ERC-4337
without Frames. Invalid signatures fail even if a matching claim exists. The separate
`authenticateTransaction` entry point accepts only a key and checks the current transaction claim.

### Enrollment and encodings

For factory prediction and the rotation helpers, [IKeyId](src/interfaces/IKeyId.sol) adds
`keyId(key)` as a required enrollment check. A plain ERC-7913 verifier needs an authenticator
adapter to enroll. Both deployment routes repeat the key check during creation.
Ordinary authentication only needs the EIP-8571 interface. Verify authenticator code and retain
the private keys. A valid ID alone establishes neither possession nor support for the chosen
route. Before prefunding a native account, check that its authenticator supports transaction claims.

| Authenticator | Public key input | Key ID | Inline proof |
| --- | --- | --- | --- |
| [leanSPHINCS](src/authenticators/LeanSphincsAuthenticator.sol) | 20-byte public seed followed by a 20-byte nonzero root | `keccak256(key)` | 6,772 bytes |
| [ECDSA](src/authenticators/EcdsaAuthenticator.sol) | Packed 20-byte nonzero Ethereum address | Address left-padded to 32 bytes | `r ‖ s ‖ v` with low s and v of 27 or 28 |
| [Hybrid](src/authenticators/HybridAuthenticator.sol) | ECDSA address ‖ leanSPHINCS key (60 bytes) | `keccak256(key)` | ECDSA signature ‖ leanSPHINCS signature (6,837 bytes) |

The inline and dual-mode single-key authenticators also expose ERC-7913 `verify` for direct use.
Use `keyId(key)` to check the encoding and obtain its ID. A zero result means the key is invalid.
**Hybrid requires both signatures.** Use
[`DefaultAuthenticators.hybridSigner(owner, seed, root)`](src/libraries/DefaultAuthenticators.sol)
to build a single signer for deployment or rotation. Sign the same digest with
both keys. Supply both inline signatures or both claims. The [hybrid tests](test/Hybrid.t.sol)
cover both factors. The [Frame tests](test/frame/Frames.t.sol) cover proof selection.

## Predict and deploy an account

Call `factory.getAddress(initial, index)` before funding. Use the same initial signer and index to deploy.
Both prediction and initialization check the key. An absent authenticator, empty key, failed call, malformed
reply or zero ID stops the operation. The factory has no privileged list of authenticators.
Prediction and both deployment routes reject encoded CREATE2 initcode larger than the
[EIP-3860](https://eips.ethereum.org/EIPS/eip-3860) limit of 49,152 bytes.

```solidity
IPortableAccountCore.Signer memory initial = IPortableAccountCore.Signer(authenticator, publicKey);
address sender = factory.getAddress(initial, index);

bytes32 initHash = keccak256(abi.encodePacked(
    type(UniversalAccountDeployment).creationCode, abi.encode(address(factory.implementation()), initial)
));
assert(sender == Create2.computeAddress(bytes32(index), initHash, address(factory)));
```

Both routes use identical CREATE2 initcode and enroll the key from the new account's constructor.
The constructor reads the route from transient factory storage, keeping it out of the address
calculation. Match the factory, implementation and authenticator addresses, creation code,
encoded initial key and index across chains. Pin the build, deployer, salts and dependencies,
including the Keystore and Frames helper. See the [prediction tests](test/UniversalAccountFactory.t.sol).

**Breaking change.** The EIP-8573 target changes the factory and account creation code.
Recompute predictions and signatures for this build. Existing local-signer wallets
require explicit enrollment before a switch to Keystore-based authentication. Keep the original deployment
inputs and keys for previously funded addresses. Each chain keeps its own Keystore rows and nonces.
Rotation on one chain does not secure an unused address elsewhere.

### ERC-4337

[ERC-4337's factory rule](https://eips.ethereum.org/EIPS/eip-4337#factory-contracts) requires
every `createAccount` call to come from `entryPoint.senderCreator()`. This sketch applies the
rule to proxy creation only. The shared function also accepts the Frames entry point solely
for native creation, a departure from the literal wording.

1. Set `sender` to the prediction. For first use set `initCode` to the packed factory address followed by
   `abi.encodeCall(factory.createAccount, (initial, index))`. EntryPoint's `SenderCreator` calls the factory.
   The constructor installs LeanAccount4337 behind an ERC-1967 proxy without executing Frames opcodes.
   Omit `initCode` after deployment.
2. Use `execute(bytes32,bytes)` with ERC-7821 atomic batch mode `0x01` followed by 31 zero bytes and
   `abi.encode(Execution[])`. Use empty calldata for deployment alone.
3. Sign the EntryPoint v0.9 `userOpHash`. Set `userOp.signature` to the Keystore `auth` bytes directly.
   The signature covers deployment and the first action. Read the nonce from `entryPoint.getNonce(sender, nonceKey)`.
4. Prefund the predicted address or use a paymaster. If validation fails, creation rolls back. A failed
   application call can leave a successfully validated account deployed.

The [deployment tests](test/Deployment.t.sol) measure 7,904 bytes for a self-funded leanSPHINCS deployment
and payment, and 8,000 bytes for the same operation with the hybrid signer. The leanSPHINCS example
with a test paymaster and counter call measures 8,000 bytes. These are
`abi.encode(packedUserOperation).length` measurements with a 499,999 verification gas limit. Actual calldata,
paymaster data and [bundler policy](https://eips.ethereum.org/EIPS/eip-7562) matter. Public inclusion is
not guaranteed.

**Bundler assumptions.** The Keystore uses account-associated slots. Under
[ERC-7562 storage rules](https://eips.ethereum.org/EIPS/eip-7562#storage-rules), external storage
access during deployment generally requires a staked factory. This sketch uses an unstaked factory
and assumes bundlers accept both Keystore access and the constructor's transient factory read.
Allow gas for a cold signer row even if an invalid estimation signature skips that read.

> [!IMPORTANT]
> **PQ-to-PQ rotation assumes higher ERC-4337 public mempool limits.** The [rotation example](test/Validation4337.t.sol)
> carries both 6,772-byte leanSPHINCS signatures in one 14,400-byte UserOperation. This exceeds the
> [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) limit of 8,192 bytes. The demo verifies both signatures
> during validation and requests 900,000 verification gas, above the current 500,000 cap. Until these
> limits change, use a compatible private bundler or submit the operation directly to `EntryPoint.handleOps`.

### Frames Default Account (experimental)

In the [Frames model](test/frame/Factory.t.sol), proof frames for each required key precede
deployment. A DEFAULT frame calls `createAccount(initial, index)` through the Frames entry
point (`0xaa`). The factory checks `TXPARAM_SENDER` against the predicted address, checks that
the precompile answers ERC-165 and sets a transient helper address. The constructor enrolls the key, then calls
`keystore.authenticateTransaction(address(this), auth)` with `auth = authenticator ‖ key`.
The result must match the enrolled ID with `config == 0`. Failure rolls back enrollment.
Only after that check does the constructor execute
[SETSELFDELEGATE](https://eips.ethereum.org/EIPS/eip-7851#setselfdelegate) to the EIP-8573
precompile. The factory checks that the protocol deposited the expected indicator.
The universal factory uses its own CREATE2 initcode, so its predictions differ from the
[canonical EIP-7997 deployment in the draft](https://github.com/forshtat/EIPs/blob/c7d7552334d8a2ed688a7180d4d3f160309bdff6/EIPS/eip-8573.md#L267-L284).

The [EIP-8573 VERIFY frame](https://github.com/forshtat/EIPs/blob/c7d7552334d8a2ed688a7180d4d3f160309bdff6/EIPS/eip-8573.md#L146-L152)
carries `0xfc735e99 ‖ auth`, the selector of `verify()` followed by the raw authorization bytes.
The Default Account strips the selector and calls `keystore.authenticateTransaction(account, auth)`
again. Both checks use the same transaction claims, so each key signs only once.

### Optional persistent extensions

The factory always starts the Frames account on the protocol precompile. To extend it later,
the owner calls `setDelegate(wallet)` in a SENDER frame targeting the account itself. The wallet
inherits [LeanAccountBase](src/LeanAccountBase.sol). The address and Keystore rows stay in place.

Add ordinary Solidity methods and getters directly to the wallet. Solidity dispatches them
locally. The base reserves `verify()` and forwards its complete calldata, ETH receipts and
unhandled calls to the Default Account by `DELEGATECALL`. The caller, value and account
context are preserved. Even if `auth` starts with a wallet selector, the first four bytes of
a correctly encoded VERIFY frame always select `verify()`.

Wallet methods run with full account authority. Check callers explicitly and never treat
the Frames entry point as proof of owner authorization. Leave the other Default Account
selectors free, especially `setDelegate(address)`, so the owner can switch back.

The [Frames public mempool rules](https://eips.ethereum.org/EIPS/eip-8141#mempool) exclude
this custom deployment and the base's `DELEGATECALL` during VERIFY. The proposed
[Keystore exception](https://github.com/lightclient/EIPs/blob/89f14eca4c447eb0f92c9913dc6a94059a993b04/EIPS/eip-8141.md#L1075-L1082)
covers a direct lookup from the wallet. Here the Default Account makes the lookup inside
the delegated call. Assume private or local inclusion.

A deployed proxy cannot become a native delegation at that address. Do not delegate a native
account to LeanAccount4337. It has no `setDelegate` exit.

## Messages, rotation and migration

**ERC-1271** takes `auth` over `messageHash(hash)`. The EIP-712 domain is `LeanAccount`, version
`1`, with the chain ID and account address. The signed type is `AccountMessage(bytes32 hash)`.
The domain name stays unchanged across the contract rename.

**Before deployment**, generic [ERC-6492](https://eips.ethereum.org/EIPS/eip-6492) checkers cannot
call `createAccount` directly. Granting them access would let a third party choose the proxy
route before the wallet chooses how to deploy.

The [test-only experiment](test/ERC6492.t.sol) uses EntryPoint v0.9's `delegateAndRevert` to
simulate deployment and ERC-1271 verification, then rolls back the proxy and its Keystore row.
It shows what LeanAccount4337 would accept. EIP-8573 specifies the same EIP-712 message
format. This preview does not exercise the protocol precompile.

**Rotation** adds the replacement row, verifies possession through the Keystore and removes the old row
atomically. The two IDs must differ. A failed check rolls back both writes.

The incoming signer signs `setSignerHash(next)`. A full signer authorizes a self-call
to `setSigner4337(previousId, next, proof)` or a [validation update](#updates-that-must-survive-application-failure).

An authorized ERC-7821 batch can also call `keystore.addSigner` and `keystore.removeSigner` as
the account. The Keystore blocks removal of the last full key. Direct writes skip the wallet's
proof-of-possession checks and update nonce. Validate new keys before adding them.
See [multiple full keys](test/KeystoreAccount.t.sol).

**Migration** uses `migrate(implementation, initData)` on an ERC-1967 proxy. LeanAccount4337
additionally requires the destination's `implementation()` getter to return the destination itself.
The destination must expose the same Keystore address. Pass empty bytes to keep every row without
setup. For atomic setup use `abi.encode(bytes32[] ids, bytes setup)` with every live row ID in ascending
order and the destination calldata. The account checks the row count, each ID, config and authenticator
before and after setup. Review the destination code before signing. It gains control of the assets.
`setSignerAndMigrate4337` combines rotation and migration. Each helper rotation and each migration
increments `updateNonce()` once.

### Updates that must survive application failure

For ERC-4337, the optional signature envelope is
`address(0) ‖ BL01 ‖ uint32_be(update.length) ‖ update ‖ id ‖ auth`. The first 20 bytes are zero.
The Keystore rejects the zero authenticator, so this prefix can never overlap with ordinary signatures.
The update is a 20-byte target followed, for rotation, by `abi.encode(next, proofOfPossession)`.
Use a zero target for rotation alone. Sign the result of `validationUpdateHash` with the current signer.
It binds the source implementation, update nonce, signing ID, authenticator, UserOperation hash and
update bytes. A rotation in this envelope replaces the signing row.
The EntryPoint validates the update before the application runs. An application revert leaves it in place
if the bundle succeeds. No arbitrary setup runs during validation. Combined execution requires the destination
to accept the EntryPoint and selector via `supportsExecution4337`. A pending application blocks subsequent
validation updates for the account in that transaction. See [the update tests](test/Validation4337.t.sol).

### Delegated EOAs

An existing EOA can delegate directly to the implementation. Both self-funded and sponsored
[EIP-7702 setup](test/SponsoredSetup.t.sol) use the ERC-4337 `0x7702` path. The EOA separately signs
`setup7702Hash(account, initial)` and the incoming signer authorizes the UserOperation.
The EIP-712 primary type remains `Initialize4337`.
Only EntryPoint's `SenderCreator` can call `initialize7702(initial, authorization)`.
The paymaster is optional. The factory uses `initialize4337(initial)` only during construction.
The original ECDSA key retains control while it can redelegate the account.
The [sponsored setup tests](test/SponsoredSetup.t.sol) measure 7,840 bytes for hybrid setup alone
and 8,128 bytes for leanSPHINCS-only setup with a first action.

The EIP-7702 path supports key rotation. Proxy migration is unavailable on an EOA.

## Build and test

Use the pinned submodules, Solidity 0.8.33, via IR and Cancun settings in [foundry.toml](foundry.toml).
Build settings, source metadata and dependency versions affect deterministic addresses.

```sh
git submodule update --init --recursive
forge test
forge test --isolate -vv
python3 -m unittest discover -s test -p 'test_*.py'
python3 script/kat.py --check

# Only needed to reproduce the checked-in Frames helper and proof verifier
go install github.com/fjl/geas/cmd/geas@v0.3.3
GEAS="$(go env GOPATH)/bin/geas" python3 script/yul.py --check
```

Set `SOLC` to the solc 0.8.33 executable for the generator if needed. The tests use the EntryPoint v0.9
implementation. The optional [Frames model](test/frame/FrameModel.sol) simulates protocol
instructions and the pending delegation. Tests do not establish live client behavior,
native default code execution or public mempool acceptance.

The [leanSPHINCS dependency](https://github.com/ethereum/lean-sphincs/tree/f563f22fd4c0b08921627a74915a1b9e7422285d)
uses `leanSPHINCS:160-v1`. Its signing limits are **130,687 requests per standard key** and
**33,981,680 per automated key**. Count requests across devices, chains and transports, including failed
requests, repeats and proofs of possession. The verifier does not enforce these limits.

Run the [deployment script](script/Deploy.s.sol) locally without broadcasting to inspect the
deterministic deployment of the EVM verifier, Frames helper, authenticators, Keystore,
LeanAccount4337 and UniversalAccountFactory.

```sh
forge script script/Deploy.s.sol:Deploy
```

Verify the deterministic deployer, EntryPoint and deployed code independently on each chain.

[script/e2e.py](script/e2e.py) sends real ERC-4337 transactions. Set `LEAN_ACCOUNT_FACTORY` to the
UniversalAccountFactory address and supply `RPC_URL` and a disposable funded `PRIVATE_KEY`.
It stores test keys in `script/.e2e.json` or `E2E_STATE`. Use a fresh state file for this build
and keep any older keys.

The demo budgets for the remaining operations at the current fee quote and credits the
EntryPoint deposit toward gas. Automatic top-ups are capped at 0.003 ETH for the wallet
per run and 0.002 ETH for the relay per transaction. Override these caps in wei with
`E2E_MAX_TOPUP_WEI` and `E2E_MAX_RELAY_WEI`.

The demo reserves nonces 0 through 2 on nonce key zero. It records progress alongside the
key file, scoped by chain ID and account address. Restart with the same settings to resume
after a confirmed step. If the receipt, nonce or active key is uncertain, it stops.
Use a new `DEPLOYMENT_NONCE` to run the demo again at a fresh address.

## License

[MIT](LICENSE). The upstream leanSPHINCS submodule and its generated proof-verifier code are available
under the upstream MIT or Apache-2.0 licenses. The EIP-8571 Keystore and interface are CC0-1.0.
