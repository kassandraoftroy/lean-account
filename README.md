# leanAccount

> [!IMPORTANT]
> **WARNING: REPO IS EXPERIMENTAL AND UNDER ACTIVE DEVELOPMENT. NOT SECURE. EXPECT BREAKING CHANGES.**

[LeanAccount](src/LeanAccount.sol) is a smart contract wallet with **one signer and two ways to send transactions**.
Use [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337) today. A chain that implements the
[EIP-8141 draft](https://eips.ethereum.org/EIPS/eip-8141) can also use Frames with the same deployed account,
balance and signer. Switching transports requires no migration.

[LeanAccountFactory](src/LeanAccountFactory.sol) deploys the same initialized ERC-1967 proxy in either case.

```text
             One authenticator + encoded public key + index
                                  │
                         LeanAccountFactory
                       /                    \
        ERC-4337 createAccount       Frames createFrameAccount
                       \                    /
                         Same CREATE2 address
                                  │
                       ERC-1967 proxy → LeanAccount
                                  │
                       One locally stored signer
```

This design works independently of the protocol's default account. It requires no bootloader, external
keystore, chain registry or transaction-type detection.

## One signer

`signer()` returns `(authenticator, key)`. The authenticator defines the key format and the authorization
policy. The account stores the pair, its nonzero key ID and an update nonce in its own storage.

[**IAuthenticator**](src/interfaces/IAuthenticator.sol) follows the two methods in
[draft EIP-8571](https://github.com/ethereum/EIPs/pull/13015). Each successful call must return the
enrolled ID as exactly one word. An invalid signature returns zero. The account rejects reverts,
missing methods, malformed responses and a different ID.

| Use | Call from the account |
| --- | --- |
| Inline ERC-4337 or ERC-1271 proof | `authenticate(digest, key ‖ proof)` |
| ERC-1271 with a proof frame | `authenticate(digest, key)` |
| Frames transaction | `authenticateTransaction(key)` |

The account supplies the stored key and calls its stored authenticator directly. There is no keystore
row or authenticator prefix on user signatures. For enrollment the account also requires a local
[**IKeyId**](src/interfaces/IKeyId.sol) extension. `keyId(key)` validates the encoding and returns the
ID the authenticator will prove. This lets wallets check an address before funding it without asking
the user for a signature. A valid ID alone cannot establish that the holder has the private key or that
an arbitrary authenticator is safe. Wallets should verify the code and test the intended signing path.

| Authenticator | Stored key | Key ID | Inline proof |
| --- | --- | --- | --- |
| [leanSPHINCS](src/authenticators/LeanSphincsAuthenticator.sol) | 20-byte public seed followed by a 20-byte nonzero root | `keccak256(key)` | 6,772 bytes |
| [ECDSA](src/authenticators/EcdsaAuthenticator.sol) | Packed 20-byte nonzero Ethereum address | Address left-padded to 32 bytes | `r ‖ s ‖ v` with low s and v of 27 or 28 |
| [Hybrid](src/authenticators/HybridAuthenticator.sol) | ECDSA address ‖ leanSPHINCS key (60 bytes) | `keccak256(key)` | ECDSA signature ‖ leanSPHINCS signature (6,837 bytes) |

The two single-key authenticators also expose ERC-7913 `verify` and `isKey` for direct use.
**Hybrid requires both signatures.** Use
[`DefaultAuthenticators.hybridSigner(owner, seed, root)`](src/libraries/DefaultAuthenticators.sol)
to build a single signer for the factory or for rotation. For inline proofs, sign the same digest with
both keys. For Frames, supply one `PROOF` frame per key. The wrapper checks both claims through the
existing authenticators. [The hybrid tests](test/Hybrid.t.sol) exercise both transports and ERC-1271.

## Predict and deploy

Call `factory.getAddress(initial, index)` before funding. Use the same initial signer and index to deploy.
Both prediction and initialization check the key. An absent authenticator, empty key, failed call, malformed
reply or zero ID stops the operation. The factory has no privileged list of authenticators.

```solidity
IPortableAccount.Signer memory initial = IPortableAccount.Signer(authenticator, publicKey);
address sender = factory.getAddress(initial, index);

bytes memory init = abi.encodeCall(LeanAccount.initialize4337, (initial));
bytes32 initHash = keccak256(abi.encodePacked(
    type(ERC1967Proxy).creationCode, abi.encode(address(factory.implementation()), init)
));
assert(sender == Create2.computeAddress(bytes32(index), initHash, address(factory)));
```

**Cross-chain addresses** depend on the factory address, proxy creation code, implementation address,
authenticator address, encoded initial key and index. Match the build, deterministic deployer, salts and
dependencies on each chain. Chain ID, payer, transport and first action stay out of the formula.
The proxy constructor runs the common initializer atomically. Each chain keeps independent state after
deployment, including its signer and nonces. Rotation on one chain does not secure an unused address elsewhere.

**Breaking change.** The factory, implementation, adapters, signer encoding and storage layout have changed.
Do not reuse predictions or assume upgrade compatibility with previous builds. Keep the original deployment
inputs and keys for any address that already received funds.

### ERC-4337

1. Set `sender` to the prediction. For first use set `initCode` to the packed factory address followed by
   `abi.encodeCall(factory.createAccount, (initial, index))`. Only EntryPoint's `SenderCreator` can call it.
   Omit `initCode` after deployment.
2. Use `execute(bytes32,bytes)` with ERC-7821 atomic batch mode `0x01` followed by 31 zero bytes and
   `abi.encode(Execution[])`. Use empty calldata for deployment alone.
3. Sign the EntryPoint v0.9 `userOpHash`. An ordinary `signature` is `0x00 ‖ proof`. The signature covers
   the deployment and first action. Read the nonce from `entryPoint.getNonce(sender, nonceKey)`.
4. Prefund the predicted address or use a paymaster. If validation fails, creation rolls back. A failed
   application call can leave a successfully validated account deployed.

The [deployment tests](test/Deployment.t.sol) measure 7,840 bytes for a self-funded leanSPHINCS deployment
and payment, and 7,904 bytes for the same operation with the hybrid signer. The leanSPHINCS example
with a test paymaster and counter call measures 7,936 bytes. These are
`abi.encode(packedUserOperation).length` measurements with a 499,999 verification gas limit. Actual calldata,
paymaster data and [bundler policy](https://eips.ethereum.org/EIPS/eip-7562) matter. Public inclusion is
not guaranteed. An arbitrary ERC-6492 checker cannot call the restricted deployment method.

> [!IMPORTANT]
> **PQ-to-PQ rotation assumes higher ERC-4337 public mempool limits.** The [rotation example](test/Validation4337.t.sol)
> carries both 6,772-byte leanSPHINCS signatures in one 14,304-byte UserOperation. This exceeds the
> [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) limit of 8,192 bytes. The demo verifies both signatures
> during validation and requests 900,000 verification gas, above the current 500,000 cap. Until these
> limits change, use a compatible private bundler or submit the operation directly to `EntryPoint.handleOps`.

### Frames

Use the sequence in [EIP-8141 Example 1b](https://eips.ethereum.org/EIPS/eip-8141#example-1b-simple-account-deployment).
Set the predicted address as the transaction sender.

| Frame | Target and action |
| --- | --- |
| `PROOF` | Prove the transaction hash for the key. A composite authenticator can require several proofs. |
| `DEFAULT` on first use | Call `factory.createFrameAccount(initial, index)`. The factory checks the Frames entry point and `TXPARAM_SENDER`. |
| `VERIFY` | Call `verifyFrame()` on the proxy with the requested approval scope. Use execution and payment for a self-funded transaction. |
| `SENDER` | Call the recipient or application directly as the account. |

The leanSPHINCS proof verifier at `0x81a3` uses `0x2828 ‖ key ‖ message ‖ proof`. A 40-byte zero message
selects the full 40-byte transaction signing hash. For a specific 32-byte application digest, append eight
zero bytes. The secp256k1 proof at `0x81a1` uses `0x2020`, a 32-byte padded address, a 32-byte message
and `v ‖ r ‖ s` with v of 0 or 1. The [helper](yul/FrameHelper.yul) isolates draft opcodes from ordinary
EVM execution. The ERC-4337 path never needs a Frames opcode.

**Frames inclusion requires private or local submission under the [current mempool rules](https://eips.ethereum.org/EIPS/eip-8141#mempool).**
The public validation prefix excludes deployment. After deployment, proxy delegation and the calls to the
authenticator and helper also exceed the permitted call pattern. Budget separate state gas for creating
the account, depositing proxy code and initializing storage.

## Messages, rotation and migration

- **ERC-1271** accepts a raw inline proof over `messageHash(hash)`, or exactly `0x01` for a proof frame
  over that digest. The EIP-712 domain is `LeanAccount`, version `1`, with the chain ID and account address.
  The signed type is `AccountMessage(bytes32 hash)`. The current signer is checked on every call.
- **Rotation through ERC-4337** requires both signatures in one UserOperation. The incoming signer signs
  `setSignerHash(next)` to prove possession. The current signer then authorizes a self-call to
  `setSigner4337(next, proof)` or a [validation update](#updates-that-must-survive-application-failure)
  containing the same proof.
- **Rotation through Frames** uses a `SENDER` self-call to `setSigner(next)` with transaction proofs for
  both the current and incoming keys. A successful rotation changes the signer for both transports.
- **Migration** uses [IPortableAccount.migrate(implementation, initData)](src/interfaces/IPortableAccount.sol).
  Only a self-call or the configured EntryPoint may initiate it. The destination must accept the current
  signer through `checkSigner` and return the same storage namespace. Optional setup runs atomically.
  Trust the destination code with the account's assets. A compatibility check cannot constrain arbitrary
  implementation code. `setSignerAndMigrate` and `setSignerAndMigrate4337` combine rotation and migration.
  Each rotation and each migration increments `updateNonce()` once.

### Updates that must survive application failure

For ERC-4337, the optional signature envelope is `BL01 ‖ uint32_be(update.length) ‖ update ‖ proof`.
The update is a 20-byte target followed, for rotation, by `abi.encode(next, proofOfPossession)`.
Use a zero target for rotation alone. Sign the result of `validationUpdateHash` with the current signer.
It binds the source implementation, update nonce, signer, UserOperation hash and update bytes.
The EntryPoint validates the update before the application runs. An application revert leaves it in place
if the bundle succeeds. No arbitrary setup runs during validation. Combined execution requires the destination
to accept the EntryPoint and selector via `supportsExecution4337`. A pending application blocks subsequent
validation updates for the account in that transaction. See [the update tests](test/Validation4337.t.sol).

For Frames, put the update in its own `SENDER` frame. Start a separate atomic application batch by calling
`requireUpdateSuccess()` on the source implementation to check the previous frame. See
[the Frames update tests](test/frame/Updates.t.sol).

### Delegated EOAs

An existing EOA can delegate directly to the implementation. For EIP-7702 use a self-call to
`initialize4337(initial)` or [sponsored initialization](test/SponsoredSetup.t.sol) via the ERC-4337
`0x7702` path. The EOA separately signs `sponsoredSetupHash(account, initial)` and the incoming signer
authorizes the UserOperation. The original ECDSA key retains control while it can redelegate the account.

On a chain supporting the required delegation and Frames instructions, `initialize(initial)` requires
a self-call and a proof from the incoming key. A delegated account migrates via `SETSELFDELEGATE`.
A deployed proxy changes its ERC-1967 implementation directly. [Delegation tests](test/frame/Delegation.t.sol)
model the proposed instructions.

## Build and test

Use the pinned submodules, Solidity 0.8.33, via IR and Cancun settings in [foundry.toml](foundry.toml).
Build settings, source metadata and dependency versions affect deterministic addresses.

```sh
git submodule update --init --recursive
forge test
forge test --isolate -vv
python3 script/kat.py --check

# Only needed to reproduce the checked-in Frames helper and proof verifier
go install github.com/fjl/geas/cmd/geas@v0.3.3
GEAS="$(go env GOPATH)/bin/geas" python3 script/yul.py --check
```

Set `SOLC` to the solc 0.8.33 executable for the generator if needed. The tests use the EntryPoint v0.9
implementation and a [Frames execution model](test/frame/FrameModel.sol). They do not establish live
client compatibility, real Frame gas budgets or public mempool acceptance.

The [leanSPHINCS dependency](https://github.com/ethereum/lean-sphincs/tree/f563f22fd4c0b08921627a74915a1b9e7422285d)
uses `leanSPHINCS:160-v1`. Its signing limits are **130,687 requests per standard key** and
**33,981,680 per automated key**. Count requests across devices, chains and transports, including failed
requests, repeats and proofs of possession. The verifier does not enforce these limits.

[Deploy.s.sol](script/Deploy.s.sol) deploys or reuses the helper, EVM verifier, authenticators, implementation
and factory through the deterministic deployer. It checks the pinned helper and verifier code. Verify the
deployer, EntryPoint and wallet code independently on each chain. The implementation derives v0.9's
SenderCreator from its first CREATE so the contracts can also be deployed before EntryPoint exists.

[script/e2e.py](script/e2e.py) uses `RPC_URL`, `LEAN_ACCOUNT_FACTORY` and a disposable funded `PRIVATE_KEY`.
It sends real transactions and stores test keys in `script/.e2e.json` or `E2E_STATE`. Use a fresh state
file for this build and keep any older keys.

## License

[MIT](LICENSE). The upstream leanSPHINCS submodule and its generated proof-verifier code are available
under the upstream MIT or Apache-2.0 licenses.
