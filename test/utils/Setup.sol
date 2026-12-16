// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {Deploy, ENTRY_POINT_V09} from "../../script/Deploy.s.sol";
import {IVerifier} from "../../src/interfaces/IVerifier.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {IPortableAccountCore} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {UniversalAccountFactory} from "../../src/UniversalAccountFactory.sol";
import {DefaultVerifiers} from "../../src/libraries/DefaultVerifiers.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ILeanSphincs} from "../../src/interfaces/ILeanSphincs.sol";
import {LeanSphincsVerifier} from "../../src/verifiers/LeanSphincsVerifier.sol";
import {FrameCode} from "../../src/libraries/FrameCode.sol";
import {LeanSphincsSigner} from "./LeanSphincsSigner.sol";

contract Counter {
    uint256 public count;

    function increment() external payable {
        count++;
    }
}

/// What the tests share: the contracts as script/Deploy.s.sol deploys them, under an EntryPoint v0.9
/// (lib/account-abstraction), and the one signer of a default account: Alice's two keys under AllOf.
abstract contract Setup is Test {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    uint256 constant LEAN_SPHINCS_SIGNATURE = 5646;
    uint256 constant ECDSA_SIGNATURE = 65;
    string constant KAT = "test/fixtures/kat.json";

    /// `SECP256K1_VERIFIER` of EIP-8141 (a provisional assignment there).
    address constant SECP256K1_VERIFIER = address(0x81a1);

    EntryPoint entryPoint;
    ILeanSphincs leanSphincs;
    /// yul/LeanSphincsProof.yul: leanSphincs as the verifier of a PROOF frame.
    address leanSphincsProof;
    address internal frameHelper;
    IVerifier leanSphincsVerifier;
    IVerifier ecdsaVerifier;
    IVerifier allOf;
    LeanAccountWith4337 implementation;
    UniversalAccountFactory factory;
    LeanAccount initialImplementation;
    Counter counter;

    address bundler = makeAddr("bundler");
    address payable beneficiary = payable(makeAddr("beneficiary"));
    address payable recipient = payable(makeAddr("recipient"));

    /// The ECDSA key of the default account.
    address alice;
    uint256 aliceKey;

    function setUp() public virtual {
        new Deploy().deployVerifiers();
        frameHelper = _deploy(FrameCode.FRAME_HELPER);
        factory = new UniversalAccountFactory(frameHelper);
        initialImplementation = factory.initialImplementation();
        vm.setNonce(ENTRY_POINT_V09, 1);
        deployCodeTo("EntryPoint.sol:EntryPoint", ENTRY_POINT_V09);
        entryPoint = EntryPoint(payable(ENTRY_POINT_V09));
        leanSphincsProof = address(0x81a3);
        vm.etch(leanSphincsProof, _deploy(FrameCode.LEAN_SPHINCS_PROOF).code);
        ecdsaVerifier = DefaultVerifiers.ECDSA;
        leanSphincsVerifier = DefaultVerifiers.LEAN_SPHINCS;
        allOf = DefaultVerifiers.ALL_OF;
        leanSphincs = LeanSphincsVerifier(address(leanSphincsVerifier)).leanSphincs();
        implementation = new LeanAccountWith4337(entryPoint, frameHelper);
        counter = new Counter();
        (alice, aliceKey) = makeAddrAndKey("alice");
    }

    function _deploy(bytes memory creationCode) internal returns (address deployed) {
        assembly ("memory-safe") {
            deployed := create(0, add(creationCode, 32), mload(creationCode))
        }
        require(deployed.code.length != 0, "deployment failed");
    }

    // ------------------------------------------------------------------ keys and signatures

    /// A leanSphincs key of the test signer, which keeps 2^5 leaves of the top tree: 17,000 hashes to make, and
    /// 8,000 more per signature than a key that keeps them all.
    function _key(string memory label) internal pure returns (LeanSphincsSigner.Key memory) {
        return LeanSphincsSigner.keygen(keccak256(bytes(label)), 5);
    }

    function _publicKey(LeanSphincsSigner.Key memory key) internal pure returns (bytes memory) {
        return abi.encodePacked(key.pkSeed, key.pkRoot);
    }

    function _ecdsa(uint256 privateKey, bytes32 hash) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, hash);
        return abi.encodePacked(r, s, v);
    }

    /// A leanSphincs signature as its verifier takes it: the public key, then the signature.
    function _sphincs(LeanSphincsSigner.Key memory key, bytes32 hash) internal pure returns (bytes memory) {
        return abi.encodePacked(_publicKey(key), key.sign(hash, 0));
    }

    /// The `signature` of a user operation: the index of the signer that signs, then its signature.
    function _by(uint256 signer, bytes memory signature) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(signer), signature);
    }

    /// One member of an AllOf signer.
    function _member(IVerifier verifier, bytes memory key) internal pure returns (bytes memory) {
        return abi.encodePacked(address(verifier), _id(key));
    }

    /// The signature of an AllOf signer: the number of members, the members, then `signatures`, which is the
    /// signature of each member after its length on 2 bytes.
    function _allOf(bytes memory members, bytes memory signatures) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(members.length / 52), members, signatures);
    }

    /// The signer that is all of `members`.
    function _allOfSigner(bytes memory members) internal view returns (IPortableAccountCore.Signer memory) {
        return IPortableAccountCore.Signer({id: keccak256(members), config: 0, authenticator: address(allOf)});
    }

    /// Each signature after its length on 2 bytes: what an AllOf signer takes from its members.
    function _pack(bytes memory a) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(a.length), a);
    }

    function _pack(bytes memory a, bytes memory b) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(a.length), a, uint16(b.length), b);
    }

    function _pack(bytes memory a, bytes memory b, bytes memory c) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(a.length), a, uint16(b.length), b, uint16(c.length), c);
    }

    /// The signature of the one signer of a default account: both signatures, of the key `ecdsaKey` and of `key`.
    function _hybrid(uint256 ecdsaKey, LeanSphincsSigner.Key memory key, bytes32 hash)
        internal
        view
        returns (bytes memory)
    {
        return _by(0, _hybridProof(ecdsaKey, key, hash));
    }

    /// The same without the signer's index: a proof of possession of that signer.
    function _hybridProof(uint256 ecdsaKey, LeanSphincsSigner.Key memory key, bytes32 hash)
        internal
        view
        returns (bytes memory)
    {
        return _allOf(_members(vm.addr(ecdsaKey), key), _pack(_ecdsa(ecdsaKey, hash), _sphincs(key, hash)));
    }

    // ------------------------------------------------------------------ accounts

    function _hybridSigners(address owner, LeanSphincsSigner.Key memory key)
        internal
        view
        returns (IPortableAccountCore.Signer[] memory)
    {
        return DefaultVerifiers.hybridSigners(owner, key.pkSeed, key.pkRoot);
    }

    /// The members of that signer: `owner`'s ECDSA key, then `key`.
    function _members(address owner, LeanSphincsSigner.Key memory key) internal view returns (bytes memory) {
        return DefaultVerifiers.hybridMembers(owner, key.pkSeed, key.pkRoot);
    }

    function _leanSphincsSigners(bytes18 seed, bytes18 root)
        internal
        view
        returns (IPortableAccountCore.Signer[] memory)
    {
        return DefaultVerifiers.leanSphincsSigners(seed, root);
    }

    function _create(IPortableAccountCore.Signer[] memory signers) internal returns (LeanAccountWith4337 account) {
        return _createAs(signers, address(implementation));
    }

    /// A live account fixture, independent of the factory deployment path.
    function _createAs(IPortableAccountCore.Signer[] memory signers, address target)
        internal
        returns (LeanAccountWith4337 account)
    {
        bytes memory init = abi.encodeCall(LeanAccountWith4337.initialize4337, (signers));
        account = LeanAccountWith4337(payable(address(new ERC1967Proxy(target, init))));
        vm.deal(address(account), 10 ether);
    }

    /// Alice's default account: her ECDSA key, then `key`.
    function _aliceAccount(LeanSphincsSigner.Key memory key) internal returns (LeanAccountWith4337) {
        return _create(_hybridSigners(alice, key));
    }

    /// A single key as a signer. `key` is what the tests hold of it: see _id.
    function _signer(IVerifier verifier, bytes memory key) internal pure returns (IPortableAccountCore.Signer memory) {
        return IPortableAccountCore.Signer({id: _id(key), config: 0, authenticator: address(verifier)});
    }

    /// The id of a key: an address of 20 bytes in a word, the hash of a leanSphincs public key of 36 bytes,
    /// and anything else as it is, cut or padded with zeros to a word.
    function _id(bytes memory key) internal pure returns (bytes32) {
        if (key.length == 20) return bytes32(uint256(uint160(bytes20(key))));
        if (key.length == 36) return keccak256(key);
        return bytes32(key);
    }

    function _assertSigners(IPortableAccountCore account, IPortableAccountCore.Signer[] memory expected) internal view {
        IPortableAccountCore.Signer[] memory signers = account.signers();
        assertEq(signers.length, expected.length, "the number of signers");
        for (uint256 i = 0; i < expected.length; i++) {
            assertEq(signers[i].authenticator, expected[i].authenticator, "an authenticator");
            assertEq(signers[i].id, expected[i].id, "an id");
            assertEq(signers[i].config, expected[i].config, "a config");
        }
    }

    // ------------------------------------------------------------------ user operations

    /// A user operation of `sender` at its next nonce, not signed.
    function _op(address sender, bytes memory initCode, bytes memory callData)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = entryPoint.getNonce(sender, 0);
        op.initCode = initCode;
        op.callData = callData;
        // verificationGasLimit (it covers the deployment when there is an initCode) | callGasLimit
        op.accountGasLimits = bytes32((uint256(1_500_000) << 128) | 1_000_000);
        op.preVerificationGas = 150_000;
        // maxPriorityFeePerGas | maxFeePerGas
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
    }

    /// A user operation by which the account calls itself.
    function _selfOp(LeanAccountWith4337 account, bytes memory call)
        internal
        view
        returns (PackedUserOperation memory)
    {
        return _op(address(account), "", abi.encodeCall(BaseAccount.execute, (address(account), 0, call)));
    }

    function _pay(LeanAccountWith4337 account, uint256 amount) internal view returns (PackedUserOperation memory) {
        return _op(address(account), "", abi.encodeCall(BaseAccount.execute, (recipient, amount, "")));
    }

    function _updateSignature(bytes memory update, bytes memory signatures) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes4("BL01"), uint32(update.length), update, signatures);
    }

    /// Check the operation result separately from the outer bundle's success.
    function _handleFailedExecution(PackedUserOperation memory op) internal {
        bytes32 hash = entryPoint.getUserOpHash(op);
        vm.recordLogs();
        _handle(op);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            Vm.Log memory item = logs[i];
            if (
                item.emitter == address(entryPoint) && item.topics[0] == IEntryPoint.UserOperationEvent.selector
                    && item.topics[1] == hash
            ) {
                (, bool success,,) = abi.decode(item.data, (uint256, bool, uint256, uint256));
                assertFalse(success);
                return;
            }
        }
        fail("missing UserOperationEvent");
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
    }

    function _expectFailedOp(string memory reason) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, reason));
    }

    /// The gas of the last call, a handleOps of the one operation `op`, and the bytes of its calldata. Under
    /// `forge test --isolate` the call is a transaction of its own, and the gas is all of it: the 21,000, the
    /// calldata, every first access.
    function _logGas(string memory what, PackedUserOperation memory op) internal {
        uint256 gas = vm.lastCallGas().gasTotalUsed;
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        bytes memory data = abi.encodeCall(entryPoint.handleOps, (ops, beneficiary));
        uint256 zeros;
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] == 0) zeros++;
        }
        emit log_named_uint(string.concat(what, ": gas"), gas);
        emit log_named_uint(string.concat(what, ": calldata bytes"), data.length);
        emit log_named_uint(
            string.concat(what, ": calldata gas (4 a zero byte, 16 another)"), 4 * zeros + 16 * (data.length - zeros)
        );
    }

    /// validateUserOp as the EntryPoint calls it, on a user operation that has only a sender and a signature:
    /// the account reads nothing else of it.
    function _validate(LeanAccountWith4337 account, bytes32 userOpHash, bytes memory signature)
        internal
        returns (uint256 validationData)
    {
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = signature;
        vm.prank(address(entryPoint));
        return account.validateUserOp(op, userOpHash, 0);
    }

    function _flipped(bytes memory data, uint256 at, uint256 bit) internal pure returns (bytes memory out) {
        out = bytes.concat(data);
        out[at] ^= bytes1(uint8(1 << bit));
    }
}
