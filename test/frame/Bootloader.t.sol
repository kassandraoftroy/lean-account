// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ThirdScheme, AcceptsEverything} from "./Frames.t.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {Bootloader} from "../../src/Bootloader.sol";
import {IFrameVerifier} from "../../src/interfaces/IFrameVerifier.sol";
import {IPACEKeystore, IKeyUpdateGuard, DEFAULT_PQ_ACCOUNT_DELEGATE} from "../../src/interfaces/IPACEKeystore.sol";
import {PACE_KEYSTORE, PACE_STORAGE} from "../../src/libraries/AccountKey.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {UniversalAccountFactory} from "../../src/UniversalAccountFactory.sol";
import {IPortableAccountCore as Core} from "../../src/interfaces/IPortableAccountCore.sol";
import {DefaultAccount} from "../fixtures/DefaultAccount.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {FrameModel, ModeledFrameHelper} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// Invented for this sketch. Assume an always-available, storage-free transaction type query.
/// Only the test harness needs to read a model to supply the answer.
contract FrameContextFactory is UniversalAccountFactory {
    FrameModel immutable model;

    constructor(LeanAccount wallet, address helper, FrameModel model_) UniversalAccountFactory(wallet, helper) {
        model = model_;
    }

    function isFrameTransaction() public view override returns (bool) {
        return model.inTransaction();
    }

    function nativeDelegate() public pure virtual override returns (address) {
        return DEFAULT_PQ_ACCOUNT_DELEGATE;
    }
}

contract UnassignedFactory is FrameContextFactory {
    constructor(LeanAccount wallet, address helper, FrameModel model_) FrameContextFactory(wallet, helper, model_) {}

    function nativeDelegate() public pure override returns (address) {
        return address(0);
    }
}

/// Forge cannot install ef0101. Model only the code hash the protocol would deposit after
/// the real constructor requests a delegation and returns empty runtime code.
contract ModelFactory is FrameContextFactory {
    constructor(LeanAccount wallet, address helper, FrameModel model_) FrameContextFactory(wallet, helper, model_) {}

    function _depositedCodeHash(address account) internal view override returns (bytes32) {
        address delegate = model.pendingDelegate(account);
        if (delegate == address(0)) return account.codehash;
        require(account.code.length == 0, "initcode must return empty data");
        return keccak256(abi.encodePacked(hex"ef0101", delegate));
    }
}

contract FrameBootloaderTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function setUp() public override {
        super.setUp();
        factory = new ModelFactory(implementation, frameHelper, model);
        // Run the EIPs#12993 Solidity implementation with modeled opcodes, including APPROVE.
        deployCodeTo(
            type(DefaultAccount).name,
            abi.encode(address(PACE_KEYSTORE), address(new ModeledFrameHelper(model))),
            DEFAULT_PQ_ACCOUNT_DELEGATE
        );
    }

    function _modelInstructions() private {
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
    }

    function _nativeFrame(Core.Signer memory initial, uint256 index) private {
        model.deployFrame(abi.encodeCall(factory.createNative, (initial, index)));
        vm.prank(FRAME_ENTRY_POINT);
    }

    function _single() private view returns (Core.Signer memory initial) {
        initial = _signer(ecdsaVerifier, aliceBytes);
    }

    function _prepareNative(UniversalAccountFactory deployer, uint256 index)
        private
        returns (Core.Signer memory initial, address sender)
    {
        LeanSphincsSigner.Key memory key = _key("native");
        initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        sender = deployer.getAddress(initial, index);
        bytes memory data = abi.encodeCall(deployer.createNative, (initial, index));
        bytes32 digest = keccak256(abi.encode(sender, address(deployer), data));
        model.begin(sender, digest);
        _proveLeanSphincs(key, 0, digest);
        model.deployFrame(data);
    }

    function _ecdsaData() private view returns (bytes memory) {
        return abi.encodePacked(ecdsaVerifier, SECP256K1_VERIFIER, hex"2020", abi.encode(alice));
    }

    function _pqData(Core.Signer memory signer) private view returns (bytes memory) {
        return abi.encodePacked(signer.verifier, leanSphincsProof, hex"2828", signer.key);
    }

    function _id(bytes memory data) private pure returns (bytes32) {
        return keccak256(Bytes.slice(data, 20));
    }

    /// Forge rejects the proposed ef0101 marker. Use Prague dispatch for the same CALL context.
    function _verifyNative(address sender, uint256 flags, bytes memory data) private returns (bool ok) {
        assertEq(model.pendingDelegate(sender), DEFAULT_PQ_ACCOUNT_DELEGATE);
        if (sender.code.length == 0) vm.etch(sender, abi.encodePacked(hex"ef0100", DEFAULT_PQ_ACCOUNT_DELEGATE));
        model.verifyFrame(flags);
        vm.prank(FRAME_ENTRY_POINT);
        (ok,) = sender.call(data);
        assertEq(model.senderApproved(), ok);
        assertEq(model.payer(), ok ? sender : address(0));
    }

    function _assertNative(address sender, bytes memory data) private view {
        assertEq(model.pendingDelegate(sender), DEFAULT_PQ_ACCOUNT_DELEGATE);
        assertEq(vm.load(sender, PACE_STORAGE), bytes32(0));
        _assertKey(sender, data);
    }

    function _assertKey(address sender, bytes memory data) private view {
        assertEq(PACE_KEYSTORE.rowCount(sender), 1);
        _assertRow(sender, _id(data), address(bytes20(data)));
    }

    function _assertNoDeployment(address sender) private view {
        assertEq(model.pendingDelegate(sender), address(0));
        assertEq(PACE_KEYSTORE.rowCount(sender), 0);
        assertEq(vm.load(sender, PACE_STORAGE), bytes32(0));
        assertEq(sender.code.length, 0);
    }

    function test_sameAddressAndKeyOnAllThreeRoutes() public {
        LeanSphincsSigner.Key memory key = _key("native");
        Core.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        address predicted = factory.getAddress(initial, 42);
        vm.deal(predicted, 1 ether);
        uint256 beforeDeployment = vm.snapshotState();

        _modelInstructions();
        vm.etch(address(implementation), "");
        vm.etch(address(entryPoint), "");
        _prepareNative(factory, 42);
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.createNative(initial, 42), predicted);
        _assertNative(predicted, _pqData(initial));
        assertEq(predicted.balance, 1 ether);
        assertTrue(_verifyNative(predicted, APPROVE_EXECUTION_AND_PAYMENT, _pqData(initial)));
        assertTrue(_senderFrame(recipient, 1, ""));
        assertEq(recipient.balance, 1);

        assertTrue(vm.revertToState(beforeDeployment));
        _modelInstructions();
        bytes memory data = abi.encodeCall(factory.createProxy, (initial, 42));
        bytes32 digest = keccak256(abi.encode(predicted, address(factory), data));
        model.begin(predicted, digest);
        _proveLeanSphincs(key, 0, digest);
        model.deployFrame(data);
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.createProxy(initial, 42), predicted);
        assertEq(model.pendingDelegate(predicted), address(0));
        assertEq(LeanAccount(payable(predicted)).implementation(), address(implementation));
        _assertKey(predicted, _pqData(initial));
        _assertSigner(Core(predicted), initial);
        // The same proof authorizes VERIFY and the first SENDER action on the new proxy.
        _verify(predicted, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1, ""));
        assertEq(recipient.balance, 1);
        bytes32 proxyHash = predicted.codehash;

        // The proxy created by a Frame already accepts ordinary UserOperations.
        PackedUserOperation memory payment = _op(predicted, "", _singleCall(recipient, 1, ""));
        payment.signature = _pack(key.sign(entryPoint.getUserOpHash(payment), 0));
        _handle(payment);
        assertEq(recipient.balance, 2);

        assertTrue(vm.revertToState(beforeDeployment));
        vm.chainId(block.chainid + 1);
        PackedUserOperation memory op = _deployOp(initial, 42, _singleCall(recipient, 1, ""));
        assertEq(op.sender, predicted);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1);
        assertEq(predicted.codehash, proxyHash);
        assertEq(LeanAccount(payable(predicted)).implementation(), address(implementation));
        _assertKey(predicted, _pqData(initial));
        _assertSigner(Core(predicted), initial);
    }

    function test_frameProxyRequiresSenderAndTransactionClaim() public {
        _modelInstructions();
        Core.Signer memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        bytes memory data = abi.encodeCall(factory.createProxy, (initial, 0));
        _proveEcdsa(aliceKey, 0, _begin(factory.getAddress(initial, 1)));
        model.deployFrame(data);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Bootloader.WrongFrameSender.selector);
        factory.createProxy(initial, 0);
        _begin(sender);
        model.deployFrame(data);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Bootloader.MissingNativeClaim.selector);
        factory.createProxy(initial, 0);
        _assertNoDeployment(sender);
    }

    function test_samePqMessageProofOnProxyAndDefaultAccount() public {
        _modelInstructions();
        LeanSphincsSigner.Key memory key = _key("native");
        Core.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        bytes32 hash = keccak256("application message");
        uint256 beforeDeployment = vm.snapshotState();

        vm.prank(address(entryPoint.senderCreator()));
        address sender = factory.createProxy(initial, 0);
        bytes32 digest = LeanAccount(payable(sender)).messageHash(hash);
        bytes memory proof = key.sign(digest, 0);
        _begin(bundler);
        model.proofFrame40(leanSphincsProof, initial.key, digest, 0, proof);
        assertEq(IERC1271(sender).isValidSignature(hash, hex"01"), IERC1271.isValidSignature.selector);

        assertTrue(vm.revertToState(beforeDeployment));
        _prepareNative(factory, 0);
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.createNative(initial, 0), sender);
        assertTrue(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, _pqData(initial)));
        bytes memory envelope = abi.encodePacked(bytes20(0), _pqData(initial));
        // The deployment proof does not authorize an application message.
        assertEq(IERC1271(sender).isValidSignature(hash, envelope), bytes4(0xffffffff));
        _begin(bundler);
        model.proofFrame40(leanSphincsProof, initial.key, digest, 0, proof);
        assertEq(IERC1271(sender).isValidSignature(hash, envelope), IERC1271.isValidSignature.selector);
        assertEq(IERC1271(sender).isValidSignature(bytes32(0), envelope), bytes4(0xffffffff));
        assertFalse(model.senderApproved());
    }

    function test_nativeRotationAndSameAddressHandoffThenWalletRotationAndPayment() public {
        _modelInstructions();
        Core.Signer memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        _nativeFrame(initial, 0);
        factory.createNative(initial, 0);
        assertTrue(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, _ecdsaData()));

        LeanSphincsSigner.Key memory original = _key("native");
        Core.Signer memory current = _leanSphincsSigner(original.pkSeed, original.pkRoot);
        bytes memory rotate = abi.encodePacked(bytes4(keccak256("register(bytes)")), _pqData(current));
        // Only the mock keystore's recognition of ef0101 is missing under Prague dispatch.
        vm.mockCall(sender, abi.encodeCall(IKeyUpdateGuard.isKeyUpdateAuthorized, ()), abi.encode(true));
        assertFalse(_senderFrame(sender, 0, rotate), "missing incoming proof");
        _assertNative(sender, _ecdsaData());

        bytes32 digest = _begin(sender);
        _proveEcdsa(aliceKey, 0, digest);
        _proveLeanSphincs(original, 0, digest);
        assertTrue(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, _ecdsaData()));
        assertTrue(_senderFrame(sender, 0, rotate));
        vm.clearMockedCalls();
        _assertNative(sender, _pqData(current));
        _assertRow(sender, _id(_ecdsaData()), address(0));

        _proveEcdsa(aliceKey, 0, _begin(sender));
        assertFalse(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, _ecdsaData()));

        // Switch the very next frame to the wallet.
        digest = _begin(sender);
        _proveLeanSphincs(original, 0, digest);
        _proveEcdsa(aliceKey, 0, digest);
        assertTrue(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, _pqData(current)));
        // The real contract correctly rejects Prague's marker. Model only the 7851 transition.
        bytes memory change = abi.encodePacked(bytes4(keccak256("setDelegate(address)")), address(frameCode));
        assertFalse(_senderFrame(sender, 0, change), "ef0100 cannot retire ECDSA");
        vm.prank(sender);
        model.setSelfDelegate(address(frameCode));
        vm.etch(sender, abi.encodePacked(hex"ef0100", model.pendingDelegate(sender)));
        // Even a proved key cannot displace the current native key during initialization.
        vm.prank(sender);
        vm.expectRevert(Core.SignerChanged.selector);
        LeanAccountBase(payable(sender)).initialize(initial);
        vm.record();
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccountBase.initialize, (current))));
        (, bytes32[] memory writes) = vm.accesses(address(PACE_KEYSTORE));
        assertEq(writes.length, 0, "handoff rewrote the key");
        _assertKey(sender, _pqData(current));
        _assertSigner(Core(sender), current);
        assertEq(Core(sender).updateNonce(), 0);

        LeanSphincsSigner.Key memory replacement = _key("replacement");
        Core.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        digest = _begin(sender);
        _proveLeanSphincs(original, 0, digest);
        _proveLeanSphincs(replacement, 0, digest);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccountBase.setSigner, (next))));
        _assertKey(sender, _pqData(next));
        _assertSigner(Core(sender), next);
        assertEq(Core(sender).updateNonce(), 1);
        vm.deal(sender, 1 ether);
        PackedUserOperation memory payment = _op(sender, "", _singleCall(recipient, 1, ""));
        payment.signature = _pack(replacement.sign(entryPoint.getUserOpHash(payment), 0));
        _handle(payment);
        assertEq(recipient.balance, 1);
    }

    function test_frameRejectsUnknownOrMismatchedDeploymentSelector() public {
        _modelInstructions();
        (Core.Signer memory initial, address sender) = _prepareNative(factory, 0);
        // Even a malformed trace must fail closed instead of selecting the proxy by default.
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(UniversalAccountFactory.UnexpectedAccountCode.selector);
        factory.createProxy(initial, 0);
        _assertNoDeployment(sender);
        model.deployFrame(hex"deadbeef");
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Bootloader.UnknownFrameDeployment.selector);
        factory.createProxy(initial, 0);
        model.deployFrame(abi.encodeCall(factory.createProxy, (initial, 0)));
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(UniversalAccountFactory.WrongDelegation.selector);
        factory.createNative(initial, 0);
        _assertNoDeployment(sender);
    }

    function test_frameProxyRequiresTheImplementationAndNeverFallsBackToNative() public {
        _modelInstructions();
        Core.Signer memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        vm.etch(address(implementation), "");
        _proveEcdsa(aliceKey, 0, _begin(sender));
        model.deployFrame(abi.encodeCall(factory.createProxy, (initial, 0)));
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSignature("ERC1967InvalidImplementation(address)", address(implementation)));
        factory.createProxy(initial, 0);
        _assertNoDeployment(sender);
    }

    function test_paddedEcdsaAccountKeyOnAllThreeRoutes() public {
        _checkRoutes(_single(), SECP256K1_VERIFIER, abi.encode(alice));
    }

    function test_full64ByteAccountKeyOnAllThreeRoutes() public {
        address verifier = address(new AcceptsEverything());
        bytes memory key = abi.encode(keccak256("a"), keccak256("b"));
        _checkRoutes(_signer(new ThirdScheme(verifier), key), verifier, key);
    }

    function _prepareRoute(address sender, address verifier, bytes memory key, bytes memory data) private {
        bytes32 digest = keccak256(abi.encode(sender, address(factory), data));
        model.begin(sender, digest);
        if (verifier == SECP256K1_VERIFIER) _proveEcdsa(aliceKey, 0, digest);
        else model.proofFrame(verifier, key, 0, "");
        model.deployFrame(data);
        vm.prank(FRAME_ENTRY_POINT);
    }

    /// The ECDSA adapter pads a 20-byte signer. ThirdScheme preserves all 64 bytes.
    function _checkRoutes(Core.Signer memory initial, address verifier, bytes memory key) private {
        address sender = factory.getAddress(initial, 3);
        vm.deal(sender, 1 ether);
        uint256 beforeDeployment = vm.snapshotState();
        _modelInstructions();
        _prepareRoute(sender, verifier, key, abi.encodeCall(factory.createNative, (initial, 3)));
        assertEq(factory.createNative(initial, 3), sender);
        bytes memory data = abi.encodePacked(initial.verifier, verifier, uint8(key.length), uint8(32), key);
        _assertNative(sender, data);
        assertTrue(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, data));

        assertTrue(vm.revertToState(beforeDeployment));
        _modelInstructions();
        _prepareRoute(sender, verifier, key, abi.encodeCall(factory.createProxy, (initial, 3)));
        assertEq(factory.createProxy(initial, 3), sender);
        _assertKey(sender, data);
        _assertSigner(Core(sender), initial);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);

        assertTrue(vm.revertToState(beforeDeployment));
        PackedUserOperation memory op = _deployOp(initial, 3, _singleCall(recipient, 1, ""));
        assertEq(op.sender, sender);
        op.signature =
            verifier == SECP256K1_VERIFIER ? _pack(_ecdsa(aliceKey, entryPoint.getUserOpHash(op))) : _pack(hex"01");
        _handle(op);
        assertEq(recipient.balance, 1);
        _assertKey(sender, data);
        _assertSigner(Core(sender), initial);
    }

    function test_nativeRequiresTheExactRegisteredEntryEvenIfVerifierSupportsBothWidths() public {
        _modelInstructions();
        address verifier = address(new AcceptsEverything());
        bytes memory key = abi.encode(keccak256("a"), keccak256("b"));
        Core.Signer memory initial = _signer(new ThirdScheme(verifier), key);
        address sender = factory.getAddress(initial, 3);
        _begin(sender);
        model.proofFrame40(verifier, key, 0, 0, "");
        _nativeFrame(initial, 3);
        vm.expectRevert(Bootloader.MissingNativeClaim.selector);
        factory.createNative(initial, 3);
        _assertNoDeployment(sender);

        _begin(sender);
        model.proofFrame(verifier, key, 0, "");
        _nativeFrame(initial, 3);
        factory.createNative(initial, 3);
        bytes memory data = abi.encodePacked(initial.verifier, verifier, hex"4020", key);
        _assertNative(sender, data);

        _begin(sender);
        model.proofFrame40(verifier, key, 0, 0, "");
        // Right row but wrong proof width.
        assertFalse(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, data));
        // Right proof width but wrong row ID.
        bytes memory other = abi.encodePacked(initial.verifier, verifier, hex"4028", key);
        assertFalse(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, other));
        assertFalse(model.senderApproved());
    }

    function test_anotherSenderOrAnApplicationClaimCannotAuthorizeNativeCreation() public {
        _modelInstructions();
        LeanSphincsSigner.Key memory key = _key("native");
        Core.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        address sender = factory.getAddress(initial, 0);
        _proveLeanSphincs(key, 0, _begin(factory.getAddress(initial, 1)));
        _nativeFrame(initial, 0);
        vm.expectRevert(Bootloader.WrongFrameSender.selector);
        factory.createNative(initial, 0);
        _begin(sender);
        bytes32 digest = keccak256("a message");
        _proveLeanSphincs(key, digest, digest);
        _nativeFrame(initial, 0);
        vm.expectRevert(Bootloader.MissingNativeClaim.selector);
        factory.createNative(initial, 0);
        _assertNoDeployment(sender);
    }

    function test_failedDelegationRollsBackKeyAndNeverFallsBackToProxy() public {
        _modelInstructions();
        (Core.Signer memory initial, address sender) = _prepareNative(factory, 0);
        model.setRefuseDelegation(true);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Bootloader.FrameInstructionFailed.selector);
        factory.createNative(initial, 0);
        _assertNoDeployment(sender);
        model.setRefuseDelegation(false);
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.createNative(initial, 0), sender);
        _assertNative(sender, _pqData(initial));
    }

    function test_nativeAdapterCannotSubstituteAnotherProvedKey() public {
        _modelInstructions();
        LeanSphincsSigner.Key memory original = _key("original");
        Core.Signer memory initial = _leanSphincsSigner(original.pkSeed, original.pkRoot);
        address sender = factory.getAddress(initial, 0);
        LeanSphincsSigner.Key memory other = _key("other");
        _proveLeanSphincs(other, 0, _begin(sender));
        vm.mockCall(
            address(initial.verifier),
            abi.encodeCall(IFrameVerifier.frameClaim, (initial.key)),
            abi.encode(leanSphincsProof, uint8(40), _publicKey(other))
        );
        _nativeFrame(initial, 0);
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidKey.selector, initial.verifier, initial.key));
        factory.createNative(initial, 0);
        _assertNoDeployment(sender);
    }

    function test_nativeVerifyNeedsTheExactKeyDataAndTheCurrentTransactionProof() public {
        _modelInstructions();
        (Core.Signer memory initial, address sender) = _prepareNative(factory, 0);
        vm.prank(FRAME_ENTRY_POINT);
        factory.createNative(initial, 0);
        bytes memory data = _pqData(initial);
        assertFalse(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, ""));
        assertFalse(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, bytes.concat(data, hex"00")));
        bytes memory other = abi.encodePacked(ecdsaVerifier, leanSphincsProof, hex"2828", initial.key);
        assertFalse(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, other));
        assertFalse(_verifyNative(sender, 0, data));
        _begin(sender);
        assertFalse(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, data));
        assertFalse(model.senderApproved());
    }

    function test_nativeVerifyReadsOnlyTheMatchingKeystoreRowAndNeverCallsTheAdapter() public {
        _modelInstructions();
        (Core.Signer memory initial, address sender) = _prepareNative(factory, 0);
        vm.prank(FRAME_ENTRY_POINT);
        factory.createNative(initial, 0);
        bytes memory data = _pqData(initial);
        address store = address(PACE_KEYSTORE);
        bytes memory lookup = abi.encodeCall(IPACEKeystore.signer, (sender, _id(data)));
        vm.mockCall(store, lookup, abi.encode(bytes12(uint96(1)), address(initial.verifier)));
        assertFalse(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, data), "nonzero config");
        vm.mockCall(store, lookup, abi.encode(bytes32(0)));
        assertFalse(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, data), "short response");
        vm.clearMockedCalls();

        vm.etch(address(initial.verifier), "");
        vm.expectCall(store, lookup, 1);
        vm.record();
        assertTrue(_verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, data));
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(store);
        assertEq(reads.length, 1);
        assertEq(writes.length, 0);
    }

    function test_unassignedNativeDelegateRevertsBeforeRegistration() public {
        UniversalAccountFactory unassigned = new UnassignedFactory(implementation, frameHelper, model);
        _modelInstructions();
        (Core.Signer memory initial, address sender) = _prepareNative(unassigned, 0);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Bootloader.NativeUnavailable.selector);
        unassigned.createNative(initial, 0);
        _assertNoDeployment(sender);
    }

    function test_missingIndicatorRevertsEvenWhenHelperReportsSuccess() public {
        UniversalAccountFactory real = new FrameContextFactory(implementation, frameHelper, model);
        _modelInstructions();
        (Core.Signer memory initial, address sender) = _prepareNative(real, 0);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(UniversalAccountFactory.WrongDelegation.selector);
        real.createNative(initial, 0);
        _assertNoDeployment(sender);
    }

    function test_bothFrameRoutesRequireContextEvenFromFrameEntryPoint() public {
        Core.Signer memory initial = _single();
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(UniversalAccountFactory.NotFrameEntryPoint.selector);
        factory.createNative(initial, 0);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(UniversalAccountFactory.NotSenderCreator.selector);
        factory.createProxy(initial, 0);
        assertEq(factory.getAddress(initial, 0).code.length, 0);
    }

    function test_frameCannotUseSenderCreatorToActivateAProxy() public {
        Core.Signer memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        _begin(sender);
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(UniversalAccountFactory.NotFrameEntryPoint.selector);
        factory.createProxy(initial, 0);
        assertEq(sender.code.length, 0);
    }

    function test_noFrameInstructionsCannotDeployEvenFromEntryPointAddress() public {
        Core.Signer memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        _begin(sender);
        _nativeFrame(initial, 0);
        vm.expectRevert();
        factory.createNative{gas: 1_000_000}(initial, 0);
        assertEq(sender.code.length, 0);
    }
}
