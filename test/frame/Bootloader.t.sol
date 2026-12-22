// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ThirdScheme, AcceptsEverything} from "./Frames.t.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Bootloader, DEFAULT_ACCOUNT} from "../../src/Bootloader.sol";
import {IFrameVerifier} from "../../src/interfaces/IFrameVerifier.sol";
import {KEY_SLOT} from "../../src/libraries/AccountKey.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {UniversalAccountFactory} from "../../src/UniversalAccountFactory.sol";
import {IPortableAccountCore as Core, SIGNER_STORAGE} from "../../src/interfaces/IPortableAccountCore.sol";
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

    function _assertNative(address sender, address verifier, bytes memory key) private view {
        assertEq(model.pendingDelegate(sender), DEFAULT_ACCOUNT);
        assertEq(vm.load(sender, SIGNER_STORAGE), bytes32(0));
        _assertKey(sender, verifier, key);
    }

    function _assertKey(address sender, address verifier, bytes memory key) private view {
        bytes memory words =
            abi.encodePacked(vm.load(sender, KEY_SLOT), vm.load(sender, bytes32(uint256(KEY_SLOT) + 1)));
        if (key.length > 43) words = bytes.concat(words, vm.load(sender, bytes32(uint256(KEY_SLOT) + 2)));
        assertEq(words, abi.encodePacked(verifier, uint8(key.length), key, new bytes(words.length - 21 - key.length)));
    }

    function _assertNoDeployment(address sender) private view {
        assertEq(model.pendingDelegate(sender), address(0));
        for (uint256 i; i < 3; ++i) {
            assertEq(vm.load(sender, bytes32(uint256(KEY_SLOT) + i)), bytes32(0));
        }
        assertEq(vm.load(sender, SIGNER_STORAGE), bytes32(0));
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
        _assertNative(predicted, leanSphincsProof, initial.key);
        assertEq(predicted.balance, 1 ether);
        model.verifyNative(predicted, APPROVE_EXECUTION_AND_PAYMENT, "");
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
        _assertKey(predicted, leanSphincsProof, initial.key);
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
        _assertKey(predicted, leanSphincsProof, initial.key);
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

    function test_nativeRotationAndSameAddressHandoffThenWalletRotationAndPayment() public {
        _modelInstructions();
        Core.Signer memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        _nativeFrame(initial, 0);
        factory.createNative(initial, 0);
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");

        LeanSphincsSigner.Key memory original = _key("native");
        Core.Signer memory current = _leanSphincsSigner(original.pkSeed, original.pkRoot);
        bytes memory rotate = abi.encodePacked(hex"01", leanSphincsProof, current.key);
        vm.expectPartialRevert(FrameModel.Invalid.selector);
        model.nativeSender(rotate);
        _assertNative(sender, SECP256K1_VERIFIER, abi.encode(alice));

        bytes32 digest = _begin(sender);
        _proveEcdsa(aliceKey, 0, digest);
        _proveLeanSphincs(original, 0, digest);
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");
        model.nativeSender(rotate);
        _assertNative(sender, leanSphincsProof, current.key);

        _proveEcdsa(aliceKey, 0, _begin(sender));
        vm.expectPartialRevert(FrameModel.Invalid.selector);
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");

        // The protocol set-delegate operation switches the very next frame to the wallet.
        // Use Prague dispatch because Forge cannot execute the ECDSA-disabled delegation prefix.
        digest = _begin(sender);
        _proveLeanSphincs(original, 0, digest);
        _proveEcdsa(aliceKey, 0, digest);
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");
        model.nativeSender(abi.encodePacked(hex"00", address(frameCode)));
        vm.etch(sender, abi.encodePacked(hex"ef0100", model.pendingDelegate(sender)));
        // Even a proved key cannot displace the current native key during initialization.
        vm.prank(sender);
        vm.expectRevert(Core.SignerChanged.selector);
        LeanAccountBase(payable(sender)).initialize(initial);
        vm.record();
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccountBase.initialize, (current))));
        (, bytes32[] memory writes) = vm.accesses(sender);
        for (uint256 i; i < writes.length; ++i) {
            assertTrue(writes[i] < KEY_SLOT || uint256(writes[i]) > uint256(KEY_SLOT) + 2, "handoff rewrote the key");
        }
        _assertKey(sender, leanSphincsProof, current.key);
        _assertSigner(Core(sender), current);
        assertEq(Core(sender).updateNonce(), 0);

        LeanSphincsSigner.Key memory replacement = _key("replacement");
        Core.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        digest = _begin(sender);
        _proveLeanSphincs(original, 0, digest);
        _proveLeanSphincs(replacement, 0, digest);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccountBase.setSigner, (next))));
        _assertKey(sender, leanSphincsProof, next.key);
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
        _assertNative(sender, verifier, key);
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");

        assertTrue(vm.revertToState(beforeDeployment));
        _modelInstructions();
        _prepareRoute(sender, verifier, key, abi.encodeCall(factory.createProxy, (initial, 3)));
        assertEq(factory.createProxy(initial, 3), sender);
        _assertKey(sender, verifier, key);
        _assertSigner(Core(sender), initial);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);

        assertTrue(vm.revertToState(beforeDeployment));
        PackedUserOperation memory op = _deployOp(initial, 3, _singleCall(recipient, 1, ""));
        assertEq(op.sender, sender);
        op.signature =
            verifier == SECP256K1_VERIFIER ? _pack(_ecdsa(aliceKey, entryPoint.getUserOpHash(op))) : _pack(hex"01");
        _handle(op);
        assertEq(recipient.balance, 1);
        _assertKey(sender, verifier, key);
        _assertSigner(Core(sender), initial);
    }

    function test_nativeProofLengthIsNotStoredAndShorterRotationLeavesThirdWordAlone() public {
        _modelInstructions();
        address verifier = address(new AcceptsEverything());
        bytes memory key = abi.encode(keccak256("a"), keccak256("b"));
        Core.Signer memory initial = _signer(new ThirdScheme(verifier), key);
        address sender = factory.getAddress(initial, 3);
        _begin(sender);
        // The adapter prefers 32 bytes but the verifier accepts either proof width.
        model.proofFrame40(verifier, key, 0, 0, "");
        _nativeFrame(initial, 3);
        factory.createNative(initial, 3);
        bytes32 last = vm.load(sender, bytes32(uint256(KEY_SLOT) + 2));
        assertNotEq(last, bytes32(0));

        // The next VERIFY can use the 32-byte prefix instead.
        _proveEcdsa(aliceKey, 0, _begin(sender));
        model.proofFrame(verifier, key, 0, "");
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");
        model.nativeSender(abi.encodePacked(hex"01", SECP256K1_VERIFIER, abi.encode(alice)));
        _assertNative(sender, SECP256K1_VERIFIER, abi.encode(alice));
        assertEq(vm.load(sender, bytes32(uint256(KEY_SLOT) + 2)), last);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");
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
        _assertNative(sender, leanSphincsProof, initial.key);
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

    function test_nativeVerifyNeedsEmptyDataAndTheCurrentTransactionProof() public {
        _modelInstructions();
        (Core.Signer memory initial, address sender) = _prepareNative(factory, 0);
        vm.prank(FRAME_ENTRY_POINT);
        factory.createNative(initial, 0);
        vm.expectPartialRevert(FrameModel.Invalid.selector);
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, hex"4334241b");
        vm.expectPartialRevert(FrameModel.ApproveReverts.selector);
        model.verifyNative(sender, 0, "");
        _begin(sender);
        vm.expectPartialRevert(FrameModel.Invalid.selector);
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");
        assertFalse(model.senderApproved());
    }

    function test_nativeVerifyReadsTheCurrentKeySlot() public {
        _modelInstructions();
        (Core.Signer memory initial, address sender) = _prepareNative(factory, 0);
        vm.prank(FRAME_ENTRY_POINT);
        factory.createNative(initial, 0);

        // A valid proof for the originally installed key cannot authorize a different storage value.
        bytes32 first = vm.load(sender, KEY_SLOT);
        vm.store(sender, KEY_SLOT, first ^ bytes32(uint256(1)));
        vm.expectPartialRevert(FrameModel.Invalid.selector);
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");
        assertFalse(model.senderApproved());
        vm.store(sender, KEY_SLOT, first);
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");
        assertTrue(model.senderApproved());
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
