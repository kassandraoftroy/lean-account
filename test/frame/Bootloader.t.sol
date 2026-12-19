// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ThirdScheme, AcceptsEverything} from "./Frames.t.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Bootloader} from "../../src/Bootloader.sol";
import {IPACEKeystore} from "../../src/interfaces/IPACEKeystore.sol";
import {IFrameVerifier} from "../../src/interfaces/IFrameVerifier.sol";
import {PACE_KEYSTORE, AccountKey} from "../../src/libraries/AccountKey.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {UniversalAccountFactory} from "../../src/UniversalAccountFactory.sol";
import {IPortableAccountCore as Core} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {FrameModel, ModeledFrameHelper, MIMIC_SCA_DELEGATE} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// Invented for this sketch. Assume an always-available, storage-free transaction type query.
/// Only the test harness needs to read a model to supply the answer.
contract FrameContextFactory is UniversalAccountFactory {
    FrameModel immutable model;

    constructor(LeanAccountWith4337 wallet, address helper, FrameModel model_) UniversalAccountFactory(wallet, helper) {
        model = model_;
    }

    function isFrameTransaction() public view override returns (bool) {
        return model.inTransaction();
    }

    function nativeDelegate() public pure override returns (address) {
        return MIMIC_SCA_DELEGATE;
    }
}

/// Forge cannot install ef0101. Model only the code hash the protocol would deposit after
/// the real constructor requests a delegation and returns empty runtime code.
contract ModelFactory is FrameContextFactory {
    constructor(LeanAccountWith4337 wallet, address helper, FrameModel model_)
        FrameContextFactory(wallet, helper, model_)
    {}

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

    function _assertKey(address sender, Core.Signer memory initial, address proofVerifier, uint8 messageLength)
        private
        view
    {
        IPACEKeystore.Key memory row = PACE_KEYSTORE.readKey(sender);
        assertEq(address(row.adapter), address(initial.verifier));
        assertEq(row.keyLength, initial.key.length);
        assertEq(row.proofVerifier, proofVerifier);
        assertEq(row.messageLength, messageLength);
        assertEq(row.key, initial.key);
    }

    function _assertNoDeployment(address sender) private view {
        assertEq(model.pendingDelegate(sender), address(0));
        IPACEKeystore.Key memory row = PACE_KEYSTORE.readKey(sender);
        assertEq(address(row.adapter), address(0));
        assertEq(row.keyLength, 0);
        assertEq(row.proofVerifier, address(0));
        assertEq(row.messageLength, 0);
        assertEq(row.key.length, 0);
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
        assertEq(model.pendingDelegate(predicted), MIMIC_SCA_DELEGATE);
        _assertKey(predicted, initial, leanSphincsProof, 40);
        assertEq(predicted.balance, 1 ether);
        model.verifyNative(predicted, APPROVE_EXECUTION_AND_PAYMENT, "");
        assertTrue(_senderFrame(recipient, 1, ""));
        assertEq(recipient.balance, 1);

        assertTrue(vm.revertToState(beforeDeployment));
        _modelInstructions();
        bytes memory data = abi.encodeCall(factory.createProxyWithFrame, (initial, 42));
        bytes32 digest = keccak256(abi.encode(predicted, address(factory), data));
        model.begin(predicted, digest);
        _proveLeanSphincs(key, 0, digest);
        model.deployFrame(data);
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.createProxyWithFrame(initial, 42), predicted);
        assertEq(model.pendingDelegate(predicted), address(0));
        assertEq(LeanAccountWith4337(payable(predicted)).implementation(), address(implementation));
        _assertKey(predicted, initial, leanSphincsProof, 40);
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
        assertEq(LeanAccountWith4337(payable(predicted)).implementation(), address(implementation));
        _assertKey(predicted, initial, leanSphincsProof, 40);
        _assertSigner(Core(predicted), initial);
    }

    function test_frameProxyRequiresSenderAndTransactionClaim() public {
        _modelInstructions();
        Core.Signer memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        bytes memory data = abi.encodeCall(factory.createProxyWithFrame, (initial, 0));
        _proveEcdsa(aliceKey, 0, _begin(factory.getAddress(initial, 1)));
        model.deployFrame(data);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Bootloader.WrongFrameSender.selector);
        factory.createProxyWithFrame(initial, 0);
        _begin(sender);
        model.deployFrame(data);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Bootloader.MissingNativeClaim.selector);
        factory.createProxyWithFrame(initial, 0);
        _assertNoDeployment(sender);
    }

    function test_nativeKeyIsFixedUntilHandoffThenTheWalletCanRotate() public {
        _modelInstructions();
        (Core.Signer memory initial, address sender) = _prepareNative(factory, 0);
        vm.prank(FRAME_ENTRY_POINT);
        factory.createNative(initial, 0);
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");
        IPACEKeystore.Key memory row = PACE_KEYSTORE.readKey(sender);
        row.key[0] ^= 0x01;
        assertFalse(_senderFrame(address(PACE_KEYSTORE), 0, abi.encodeCall(IPACEKeystore.setKey, (row))));
        _assertKey(sender, initial, leanSphincsProof, 40);

        // Model the protocol's set-delegate operation. Use Prague dispatch for the new wallet
        // because Forge cannot execute the proposed ECDSA-disabled delegation prefix.
        LeanSphincsSigner.Key memory original = _key("native");
        _proveLeanSphincs(original, 0, _begin(sender));
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");
        vm.etch(sender, abi.encodePacked(hex"ef0100", address(frameCode)));
        vm.record();
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccountBase.initialize, (initial))));
        (, bytes32[] memory writes) = vm.accesses(address(PACE_KEYSTORE));
        assertEq(writes.length, 0, "handoff rewrote the PACE row");
        _assertSigner(Core(sender), initial);
        assertEq(Core(sender).updateNonce(), 0);

        LeanSphincsSigner.Key memory replacement = _key("replacement");
        Core.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        bytes32 digest = _begin(sender);
        _proveLeanSphincs(original, 0, digest);
        _proveLeanSphincs(replacement, 0, digest);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccountBase.setSigner, (next))));
        _assertKey(sender, next, leanSphincsProof, 40);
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
        factory.createProxyWithFrame(initial, 0);
        _assertNoDeployment(sender);
        model.deployFrame(abi.encodeCall(factory.create4337, (initial, 0)));
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Bootloader.UnknownFrameDeployment.selector);
        factory.createProxyWithFrame(initial, 0);
        model.deployFrame(abi.encodeCall(factory.createProxyWithFrame, (initial, 0)));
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
        model.deployFrame(abi.encodeCall(factory.createProxyWithFrame, (initial, 0)));
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSignature("ERC1967InvalidImplementation(address)", address(implementation)));
        factory.createProxyWithFrame(initial, 0);
        _assertNoDeployment(sender);
    }

    function test_nativeRejectsEcdsaEvenWithItsTransactionClaim() public {
        _modelInstructions();
        Core.Signer memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        _nativeFrame(initial, 0);
        vm.expectRevert(Bootloader.UnsupportedNativeKey.selector);
        factory.createNative(initial, 0);
        _assertNoDeployment(sender);
    }

    function test_otherProofSchemesRemainAvailableOnTheProxyOnly() public {
        _modelInstructions();
        address verifier = address(new AcceptsEverything());
        bytes memory key = abi.encode(keccak256("a"), keccak256("b"));
        Core.Signer memory initial = _signer(new ThirdScheme(verifier), key);
        address sender = factory.getAddress(initial, 3);
        _begin(sender);
        model.proofFrame(verifier, key, 0, "");
        _nativeFrame(initial, 3);
        vm.expectRevert(Bootloader.UnsupportedNativeKey.selector);
        factory.createNative(initial, 3);
        _assertNoDeployment(sender);
        _begin(sender);
        model.proofFrame(verifier, key, 0, "");
        model.deployFrame(abi.encodeCall(factory.createProxyWithFrame, (initial, 3)));
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.createProxyWithFrame(initial, 3), sender);
        _assertKey(sender, initial, verifier, 32);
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
        assertEq(model.pendingDelegate(sender), MIMIC_SCA_DELEGATE);
        _assertKey(sender, initial, leanSphincsProof, 40);
    }

    function test_missingKeystoreNeverFallsBackToLocalStorage() public {
        _modelInstructions();
        (Core.Signer memory initial, address sender) = _prepareNative(factory, 0);
        vm.etch(address(PACE_KEYSTORE), "");
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Bootloader.NativeUnavailable.selector);
        factory.createNative(initial, 0);
        assertEq(sender.code.length, 0);
        assertEq(model.pendingDelegate(sender), address(0));
    }

    function test_wrongKeystoreRecordRevertsCreation() public {
        _modelInstructions();
        (Core.Signer memory initial, address sender) = _prepareNative(factory, 0);
        IPACEKeystore.Key memory wrong = IPACEKeystore.Key({
            adapter: initial.verifier,
            keyLength: 40,
            proofVerifier: leanSphincsProof,
            messageLength: 40,
            key: new bytes(40)
        });
        vm.mockCall(address(PACE_KEYSTORE), abi.encodeCall(IPACEKeystore.readKey, (sender)), abi.encode(wrong));
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(AccountKey.WrongRegisteredKey.selector);
        factory.createNative(initial, 0);
        vm.clearMockedCalls();
        _assertNoDeployment(sender);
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
        vm.expectRevert(Bootloader.UnsupportedNativeKey.selector);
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

    function test_nativeVerifyReadsTheCurrentKeystoreRow() public {
        _modelInstructions();
        (Core.Signer memory initial, address sender) = _prepareNative(factory, 0);
        vm.prank(FRAME_ENTRY_POINT);
        factory.createNative(initial, 0);

        // Keep the original proof in scope and change only the key returned by PACE.
        IPACEKeystore.Key memory row = PACE_KEYSTORE.readKey(sender);
        row.key[0] ^= 0x01;
        vm.mockCall(address(PACE_KEYSTORE), abi.encodeCall(IPACEKeystore.readKey, (sender)), abi.encode(row));
        vm.expectPartialRevert(FrameModel.Invalid.selector);
        model.verifyNative(sender, APPROVE_EXECUTION_AND_PAYMENT, "");
        assertFalse(model.senderApproved());
        vm.clearMockedCalls();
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
        vm.expectRevert(UniversalAccountFactory.NotFrameEntryPoint.selector);
        factory.createProxyWithFrame(initial, 0);
        assertEq(factory.getAddress(initial, 0).code.length, 0);
    }

    function test_frameCannotUseSenderCreatorToActivateAProxy() public {
        Core.Signer memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        _begin(sender);
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(UniversalAccountFactory.Nested4337Deployment.selector);
        factory.create4337(initial, 0);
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
