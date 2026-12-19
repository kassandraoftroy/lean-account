// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ThirdScheme, AcceptsEverything} from "./Frames.t.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Bootloader, DEFAULT_ACCOUNT} from "../../src/Bootloader.sol";
import {KEY_SLOT} from "../../src/libraries/AccountKey.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {UniversalAccountFactory} from "../../src/UniversalAccountFactory.sol";
import {IPortableAccountCore as Core, SIGNER_STORAGE} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {FrameModel, ModeledFrameHelper} from "./FrameModel.sol";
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
}

/// Forge cannot install ef0101. Model only the code hash the protocol would deposit after
/// the real constructor requests a delegation and returns empty runtime code.
contract ModelFactory is FrameContextFactory {
    constructor(LeanAccountWith4337 wallet, address helper, FrameModel model_)
        FrameContextFactory(wallet, helper, model_)
    {}

    function _depositedCodeHash(address account) internal view override returns (bytes32) {
        require(account.code.length == 0, "initcode must return empty data");
        address delegate = model.pendingDelegate(account);
        if (delegate == address(0)) return account.codehash;
        return keccak256(abi.encodePacked(hex"ef0101", delegate));
    }
}

contract NativeBootloaderTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function setUp() public override {
        super.setUp();
        factory = new ModelFactory(implementation, frameHelper, model);
    }

    function _modelInstructions() private {
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
    }

    function _single() private view returns (Core.Signer memory initial) {
        initial = _signer(ecdsaVerifier, aliceBytes);
    }

    function _assertNative(address sender, address verifier, bytes memory key) private view {
        assertEq(model.pendingDelegate(sender), DEFAULT_ACCOUNT);
        assertEq(vm.load(sender, SIGNER_STORAGE), bytes32(0));
        _assertKey(sender, verifier, key);
    }

    function _assertKey(address sender, address verifier, bytes memory key) private view {
        bytes memory row = abi.encodePacked(verifier, uint8(key.length), key, new bytes(96 - 21 - key.length));
        assertEq(
            abi.encodePacked(
                vm.load(sender, KEY_SLOT),
                vm.load(sender, bytes32(uint256(KEY_SLOT) + 1)),
                vm.load(sender, bytes32(uint256(KEY_SLOT) + 2))
            ),
            row
        );
    }

    function test_sameAddressAndKeyStorageOnNativeAnd4337() public {
        LeanSphincsSigner.Key memory key = _key("portable");
        Core.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        address predicted = factory.getAddress(initial, 42);
        vm.deal(predicted, 1 ether);
        uint256 beforeDeployment = vm.snapshotState();

        _modelInstructions();
        vm.etch(address(implementation), "");
        vm.etch(address(entryPoint), "");
        _proveLeanSphincs(key, 0, _begin(predicted));
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.createNative(initial, 42), predicted);
        _assertNative(predicted, leanSphincsProof, _publicKey(key));
        assertEq(predicted.balance, 1 ether);

        assertTrue(vm.revertToState(beforeDeployment));
        vm.chainId(block.chainid + 1);
        PackedUserOperation memory op = _deployOp(initial, 42, _singleCall(recipient, 1, ""));
        assertEq(op.sender, predicted);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1);
        assertEq(LeanAccountWith4337(payable(predicted)).implementation(), address(implementation));
        _assertKey(predicted, leanSphincsProof, _publicKey(key));
        _assertSigner(Core(predicted), initial);
    }

    function test_nativeStoresResolvedVerifierAndPaddedEcdsaKey() public {
        _modelInstructions();
        Core.Signer memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.createNative(initial, 0), sender);
        _assertNative(sender, SECP256K1_VERIFIER, abi.encode(alice));
    }

    function test_nativeStoresFull64ByteKeyAcrossThreeSlots() public {
        _modelInstructions();
        address verifier = address(new AcceptsEverything());
        Core.Signer memory initial = _single();
        bytes memory key = abi.encode(keccak256("a"), keccak256("b"));
        initial = _signer(new ThirdScheme(verifier), key);
        address sender = factory.getAddress(initial, 3);
        _begin(sender);
        model.proofFrame(verifier, key, 0, "");
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.createNative(initial, 3), sender);
        _assertNative(sender, verifier, key);
    }

    function test_anotherSenderOrAnApplicationClaimCannotAuthorizeNativeCreation() public {
        _modelInstructions();
        Core.Signer memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        _proveEcdsa(aliceKey, 0, _begin(factory.getAddress(initial, 1)));
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Bootloader.WrongFrameSender.selector);
        factory.createNative(initial, 0);
        _begin(sender);
        bytes32 digest = keccak256("a message");
        _proveEcdsa(aliceKey, digest, digest);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Bootloader.MissingNativeClaim.selector);
        factory.createNative(initial, 0);
        assertEq(sender.code.length, 0);
    }

    function test_failedDelegationRollsBackKeyAndNeverFallsBackToProxy() public {
        _modelInstructions();
        Core.Signer memory initial = _single();
        address sender = factory.getAddress(initial, 0);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        model.setRefuseDelegation(true);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Bootloader.FrameInstructionFailed.selector);
        factory.createNative(initial, 0);
        assertEq(sender.code.length, 0);
        assertEq(vm.load(sender, KEY_SLOT), bytes32(0));
        model.setRefuseDelegation(false);
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.createNative(initial, 0), sender);
    }

    function test_missingIndicatorRevertsEvenWhenHelperReportsSuccess() public {
        UniversalAccountFactory real = new FrameContextFactory(implementation, frameHelper, model);
        _modelInstructions();
        Core.Signer memory initial = _single();
        address sender = real.getAddress(initial, 0);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(UniversalAccountFactory.WrongDelegation.selector);
        real.createNative(initial, 0);
        assertEq(sender.code.length, 0);
    }

    function test_nativeRequiresFrameContextEvenFromFrameEntryPoint() public {
        Core.Signer memory initial = _single();
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(UniversalAccountFactory.NotFrameEntryPoint.selector);
        factory.createNative(initial, 0);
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
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert();
        factory.createNative{gas: 1_000_000}(initial, 0);
        assertEq(sender.code.length, 0);
    }
}
