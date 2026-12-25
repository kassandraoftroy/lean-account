// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {LeanAccount4337} from "../../src/LeanAccount4337.sol";
import {DefaultAccount} from "../../src/libraries/DefaultAccount.sol";
import {UniversalAccountFactory, UniversalAccountDeployment} from "../../src/UniversalAccountFactory.sol";
import {IPortableAccountCore} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {FrameModel} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// Foundry does not deposit the EIP-7851 indicator on return from initcode. Model just that
/// step after running the real CREATE2 and constructor, before the factory checks the result.
contract DepositModelFactory is UniversalAccountFactory {
    FrameModel immutable model;

    constructor(LeanAccount4337 wallet, address helper, FrameModel model_) UniversalAccountFactory(wallet, helper) {
        model = model_;
    }

    function _depositedCodeHash(address account) internal view override returns (bytes32) {
        address delegate = model.pendingDelegate(account);
        require(delegate != address(0) && account.code.length == 0, "missing or invalid pending delegation");
        return keccak256(abi.encodePacked(hex"ef0101", delegate));
    }
}

contract FrameFactoryTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function setUp() public override {
        super.setUp();
        vm.mockCall(
            DefaultAccount.DELEGATE,
            abi.encodeCall(IERC165.supportsInterface, (type(IERC165).interfaceId)),
            abi.encode(true)
        );
    }

    function test_defaultDeploymentRequiresThePrecompileButProxyDoesNot() public {
        vm.clearMockedCalls();
        IPortableAccountCore.Signer memory initial = _signer(frameEcdsa, aliceBytes);
        address sender = factory.getAddress(initial, 0);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(DefaultAccount.DefaultAccountUnavailable.selector);
        factory.createAccount(initial, 0);
        _assertNoSigner(sender);
        assertEq(model.pendingDelegate(sender), address(0));

        vm.prank(address(entryPoint.senderCreator()));
        assertEq(factory.createAccount(initial, 0), sender);
        _assertSigner(LeanAccount4337(payable(sender)), initial);
    }

    function test_factoryRequiresThePinnedFrameHelper() public {
        vm.expectRevert(UniversalAccountFactory.InvalidFrameHelper.selector);
        new UniversalAccountFactory(implementation, recipient);
        vm.expectRevert(UniversalAccountFactory.InvalidFrameHelper.selector);
        new UniversalAccountFactory(implementation, address(counter));
    }

    function test_defaultOnFramesAndFirstUserOpOnAnotherChainUseTheSameAddress() public {
        UniversalAccountFactory universal = new DepositModelFactory(implementation, frameHelper, model);
        factory = universal;
        LeanSphincsSigner.Key memory key = _key("first payment");
        IPortableAccountCore.Signer memory initial = _signer(framePq, _publicKey(key));
        address sender = universal.getAddress(initial, 42);
        bytes memory factoryData = abi.encodeCall(universal.createAccount, (initial, 42));
        vm.deal(sender, 2 ether);
        uint256 beforeDeployment = vm.snapshotState();

        _proveLeanSphincs(key, 0, _begin(sender));
        vm.expectCall(address(universal), factoryData);
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(universal.createAccount(initial, 42), sender);
        assertEq(model.pendingDelegate(sender), DefaultAccount.DELEGATE);
        assertNotEq(model.pendingDelegate(sender), address(0x8141));
        assertEq(universal.creationHelper(), address(0));
        bytes32 slot = bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1);
        assertEq(vm.load(sender, slot), bytes32(0));

        // The modeled native VERIFY frame reuses the constructor's claim without another proof.
        assertEq(_transactionSigner(sender, initial), keccak256(initial.key));
        (uint256 all, uint256 full) = keystore.signerCount(sender);
        assertEq(all, 1);
        assertEq(full, 1);
        _begin(sender);
        assertEq(_transactionSigner(sender, initial), bytes32(0), "proof expired");

        // Rewind both deployment and modeled instructions before switching chains.
        assertTrue(vm.revertToStateAndDelete(beforeDeployment));
        vm.chainId(block.chainid + 1);
        assertEq(sender.code.length, 0);
        _assertNoSigner(sender);
        PackedUserOperation memory op = _deployOp(initial, 42, _singleCall(recipient, 1 ether, ""));
        assertEq(op.sender, sender);
        assertEq(op.initCode, abi.encodePacked(address(universal), factoryData));
        op.signature = _auth(initial, key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        LeanAccount4337 account = LeanAccount4337(payable(sender));
        assertGt(sender.code.length, 23);
        assertEq(vm.load(sender, slot), bytes32(uint256(uint160(address(implementation)))));
        assertEq(account.implementation(), address(implementation));
        assertEq(address(account.keystore()), address(keystore));
        _assertSigner(account, initial);
        assertEq(recipient.balance, 1 ether);
    }

    function test_senderCreatorSelectsProxyEvenWithAMatchingFrameSender() public {
        IPortableAccountCore.Signer memory initial = _signer(frameEcdsa, aliceBytes);
        address sender = factory.getAddress(initial, 0);
        _begin(sender);
        vm.expectCall(frameHelper, bytes(""), 0);
        vm.prank(address(entryPoint.senderCreator()));
        assertEq(factory.createAccount(initial, 0), sender);
        assertEq(LeanAccount4337(payable(sender)).implementation(), address(implementation));
        assertEq(model.pendingDelegate(sender), address(0));
    }

    function test_defaultDeploymentRequiresMatchingClaimBeforeDelegation() public {
        IPortableAccountCore.Signer memory initial = _signer(frameEcdsa, aliceBytes);
        address sender = factory.getAddress(initial, 0);
        vm.expectCall(address(model), abi.encodeCall(model.setSelfDelegate, (DefaultAccount.DELEGATE)), 0);
        _begin(sender);
        _expectInvalidTransactionProof(initial, sender);

        (, uint256 bobKey) = makeAddrAndKey("bob");
        _proveEcdsa(bobKey, 0, _begin(sender));
        _expectInvalidTransactionProof(initial, sender);
    }

    function test_defaultDeploymentRejectsADifferentIdOrNonzeroConfig() public {
        IPortableAccountCore.Signer memory initial = _signer(frameEcdsa, aliceBytes);
        address sender = factory.getAddress(initial, 0);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        bytes memory query = abi.encodeCall(keystore.authenticateTransaction, (sender, _auth(initial)));
        vm.mockCall(address(keystore), query, abi.encode(bytes32(uint256(1)), bytes12(0)));
        _expectInvalidTransactionProof(initial, sender);
        vm.mockCall(address(keystore), query, abi.encode(aliceKeyId, bytes12(uint96(1))));
        _expectInvalidTransactionProof(initial, sender);
    }

    function _expectInvalidTransactionProof(IPortableAccountCore.Signer memory initial, address sender) private {
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(UniversalAccountDeployment.InvalidTransactionProof.selector);
        factory.createAccount(initial, 0);
        _assertNoSigner(sender);
        assertEq(model.pendingDelegate(sender), address(0));
        assertEq(factory.creationHelper(), address(0));
        assertEq(sender.code.length, 0);
    }

    function test_defaultDeploymentCannotReplaceAnExistingProxy() public {
        UniversalAccountFactory universal = new UniversalAccountFactory(implementation, frameHelper);
        IPortableAccountCore.Signer memory initial = _signer(frameEcdsa, aliceBytes);
        vm.prank(address(entryPoint.senderCreator()));
        address sender = universal.createAccount(initial, 0);
        LeanAccount4337 account = LeanAccount4337(payable(sender));
        bytes32 runtimeHash = sender.codehash;
        _begin(sender);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(UniversalAccountFactory.AlreadyDeployed.selector);
        universal.createAccount(initial, 0);
        assertEq(sender.codehash, runtimeHash);
        assertEq(model.pendingDelegate(sender), address(0));
        assertEq(universal.creationHelper(), address(0));
        _assertSigner(account, initial);
    }

    function test_defaultDeploymentRejectsPaddedEcdsaKeyEvenWhenPredictionIsSkipped() public {
        // A client can compute CREATE2 locally without running the factory's enrollment check.
        IPortableAccountCore.Signer memory initial = _signer(frameEcdsa, abi.encode(alice));
        bytes32 hash = keccak256(
            abi.encodePacked(
                type(UniversalAccountDeployment).creationCode, abi.encode(address(implementation), initial)
            )
        );
        address sender = Create2.computeAddress(bytes32(0), hash, address(factory));
        _begin(sender);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(LeanAccount4337.InvalidKey.selector, frameEcdsa, initial.key));
        factory.createAccount(initial, 0);
        _assertNoSigner(sender);
        assertEq(model.pendingDelegate(sender), address(0));
        assertEq(factory.creationHelper(), address(0));
        assertEq(sender.code.length, 0);
    }

    function test_failedIndicatorDepositRollsBackEnrollment() public {
        // Use the real code hash check. Foundry leaves the runtime empty.
        UniversalAccountFactory universal = new UniversalAccountFactory(implementation, frameHelper);
        IPortableAccountCore.Signer memory initial = _signer(frameEcdsa, aliceBytes);
        address sender = universal.getAddress(initial, 0);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(UniversalAccountFactory.DelegationFailed.selector);
        universal.createAccount(initial, 0);
        _assertNoSigner(sender);
        assertEq(universal.creationHelper(), address(0));
        assertEq(model.pendingDelegate(sender), address(0));
        assertEq(sender.code.length, 0);
    }

    function test_defaultDeploymentRequiresTheFrameEntryPointAndPredictedSender() public {
        UniversalAccountFactory universal = new UniversalAccountFactory(implementation, frameHelper);
        IPortableAccountCore.Signer memory initial = _signer(frameEcdsa, aliceBytes);
        address sender = universal.getAddress(initial, 1);
        _begin(sender);
        vm.prank(address(entryPoint));
        vm.expectRevert(UniversalAccountFactory.UnauthorizedCaller.selector);
        universal.createAccount(initial, 1);

        _begin(universal.getAddress(initial, 2));
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(UniversalAccountFactory.WrongFrameSender.selector);
        universal.createAccount(initial, 1);
        _assertNoSigner(sender);
        assertEq(sender.code.length, 0);
    }

    function test_defaultDeploymentRejectsAnUnavailableOrMalformedSender() public {
        UniversalAccountFactory universal = new UniversalAccountFactory(implementation, frameHelper);
        IPortableAccountCore.Signer memory initial = _signer(frameEcdsa, aliceBytes);
        address sender = universal.getAddress(initial, 1);
        bytes memory query = abi.encodePacked(uint8(1), uint256(2));
        bytes[3] memory answers = [bytes(""), abi.encodePacked(sender), abi.encode(address(0))];
        for (uint256 i; i < answers.length; ++i) {
            vm.mockCall(frameHelper, query, answers[i]);
            vm.prank(FRAME_ENTRY_POINT);
            vm.expectRevert(UniversalAccountFactory.WrongFrameSender.selector);
            universal.createAccount(initial, 1);
        }
        _assertNoSigner(sender);
        assertEq(sender.code.length, 0);
        assertEq(universal.creationHelper(), address(0));
    }
}
