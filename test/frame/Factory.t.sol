// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanAccountFactory} from "../../src/LeanAccountFactory.sol";
import {IPortableAccount} from "../../src/interfaces/IPortableAccount.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {ModeledFrameHelper} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

contract FrameFactoryTest is FrameSetup {
    function _modelInstructions() private {
        vm.etch(implementation.frameHelper(), address(new ModeledFrameHelper(model)).code);
    }

    function test_firstFramePaymentAndSameProxyOnA4337Chain() public {
        LeanSphincsSigner.Key memory key = _key("first payment");
        IPortableAccount.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        address sender = factory.getAddress(initial, 42);
        vm.deal(sender, 2 ether);
        uint256 beforeDeployment = vm.snapshotState();

        _modelInstructions();
        _proveLeanSphincs(key, 0, _begin(sender));
        vm.prank(FRAME_ENTRY_POINT);
        LeanAccount account = factory.createFrameAccount(initial, 42);
        assertEq(address(account), sender);
        assertEq(account.implementation(), address(implementation));
        _assertSigner(account, initial);
        bytes32 runtimeHash = sender.codehash;

        // The same transaction proof authorizes VERIFY and the first SENDER action.
        assertFalse(model.senderApproved());
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(model.payer(), sender);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
        assertEq(sender.balance, 1 ether);

        // Rewind the deployment and the modeled instructions before switching chains.
        assertTrue(vm.revertToStateAndDelete(beforeDeployment));
        _restoreAuthenticatorHelper();
        vm.chainId(block.chainid + 1);
        assertEq(sender.code.length, 0);
        assertEq(factory.getAddress(initial, 42), sender);
        vm.prank(address(entryPoint.senderCreator()));
        account = factory.createAccount(initial, 42);
        assertEq(address(account), sender);
        assertEq(sender.codehash, runtimeHash);
        assertEq(account.implementation(), address(implementation));
        _assertSigner(account, initial);
    }

    function test_frameDeploymentRequiresTheFrameEntryPointAndPredictedSender() public {
        _modelInstructions();
        IPortableAccount.Signer memory initial = _signer(ecdsaAuthenticator, aliceBytes);
        address sender = factory.getAddress(initial, 1);
        _begin(sender);
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(LeanAccountFactory.NotFrameEntryPoint.selector);
        factory.createFrameAccount(initial, 1);
        assertEq(sender.code.length, 0);

        _begin(factory.getAddress(initial, 2));
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectPartialRevert(LeanAccountFactory.WrongFrameSender.selector);
        factory.createFrameAccount(initial, 1);
        assertEq(sender.code.length, 0);
    }
}
