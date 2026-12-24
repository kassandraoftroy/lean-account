// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {IKeyId} from "../src/interfaces/IKeyId.sol";
import {IKeystore} from "../src/interfaces/IKeystore.sol";
import {LeanAccount4337} from "../src/LeanAccount4337.sol";
import {IPortableAccountFrames} from "../src/interfaces/IPortableAccountFrames.sol";
import {UniversalAccountFactory, UniversalAccountDeployment} from "../src/UniversalAccountFactory.sol";
import {Setup} from "./utils/Setup.sol";

/// Enrollment can cost more than an arbitrary fixed probe budget.
contract ExpensiveRegistration is IKeyId {
    function keyId(bytes calldata key) external view returns (bytes32) {
        require(gasleft() > 80_000);
        return keccak256(key);
    }
}

contract UniversalAccountFactoryTest is Setup {
    function _deploymentCode(IPortableAccountCore.Signer memory initial) private view returns (bytes memory) {
        return
            abi.encodePacked(
                type(UniversalAccountDeployment).creationCode, abi.encode(address(implementation), initial)
            );
    }

    function test_addressCommitsToImplementationAuthenticatorKeyAndIndex() public {
        IPortableAccountCore.Signer memory initial = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        bytes32 hash = keccak256(_deploymentCode(initial));
        address predicted = factory.getAddress(initial, 22);
        assertEq(predicted, Create2.computeAddress(bytes32(uint256(22)), hash, address(factory)));
        assertNotEq(predicted, factory.getAddress(initial, 23));
        assertNotEq(predicted, factory.getAddress(_signer(ecdsaAuthenticator, abi.encodePacked(recipient)), 22));
        IAuthenticator other = IAuthenticator(address(new ExpensiveRegistration()));
        assertNotEq(predicted, factory.getAddress(_signer(other, initial.key), 22));

        vm.expectRevert(UniversalAccountFactory.UnauthorizedCaller.selector);
        factory.createAccount(initial, 22);
        vm.startPrank(address(entryPoint.senderCreator()));
        assertEq(factory.createAccount(initial, 22), predicted);
        assertEq(factory.createAccount(initial, 22), predicted);
        vm.stopPrank();
        _assertSigner(LeanAccount4337(payable(predicted)), initial);
    }

    function test_initCodeLimitAppliesToPredictionAndBothDeploymentRoutes() public {
        IPortableAccountCore.Signer memory initial = _signer(IAuthenticator(address(new ExpensiveRegistration())), "");
        // ABI encoding rounds the key up to whole words. Use the largest key that fits this build.
        uint256 maxKey = (49_152 - _deploymentCode(initial).length) / 32 * 32;
        initial.key = new bytes(maxKey);
        address predicted = factory.getAddress(initial, 0);
        vm.prank(address(entryPoint.senderCreator()));
        assertEq(factory.createAccount(initial, 0), predicted);

        initial.key = new bytes(maxKey + 1);
        bytes memory err =
            abi.encodeWithSelector(UniversalAccountFactory.InitCodeTooLarge.selector, _deploymentCode(initial).length);
        vm.expectRevert(err);
        factory.getAddress(initial, 0);
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(err);
        factory.createAccount(initial, 0);
        vm.prank(address(0xaa));
        vm.expectRevert(err);
        factory.createAccount(initial, 0);
    }

    function test_proxyRouteNeverCallsTheHelperOrExposesFrameMethods() public {
        IPortableAccountCore.Signer memory initial = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        address predicted = factory.getAddress(initial, 0);
        vm.expectCall(factory.frameHelper(), bytes(""), 0);
        vm.expectCall(address(keystore), abi.encodePacked(IKeystore.authenticateTransaction.selector), 0);
        vm.prank(address(entryPoint.senderCreator()));
        assertEq(factory.createAccount(initial, 0), predicted);
        assertGt(predicted.code.length, 0);
        _assertSigner(LeanAccount4337(payable(predicted)), initial);

        vm.prank(predicted);
        (bool ok, bytes memory reason) =
            predicted.call(abi.encodeCall(IPortableAccountFrames.setDelegate, (address(implementation))));
        assertFalse(ok);
        assertEq(reason.length, 0);
        vm.prank(address(0xaa));
        (ok, reason) = predicted.call(abi.encodeWithSignature("verifyFrame(bytes)", bytes("")));
        assertFalse(ok);
        assertEq(reason.length, 0);
    }

    function _rejected(IPortableAccountCore.Signer memory invalid) private {
        bytes memory err =
            abi.encodeWithSelector(LeanAccount4337.InvalidKey.selector, invalid.authenticator, invalid.key);
        vm.expectRevert(err);
        factory.getAddress(invalid, 0);
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(err);
        factory.createAccount(invalid, 0);
    }

    function test_rejectInvalidKeyBeforePrefundingAndDuringCreation() public {
        _rejected(_signer(ecdsaAuthenticator, abi.encode(alice)));
        _rejected(_signer(ecdsaAuthenticator, abi.encodePacked(address(0))));
        _rejected(_signer(leanSphincsAuthenticator, new bytes(36)));
        _rejected(_signer(leanSphincsAuthenticator, abi.encodePacked(bytes20(alice), bytes20(0))));
        _rejected(_signer(leanSphincsAuthenticator, new bytes(41)));
        _rejected(_signer(leanSphincsAuthenticator, ""));
    }

    function test_malformedKeyChecksCannotProduceAFundingAddress() public {
        IPortableAccountCore.Signer memory initial = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        bytes memory check = abi.encodeCall(IKeyId.keyId, (initial.key));
        vm.mockCall(address(ecdsaAuthenticator), check, hex"01");
        _rejected(initial);
        bytes memory oversized = new bytes(65536);
        oversized[0] = 0xff;
        vm.mockCall(address(ecdsaAuthenticator), check, oversized);
        _rejected(initial);
        vm.mockCallRevert(address(ecdsaAuthenticator), check, abi.encode(uint256(1)));
        _rejected(initial);
    }
}
