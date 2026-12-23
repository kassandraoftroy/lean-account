// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IPortableAccount} from "../src/interfaces/IPortableAccount.sol";
import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {IKeyId} from "../src/interfaces/IKeyId.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountFactory} from "../src/LeanAccountFactory.sol";
import {Setup} from "./utils/Setup.sol";

/// Enrollment can cost more than an arbitrary fixed probe budget.
contract ExpensiveRegistration is IKeyId {
    function keyId(bytes calldata key) external view returns (bytes32) {
        require(gasleft() > 80_000);
        return keccak256(key);
    }
}

contract LeanAccountFactoryTest is Setup {
    function test_addressCommitsToImplementationAuthenticatorKeyAndIndex() public {
        IPortableAccount.Signer memory initial = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        bytes memory init = abi.encodeCall(LeanAccount.initialize4337, (initial));
        bytes32 hash =
            keccak256(abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(implementation), init)));
        address predicted = factory.getAddress(initial, 22);
        assertEq(predicted, Create2.computeAddress(bytes32(uint256(22)), hash, address(factory)));
        assertNotEq(predicted, factory.getAddress(initial, 23));
        assertNotEq(predicted, factory.getAddress(_signer(ecdsaAuthenticator, abi.encodePacked(recipient)), 22));
        IAuthenticator other = IAuthenticator(address(new ExpensiveRegistration()));
        assertNotEq(predicted, factory.getAddress(_signer(other, initial.key), 22));

        vm.expectRevert(LeanAccountFactory.NotSenderCreator.selector);
        factory.createAccount(initial, 22);
        vm.startPrank(address(entryPoint.senderCreator()));
        assertEq(address(factory.createAccount(initial, 22)), predicted);
        assertEq(address(factory.createAccount(initial, 22)), predicted);
        vm.stopPrank();
        _assertSigner(LeanAccount(payable(predicted)), initial);
    }

    function _rejected(IPortableAccount.Signer memory invalid) private {
        bytes memory err = abi.encodeWithSelector(LeanAccount.InvalidKey.selector, invalid.authenticator, invalid.key);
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
        IPortableAccount.Signer memory initial = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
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
