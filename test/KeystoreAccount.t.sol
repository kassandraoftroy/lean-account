// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {LeanAccount4337} from "../src/LeanAccount4337.sol";
import {Setup} from "./utils/Setup.sol";

/// Exercise the Keystore through real ERC-4337 batches. No impersonation of the account.
contract KeystoreAccountTest is Setup {
    function _owner(address owner) internal view returns (IPortableAccountCore.Signer memory) {
        return _signer(ecdsaAuthenticator, abi.encodePacked(owner));
    }

    function _authorize(PackedUserOperation memory op, uint256 key) private {
        op.signature = _auth(_owner(vm.addr(key)), _ecdsa(key, entryPoint.getUserOpHash(op)));
        _handle(op);
    }

    function _add(LeanAccount4337 account, address owner) private {
        bytes memory data = abi.encodeCall(
            keystore.addSigner, (bytes32(uint256(uint160(owner))), bytes12(0), address(ecdsaAuthenticator))
        );
        _authorize(_op(address(account), "", _singleCall(address(keystore), 0, data)), aliceKey);
        (uint256 all, uint256 full) = keystore.signerCount(address(account));
        assertEq(all, 2);
        assertEq(full, 2);
    }

    function test_ordinaryUserOpIsKeystoreAuthEvenWhenAuthenticatorStartsWithUpdateTag() public {
        address tagged = address(bytes20(bytes4("BL01")));
        vm.etch(tagged, address(ecdsaAuthenticator).code);
        IPortableAccountCore.Signer memory initial = _owner(alice);
        initial.authenticator = IAuthenticator(tagged);
        LeanAccount4337 account = _create(initial);
        PackedUserOperation memory op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = abi.encodePacked(tagged, alice, _ecdsa(aliceKey, hash));
        (bytes32 id, bytes12 config) = keystore.authenticate(address(account), hash, op.signature);
        assertEq(id, bytes32(uint256(uint160(alice))));
        assertEq(config, bytes12(0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(account.updateNonce(), 0);
    }

    function test_anyFullKeyCanPayAndRotationOnlyReplacesTheSelectedRow() public {
        LeanAccount4337 account = _create(_owner(alice));
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        _add(account, bob);
        _authorize(_pay(account, 1 ether), bobKey);
        _authorize(_pay(account, 1 ether), aliceKey);

        (address carol, uint256 carolKey) = makeAddrAndKey("carol");
        IPortableAccountCore.Signer memory next = _owner(carol);
        bytes memory proof = _ecdsa(carolKey, account.setSignerHash(next));
        bytes memory callData = abi.encodeCall(account.setSigner4337, (bytes32(uint256(uint160(bob))), next, proof));
        _authorize(_selfOp(account, callData), bobKey);

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _auth(_owner(bob), _ecdsa(bobKey, entryPoint.getUserOpHash(op)));
        _expectFailedOp("AA24 signature error");
        _handle(op);

        _authorize(_pay(account, 1 ether), carolKey);
        _authorize(_pay(account, 1 ether), aliceKey);
        assertEq(recipient.balance, 4 ether);
        assertEq(account.updateNonce(), 1);
        (uint256 all, uint256 full) = keystore.signerCount(address(account));
        assertEq(all, 2);
        assertEq(full, 2);
    }

    function test_unregisteredRowCannotBeRotatedIntoItself() public {
        LeanAccount4337 account = _create(_owner(alice));
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccountCore.Signer memory next = _owner(bob);
        bytes memory proof = _ecdsa(bobKey, account.setSignerHash(next));
        bytes memory callData = abi.encodeCall(account.setSigner4337, (bytes32(uint256(uint160(bob))), next, proof));
        PackedUserOperation memory op = _selfOp(account, callData);
        op.signature = _auth(_owner(alice), _ecdsa(aliceKey, entryPoint.getUserOpHash(op)));
        _handleFailedExecution(op);
        _assertSigner(account, _owner(alice));
        assertEq(account.updateNonce(), 0);
    }

    function test_updateCannotNameAnotherFullRowEvenIfItsDigestIsSigned() public {
        LeanAccount4337 account = _create(_owner(alice));
        (address bob,) = makeAddrAndKey("bob");
        _add(account, bob);
        PackedUserOperation memory op = _op(address(account), "", "");
        bytes memory update = abi.encodePacked(address(implementation));
        bytes32 bobId = bytes32(uint256(uint160(bob)));
        bytes32 hash = account.validationUpdateHash(
            address(account), 0, bobId, address(ecdsaAuthenticator), entryPoint.getUserOpHash(op), update
        );
        op.signature = abi.encodePacked(
            address(0), "BL01", uint32(update.length), update, bobId, _auth(_owner(alice), _ecdsa(aliceKey, hash))
        );
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(account.updateNonce(), 0);
    }
}
