// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Keystore} from "../src/Keystore.sol";
import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {IKeystore} from "../src/interfaces/IKeystore.sol";

contract KeystoreTest is Test {
    Keystore private store;
    address private constant AUTH = address(0xa11ce);
    bytes32 private constant FIRST = keccak256("first");
    bytes32 private constant SECOND = keccak256("second");
    bytes12 private constant RESERVED = hex"0102030405060708090a0b0c";
    bytes32 private constant HASH = keccak256("message");

    function setUp() public {
        store = new Keystore();
        store.addSigner(FIRST, 0, AUTH);
    }

    function test_discoveryLogsAndStorageLayout() public {
        vm.expectEmit(true, true, true, true, address(store));
        emit IKeystore.SignerAdded(address(this), SECOND, AUTH, RESERVED);
        store.addSigner(SECOND, RESERVED, AUTH);

        bytes32 counts = keccak256(abi.encode(address(this), uint256(0)));
        bytes32 row = keccak256(abi.encode(address(this), keccak256(abi.encode(SECOND, uint256(2)))));
        assertEq(vm.load(address(store), counts), bytes32((uint256(1) << 128) | 2));
        assertEq(vm.load(address(store), row), bytes32(abi.encodePacked(RESERVED, AUTH)));
        (bytes12 config, address authenticator) = store.signer(address(this), SECOND);
        assertEq(config, RESERVED);
        assertEq(authenticator, AUTH);

        vm.expectEmit(true, true, true, true, address(store));
        emit IKeystore.SignerRemoved(address(this), SECOND, AUTH, RESERVED);
        store.removeSigner(SECOND);
        assertEq(vm.load(address(store), row), bytes32(0));
        (uint256 all, uint256 full) = store.signerCount(address(this));
        assertEq(all, 1);
        assertEq(full, 1);
    }

    function test_onlyCallerCanChangeRowsAndLastFullKeyStays() public {
        vm.startPrank(address(0xb0b));
        vm.expectRevert(abi.encodeWithSelector(IKeystore.UnknownSigner.selector, FIRST));
        store.removeSigner(FIRST);
        vm.expectRevert(IKeystore.NoFullKey.selector);
        store.addSigner(SECOND, RESERVED, AUTH);
        vm.stopPrank();

        store.addSigner(SECOND, RESERVED, AUTH);
        vm.expectRevert(IKeystore.NoFullKey.selector);
        store.removeSigner(FIRST);
        store.removeSigner(SECOND);
        store.addSigner(SECOND, 0, AUTH);
        store.removeSigner(FIRST);
        (, address old) = store.signer(address(this), FIRST);
        (, address current) = store.signer(address(this), SECOND);
        assertEq(old, address(0));
        assertEq(current, AUTH);
    }

    function test_invalidAndDuplicateRowsRevert() public {
        vm.expectRevert(abi.encodeWithSelector(IKeystore.InvalidKey.selector, AUTH, bytes32(0)));
        store.addSigner(0, 0, AUTH);
        vm.expectRevert(abi.encodeWithSelector(IKeystore.InvalidKey.selector, address(0), SECOND));
        store.addSigner(SECOND, 0, address(0));
        vm.expectRevert(abi.encodeWithSelector(IKeystore.DuplicateSigner.selector, FIRST));
        store.addSigner(FIRST, RESERVED, address(1));
    }

    function test_authenticationReadsOnlyMatchingRowAndReturnsConfigForBothTransports() public {
        store.addSigner(SECOND, RESERVED, AUTH);
        bytes memory auth = abi.encodePacked(AUTH, hex"1234");
        vm.mockCall(AUTH, abi.encodeCall(IAuthenticator.authenticate, (HASH, hex"1234")), abi.encode(SECOND));
        vm.mockCall(AUTH, abi.encodeCall(IAuthenticator.authenticateTransaction, (hex"1234")), abi.encode(SECOND));

        vm.record();
        (bytes32 id, bytes12 config) = store.authenticate(address(this), HASH, auth);
        assertEq(id, SECOND);
        assertEq(config, RESERVED);
        (id, config) = store.authenticateTransaction(address(this), auth);
        assertEq(id, SECOND);
        assertEq(config, RESERVED);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(store));
        bytes32 row = keccak256(abi.encode(address(this), keccak256(abi.encode(SECOND, uint256(2)))));
        assertGt(reads.length, 0);
        for (uint256 i; i < reads.length; ++i) {
            assertEq(reads[i], row);
        }
        assertEq(writes.length, 0);
    }

    function test_wrongAccountAuthenticatorAndMalformedProofsFailClosed() public {
        bytes memory auth = abi.encodePacked(AUTH);
        address other = address(0xb0b);
        vm.mockCall(AUTH, bytes(""), abi.encode(FIRST));
        vm.mockCall(other, bytes(""), abi.encode(FIRST));
        (bytes32 id,) = store.authenticate(address(this), 0, auth);
        assertEq(id, bytes32(0));
        (id,) = store.authenticate(other, HASH, auth);
        assertEq(id, bytes32(0));
        _assertRejected(abi.encodePacked(other));
        _assertRejected(new bytes(19));
        vm.mockCall(AUTH, bytes(""), abi.encode(FIRST, SECOND));
        _assertRejected(auth);
        vm.mockCall(AUTH, bytes(""), hex"01");
        _assertRejected(auth);
        vm.mockCallRevert(AUTH, bytes(""), abi.encode(FIRST));
        _assertRejected(auth);
    }

    function _assertRejected(bytes memory auth) private view {
        (bytes32 id, bytes12 config) = store.authenticate(address(this), HASH, auth);
        assertEq(id, bytes32(0));
        assertEq(config, bytes12(0));
        (id, config) = store.authenticateTransaction(address(this), auth);
        assertEq(id, bytes32(0));
        assertEq(config, bytes12(0));
    }
}
