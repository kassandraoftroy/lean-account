// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {KeystoreAccount, KEYSTORE_STORAGE} from "../src/KeystoreAccount.sol";
import {KeystoreAccountFactory} from "../src/KeystoreAccountFactory.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {Setup} from "./utils/Setup.sol";

contract CompatibleAccount is KeystoreAccount {
    function version() external pure returns (uint256) {
        return 2;
    }
}

contract MissingCheck {
    function unrelated() external {}
}

contract WrongLayout {
    function checkKeystore(address) external pure returns (bytes32) {
        return bytes32(uint256(1));
    }
}

contract RevertingCheck {
    function checkKeystore(address) external pure returns (bytes32) {
        revert();
    }
}

contract LooseCheck {
    function checkKeystore(address) external pure returns (bytes32) {
        return KEYSTORE_STORAGE;
    }
}

contract UpgradeSetup is KeystoreAccount {
    function setKeystore(address value) external {
        bytes32 slot = KEYSTORE_STORAGE;
        assembly ("memory-safe") { sstore(slot, value) }
    }
}

contract SignatureResponse {
    uint256 immutable length;
    bytes32 immutable word;

    constructor(uint256 length_, bytes32 word_) {
        length = length_;
        word = word_;
    }

    fallback() external {
        uint256 n = length;
        bytes32 w = word;
        assembly {
            mstore(0, w)
            return(0, n)
        }
    }
}

contract RevertingKeystore {
    fallback() external {
        revert();
    }
}

contract KeystoreAccountTest is Setup {
    KeystoreAccountFactory accounts;
    LeanAccountWith4337 store;
    KeystoreAccount account;
    bytes32 constant HASH = keccak256("application");
    bytes4 constant VALID = IERC1271.isValidSignature.selector;
    bytes4 constant INVALID = 0xffffffff;

    function setUp() public override {
        super.setUp();
        accounts = new KeystoreAccountFactory();
        store = _create(_list(alice));
        account = KeystoreAccount(payable(accounts.create(address(store), 0)));
    }

    function _list(address owner) private view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(owner));
    }

    function _proof(KeystoreAccount a, uint256 key) private view returns (bytes memory) {
        return _pack(_ecdsa(key, store.messageHash(a.messageHash(HASH))));
    }

    function test_factoryAndInitialization() public {
        assertEq(
            KEYSTORE_STORAGE,
            bytes32(
                uint256(keccak256(abi.encode(uint256(keccak256("leanaccount.storage.KeystoreAccount")) - 1)))
                    & ~uint256(0xff)
            )
        );
        assertEq(vm.load(address(account), KEYSTORE_STORAGE), bytes32(uint256(uint160(address(store)))));
        assertEq(accounts.getAddress(address(store), 0), address(account));
        vm.prank(recipient);
        assertEq(accounts.create(address(store), 0), address(account));
        assertNotEq(accounts.getAddress(address(store), 1), address(account));
        assertNotEq(accounts.getAddress(recipient, 0), address(account));
        vm.expectRevert(KeystoreAccount.InvalidKeystore.selector);
        accounts.create(address(0), 0);
        KeystoreAccount impl = accounts.implementation();
        vm.expectRevert(KeystoreAccount.NotProxy.selector);
        impl.initialize(address(store));
        CompatibleAccount target = new CompatibleAccount();
        vm.expectRevert(KeystoreAccount.NotKeystore.selector);
        impl.upgradeToAndCall(address(target), "");
        vm.expectRevert(KeystoreAccount.NotProxy.selector);
        account.initialize(address(store));
        vm.expectRevert(KeystoreAccount.InvalidKeystore.selector);
        new ERC1967Proxy(address(impl), abi.encodeCall(KeystoreAccount.initialize, (address(0))));
    }

    function test_factoryCreationEventAndExistingAccount() public {
        uint256 index = 1;
        address predicted = accounts.getAddress(address(store), index);
        bytes32 eventSignature = keccak256("AccountCreated(address,address,uint256)");
        vm.recordLogs();
        address created = accounts.create(address(store), index);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 count;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(accounts) && logs[i].topics[0] == eventSignature) {
                ++count;
                assertEq(logs[i].topics.length, 3);
                assertEq(logs[i].topics[1], bytes32(uint256(uint160(predicted))));
                assertEq(logs[i].topics[2], bytes32(uint256(uint160(address(store)))));
                assertEq(abi.decode(logs[i].data, (uint256)), index);
            }
        }
        assertEq(created, predicted);
        assertEq(count, 1);

        vm.expectCall(created, bytes(""), 0);
        vm.recordLogs();
        assertEq(accounts.create(address(store), index), created);
        logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            assertFalse(logs[i].emitter == address(accounts) && logs[i].topics[0] == eventSignature);
        }
    }

    function test_executionAndUpgradeAuthorization() public {
        vm.deal(address(account), 2 ether);
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(recipient, 1 ether, "");
        calls[1] = Execution(address(counter), 0, abi.encodeCall(counter.increment, ()));
        address[4] memory forbidden = [address(account), recipient, address(entryPoint), address(accounts)];
        CompatibleAccount next = new CompatibleAccount();
        for (uint256 i; i < forbidden.length; ++i) {
            vm.prank(forbidden[i]);
            vm.expectRevert();
            account.execute(BATCH_MODE, abi.encode(calls));
            vm.prank(forbidden[i]);
            vm.expectRevert(KeystoreAccount.NotKeystore.selector);
            account.upgradeToAndCall(address(next), "");
        }
        vm.prank(address(store));
        account.execute(BATCH_MODE, abi.encode(calls));
        assertEq(recipient.balance, 1 ether);
        assertEq(counter.count(), 1);
        vm.prank(address(store));
        account.upgradeToAndCall(address(next), "");
        assertEq(CompatibleAccount(payable(address(account))).version(), 2);
        assertEq(account.keystore(), address(store));
        CompatibleAccount second = new CompatibleAccount();
        for (uint256 i; i < forbidden.length; ++i) {
            vm.prank(forbidden[i]);
            vm.expectRevert();
            account.execute(BATCH_MODE, abi.encode(calls));
            vm.prank(forbidden[i]);
            vm.expectRevert(KeystoreAccount.NotKeystore.selector);
            account.upgradeToAndCall(address(second), "");
        }
        vm.prank(address(store));
        account.execute(BATCH_MODE, abi.encode(calls));
        assertEq(recipient.balance, 2 ether);
        assertEq(counter.count(), 2);
        vm.prank(address(store));
        account.upgradeToAndCall(address(second), "");
        assertEq(
            address(
                uint160(
                    uint256(vm.load(address(account), bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1)))
                )
            ),
            address(second)
        );
        assertEq(account.keystore(), address(store));
    }

    function test_upgradeDestinationChecks() public {
        KeystoreAccount implementation = accounts.implementation();
        assertEq(implementation.checkKeystore(address(store)), KEYSTORE_STORAGE);
        vm.expectRevert(KeystoreAccount.InvalidKeystore.selector);
        implementation.checkKeystore(address(0));
        vm.expectRevert(KeystoreAccount.NotImplementation.selector);
        account.checkKeystore(address(store));

        address[4] memory targets =
            [address(0x1234), address(new MissingCheck()), address(new WrongLayout()), address(new RevertingCheck())];
        for (uint256 i; i < targets.length; ++i) {
            vm.prank(address(store));
            vm.expectRevert(abi.encodeWithSelector(KeystoreAccount.InvalidImplementation.selector, targets[i]));
            account.upgradeToAndCall(targets[i], "");
        }
        vm.setEvmVersion("prague");
        uint256 key = 0x1234;
        address delegated = vm.addr(key);
        vm.attachDelegation(vm.signDelegation(address(implementation), key));
        vm.prank(address(store));
        vm.expectRevert(abi.encodeWithSelector(KeystoreAccount.InvalidImplementation.selector, delegated));
        account.upgradeToAndCall(delegated, "");
        uint256 looseKey = 0x5678;
        address loose = vm.addr(looseKey);
        vm.attachDelegation(vm.signDelegation(address(new LooseCheck()), looseKey));
        vm.prank(address(store));
        vm.expectRevert(abi.encodeWithSelector(KeystoreAccount.InvalidImplementation.selector, loose));
        account.upgradeToAndCall(loose, "");
    }

    function test_delegatedEoaCannotInitialize() public {
        vm.setEvmVersion("prague");
        uint256 key = 0x1234;
        address delegated = vm.addr(key);
        vm.attachDelegation(vm.signDelegation(address(accounts.implementation()), key));
        vm.prank(address(0xBEEF));
        vm.expectRevert(KeystoreAccount.NotProxy.selector);
        KeystoreAccount(payable(delegated)).initialize(address(0xBEEF));
    }

    function test_upgradeSetupKeepsKeystore() public {
        UpgradeSetup target = new UpgradeSetup();
        vm.prank(address(store));
        vm.expectRevert(KeystoreAccount.KeystoreChanged.selector);
        account.upgradeToAndCall(address(target), abi.encodeCall(UpgradeSetup.setKeystore, (recipient)));
        assertEq(account.keystore(), address(store));
        vm.prank(address(store));
        account.upgradeToAndCall(address(target), abi.encodeCall(UpgradeSetup.setKeystore, (address(store))));
        assertEq(account.keystore(), address(store));
    }

    function test_nestedSignatureAndRotation() public {
        KeystoreAccount other = KeystoreAccount(payable(accounts.create(address(store), 1)));
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("KeystoreAccount"),
                keccak256("1"),
                block.chainid,
                address(account)
            )
        );
        bytes32 message = keccak256(abi.encode(keccak256("AccountMessage(bytes32 hash)"), HASH));
        assertEq(account.messageHash(HASH), keccak256(abi.encodePacked(hex"1901", domain, message)));
        bytes memory proof = _proof(account, aliceKey);
        assertEq(account.isValidSignature(HASH, proof), VALID);
        assertEq(other.isValidSignature(HASH, proof), INVALID);
        assertEq(account.isValidSignature(HASH, _pack(_ecdsa(aliceKey, store.messageHash(HASH)))), INVALID);
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        Core.Signer[] memory next = _list(bob);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _ecdsa(bobKey, store.setSignersHash(next));
        vm.prank(address(store));
        store.setSigners4337(next, proofs);
        assertEq(account.isValidSignature(HASH, proof), INVALID);
        assertEq(account.isValidSignature(HASH, _proof(account, bobKey)), VALID);
        assertEq(other.isValidSignature(HASH, _proof(other, bobKey)), VALID);
        PackedUserOperation memory op =
            _op(address(store), "", _singleCall(address(account), 0, _singleCall(recipient, 1 ether, "")));
        vm.deal(address(account), 1 ether);
        op.signature = _pack(_ecdsa(aliceKey, entryPoint.getUserOpHash(op)));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _pack(_ecdsa(bobKey, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_signatureResponses() public {
        address[5] memory stores = [
            address(0x1234),
            address(new RevertingKeystore()),
            address(new SignatureResponse(65536, bytes32(VALID))),
            address(new SignatureResponse(32, bytes32(VALID) | bytes32(uint256(1)))),
            address(new SignatureResponse(32, bytes32(uint256(1))))
        ];
        for (uint256 i; i < stores.length; ++i) {
            KeystoreAccount a = KeystoreAccount(payable(accounts.create(stores[i], 0)));
            assertEq(a.isValidSignature(HASH, ""), i == 3 ? VALID : INVALID);
        }
    }

    function test_userOperationAndGas() public {
        vm.deal(address(account), 1 ether);
        PackedUserOperation memory op =
            _op(address(store), "", _singleCall(address(account), 0, _singleCall(recipient, 1 ether, "")));
        op.signature = _pack(_ecdsa(aliceKey, entryPoint.getUserOpHash(op)));
        _handle(op);
        _logGas("keystore handleOps", op);
        assertEq(recipient.balance, 1 ether);
        bytes memory proof = _proof(account, aliceKey);
        assertEq(account.isValidSignature(HASH, proof), VALID);
        emit log_named_uint("account isValidSignature gas", vm.lastCallGas().gasTotalUsed);
        bytes32 inner = account.messageHash(HASH);
        assertEq(store.isValidSignature(inner, proof), VALID);
        emit log_named_uint("keystore isValidSignature gas", vm.lastCallGas().gasTotalUsed);
    }
}
