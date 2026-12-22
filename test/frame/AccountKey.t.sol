// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore as Core} from "../../src/interfaces/IPortableAccountCore.sol";
import {IFrameVerifier} from "../../src/interfaces/IFrameVerifier.sol";
import {IPACEKeystore} from "../../src/interfaces/IPACEKeystore.sol";
import {MockPACEKeystore} from "../../src/mocks/MockPACEKeystore.sol";
import {IVerifier} from "../../src/interfaces/IVerifier.sol";
import {KEY_SLOT, PACE_STORAGE, PACE_KEYSTORE} from "../../src/libraries/AccountKey.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {FrameSetup} from "./FrameSetup.sol";
import {AcceptsEverything, ThirdScheme} from "./Frames.t.sol";

/// The claim alone cannot reproduce the original key used for ERC-7913.
contract HashedKeyAdapter is IVerifier, IFrameVerifier {
    function isKey(bytes calldata key) external pure returns (bool) {
        return key.length != 0;
    }

    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return 0xffffffff;
    }

    function frameClaim(bytes calldata key) external view returns (address, uint8, bytes memory) {
        return (address(this), 32, abi.encode(keccak256(key)));
    }
}

contract AccountKeyTest is FrameSetup {
    function _row(address account) private view returns (bytes memory) {
        return abi.encodePacked(
            vm.load(account, KEY_SLOT),
            vm.load(account, bytes32(uint256(KEY_SLOT) + 1)),
            vm.load(account, bytes32(uint256(KEY_SLOT) + 2))
        );
    }

    function _assertCompact(address account, address verifier, bytes memory key) private view {
        bytes memory expected = abi.encodePacked(verifier, uint8(key.length), key, new bytes(75 - key.length));
        assertEq(_row(account), expected);
    }

    function test_storageLocationsAreTheTwoERC7201Namespaces() public pure {
        assertEq(KEY_SLOT, keccak256(abi.encode(uint256(keccak256("eip8141.key")) - 1)) & ~bytes32(uint256(0xff)));
        assertEq(
            PACE_STORAGE,
            keccak256(abi.encode(uint256(keccak256("leanaccount.storage.PACE")) - 1)) & ~bytes32(uint256(0xff))
        );
    }

    function test_keyLengthBoundaryControlsTheThirdWord() public {
        address verifier = address(new AcceptsEverything());
        ThirdScheme adapter = new ThirdScheme(verifier);
        bytes32 third = bytes32(uint256(KEY_SLOT) + 2);
        for (uint256 length = 43; length <= 44; ++length) {
            bytes memory key = bytes.concat(new bytes(length - 1), hex"ab");
            Core.Signer memory initial = _signer(adapter, key);
            vm.record();
            LeanAccount account = _create(initial);
            _assertSigner(account, initial);
            (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(account));
            bool readThird;
            bool wroteThird;
            for (uint256 i; i < reads.length; ++i) {
                if (reads[i] == third) readThird = true;
            }
            for (uint256 i; i < writes.length; ++i) {
                if (writes[i] == third) wroteThird = true;
            }
            assertEq(readThird, length == 44);
            assertEq(wroteThird, length == 44);
            _assertCompact(address(account), verifier, key);
        }
    }

    function test_rotationFromThreeWordsToTwoUsesOnlyTheDeclaredKeyBytes() public {
        address verifier = address(new AcceptsEverything());
        bytes memory longKey = abi.encode(keccak256("a"), keccak256("b"));
        Core.Signer memory initial = _signer(new ThirdScheme(verifier), longKey);
        LeanAccount account = _createAs(initial, address(frameCode));
        address sender = address(account);
        _assertSigner(account, initial);
        _assertCompact(sender, verifier, longKey);
        bytes32 oldId = keccak256(abi.encodePacked(verifier, hex"4020", longKey));
        _assertRow(sender, oldId, address(initial.verifier));
        bytes32 third = bytes32(uint256(KEY_SLOT) + 2);
        bytes32 previous = vm.load(sender, third);
        assertNotEq(previous, bytes32(0));
        LeanSphincsSigner.Key memory key = _key("rotate");
        Core.Signer memory next = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        bytes32 digest = _begin(sender);
        model.proofFrame(verifier, longKey, 0, "");
        _proveLeanSphincs(key, 0, digest);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccountBase.setSigner, (next))));
        _assertRow(sender, oldId, address(0));
        assertEq(PACE_KEYSTORE.rowCount(sender), 1);
        assertEq(vm.load(sender, third), previous);
        vm.record();
        _assertSigner(account, next);
        (bytes32[] memory reads,) = vm.accesses(sender);
        for (uint256 i; i < reads.length; ++i) {
            assertNotEq(reads[i], third);
        }
        assertEq(account.updateNonce(), 1);
        _proveLeanSphincs(key, 0, _begin(sender));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
    }

    function test_opaqueMappingCannotBeRecoveredFromTheClaim() public {
        Core.Signer memory initial = _signer(new HashedKeyAdapter(), "opaque key");
        vm.expectPartialRevert(Core.InvalidKey.selector);
        implementation.checkSigner(initial);
    }

    function test_staleCacheAloneGrantsNoAuthorityBeforeInitialization() public {
        Core.Signer memory list = _signer(ecdsaVerifier, aliceBytes);
        LeanAccount source = _create(list);
        _assertSigner(source, list);
        _assertCompact(address(source), address(0x81a1), abi.encode(alice));

        _delegate(address(frameCode));
        LeanAccount account = LeanAccount(payable(alice));
        for (uint256 i; i < 2; ++i) {
            bytes32 slot = bytes32(uint256(KEY_SLOT) + i);
            vm.store(alice, slot, vm.load(address(source), slot));
        }
        _assertInactive(account);
        _proveEcdsa(aliceKey, 0, _begin(alice));
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, Core.NoSigner.selector);
        bytes32 message = keccak256("app message");
        bytes memory proof = _ecdsa(aliceKey, account.messageHash(message));
        assertEq(account.isValidSignature(message, proof), bytes4(0xffffffff));

        list = _signer(ecdsaVerifier, abi.encodePacked(recipient));
        vm.prank(alice);
        account.initialize4337(list);
        _assertSigner(account, list);
        _assertCompact(alice, address(0x81a1), abi.encode(recipient));
        assertEq(account.updateNonce(), 0);
    }

    function _rows() private view returns (IPACEKeystore.Signer[] memory rows) {
        rows = new IPACEKeystore.Signer[](1);
        bytes32 id = keccak256(abi.encodePacked(SECP256K1_VERIFIER, hex"2020", abi.encode(alice)));
        rows[0] = IPACEKeystore.Signer(id, bytes12(0), address(ecdsaVerifier));
    }

    function test_mockRequiresExactlyOneFullKey() public {
        IPACEKeystore.Signer[] memory rows = _rows();
        vm.startPrank(alice);
        vm.expectRevert(MockPACEKeystore.InvalidRow.selector);
        PACE_KEYSTORE.setSigners(new IPACEKeystore.Signer[](0));
        vm.expectRevert(MockPACEKeystore.InvalidRow.selector);
        PACE_KEYSTORE.setSigners(new IPACEKeystore.Signer[](2));
        rows[0].config = bytes12(uint96(1));
        vm.expectRevert(MockPACEKeystore.InvalidRow.selector);
        PACE_KEYSTORE.setSigners(rows);
        rows[0].config = bytes12(0);
        rows[0].authenticator = address(0);
        vm.expectRevert(MockPACEKeystore.InvalidRow.selector);
        PACE_KEYSTORE.setSigners(rows);
        vm.stopPrank();
        assertEq(PACE_KEYSTORE.rowCount(alice), 0);
    }

    function test_directExecutionCannotReplaceTheSignerOrWriteSomeoneElsesRow() public {
        Core.Signer memory initial = _signer(ecdsaVerifier, abi.encodePacked(recipient));
        LeanAccount account = _create(initial);
        IPACEKeystore.Signer[] memory rows = _rows();
        vm.prank(address(account));
        vm.expectRevert(MockPACEKeystore.UnauthorizedWrite.selector);
        PACE_KEYSTORE.setSigners(rows);
        vm.prank(alice);
        PACE_KEYSTORE.setSigners(rows);
        _assertRow(alice, rows[0].id, address(ecdsaVerifier));
        _assertRow(address(account), rows[0].id, address(0));
        _assertSigner(account, initial);
    }

    function test_existingRowCanOnlyBeAdoptedWithMatchingCredentials() public {
        IPACEKeystore.Signer[] memory rows = _rows();
        vm.prank(alice);
        PACE_KEYSTORE.setSigners(rows);
        _delegate(address(frameCode));
        LeanAccount account = LeanAccount(payable(alice));
        _assertInactive(account);
        Core.Signer memory other = _signer(ecdsaVerifier, abi.encodePacked(recipient));
        vm.prank(alice);
        vm.expectRevert(Core.SignerChanged.selector);
        account.initialize4337(other);
        Core.Signer memory initial = _signer(ecdsaVerifier, aliceBytes);
        // A single-key wallet cannot safely adopt just one of several independent authorities.
        vm.mockCall(address(PACE_KEYSTORE), abi.encodeCall(IPACEKeystore.rowCount, (alice)), abi.encode(uint256(2)));
        vm.prank(alice);
        vm.expectRevert(Core.SignerChanged.selector);
        account.initialize4337(initial);
        vm.clearMockedCalls();
        vm.prank(alice);
        account.initialize4337(initial);
        _assertSigner(account, initial);
        assertEq(account.updateNonce(), 0);
    }

    function test_aStaleCacheCannotAuthorizeFramesOrUserOperations() public {
        LeanAccount account = _createAs(_signer(ecdsaVerifier, aliceBytes), address(frameCode));
        address sender = address(account);
        // Even a config-only change must invalidate the cache.
        vm.mockCall(
            address(PACE_KEYSTORE),
            abi.encodeCall(IPACEKeystore.signer, (sender, _rows()[0].id)),
            abi.encode(bytes12(uint96(1)), address(ecdsaVerifier))
        );
        _proveEcdsa(aliceKey, 0, _begin(sender));
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, Core.SignerChanged.selector);
        bytes32 digest = keccak256("op");
        bytes memory proof = _pack(_ecdsa(aliceKey, digest));
        vm.expectRevert(Core.SignerChanged.selector);
        _validate(account, digest, proof);
    }
}
