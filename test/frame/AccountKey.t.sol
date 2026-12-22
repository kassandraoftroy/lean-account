// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore as Core, SIGNER_STORAGE} from "../../src/interfaces/IPortableAccountCore.sol";
import {IFrameVerifier} from "../../src/interfaces/IFrameVerifier.sol";
import {IVerifier} from "../../src/interfaces/IVerifier.sol";
import {KEY_SLOT} from "../../src/libraries/AccountKey.sol";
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
            SIGNER_STORAGE,
            keccak256(abi.encode(uint256(keccak256("leanaccount.storage.Signer")) - 1)) & ~bytes32(uint256(0xff))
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

    function test_staleProtocolRowAloneGrantsNoAuthorityBeforeInitialization() public {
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
        assertEq(address(account.signer().verifier), address(0));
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
}
