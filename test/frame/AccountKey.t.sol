// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore as Core} from "../../src/interfaces/IPortableAccountCore.sol";
import {IFrameVerifier} from "../../src/interfaces/IFrameVerifier.sol";
import {IVerifier} from "../../src/interfaces/IVerifier.sol";
import {IPACEKeystore} from "../../src/interfaces/IPACEKeystore.sol";
import {MockPACEKeystore} from "../../src/mocks/MockPACEKeystore.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {PACE_KEYSTORE, PACE_STORAGE} from "../../src/libraries/AccountKey.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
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
    function _assertKey(address account, address verifier, bytes memory key) private view {
        IPACEKeystore.Key memory row = PACE_KEYSTORE.readKey(account);
        assertEq(row.proofVerifier, verifier);
        assertEq(row.key, key);
        assertEq(address(row.adapter), address(Core(account).signer().verifier));
        assertEq(row.keyLength, Core(account).signer().key.length);
    }

    function test_activationAndNonceLocation() public pure {
        assertEq(
            PACE_STORAGE,
            keccak256(abi.encode(uint256(keccak256("leanaccount.storage.PACE")) - 1)) & ~bytes32(uint256(0xff))
        );
    }

    // We assume Frames mempool rules and ERC-7562 treat only the sender's PACE row as sender
    // storage, including during deployment without a factory stake. This test checks slot scope only.
    function test_keystoreReadsOnlySenderAssociatedSlots() public {
        LeanSphincsSigner.Key memory key = _key("slots");
        LeanAccountWith4337 account = _aliceAccount(key);
        vm.record();
        _assertSigner(account, _leanSphincsSigner(key.pkSeed, key.pkRoot));
        (bytes32[] memory reads,) = vm.accesses(address(PACE_KEYSTORE));
        uint256 base = uint256(keccak256(abi.encode(address(account), uint256(0))));
        assertGe(reads.length, 4);
        for (uint256 i; i < reads.length; ++i) {
            assertLt(uint256(reads[i]) - base, 4);
        }
    }

    function test_directKeystoreWritesCannotBypassRotation() public {
        Core.Signer memory initial = _signer(ecdsaVerifier, aliceBytes);
        LeanAccountWith4337 account = _createAs(initial, address(frameCode));
        IPACEKeystore.Key memory other = PACE_KEYSTORE.readKey(address(account));
        other.key = abi.encode(recipient);
        bytes memory data = abi.encodeCall(IPACEKeystore.setKey, (other));
        PackedUserOperation memory op = _op(address(account), "", _singleCall(address(PACE_KEYSTORE), 0, data));
        op.signature = _pack(_ecdsa(aliceKey, entryPoint.getUserOpHash(op)));
        _handleFailedExecution(op);
        _proveEcdsa(aliceKey, 0, _begin(address(account)));
        _verify(address(account), APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(address(PACE_KEYSTORE), 0, data));
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, initial);
        // Another caller can only register a row for itself.
        vm.prank(recipient);
        PACE_KEYSTORE.setKey(other);
        _assertSigner(account, initial);
        vm.prank(recipient);
        vm.expectRevert(MockPACEKeystore.UnauthorizedWrite.selector);
        PACE_KEYSTORE.setKey(other);
    }

    function test_rotationReplacesTheEntireExternalKey() public {
        address verifier = address(new AcceptsEverything());
        bytes memory longKey = abi.encode(keccak256("a"), keccak256("b"));
        Core.Signer memory initial = _signer(new ThirdScheme(verifier), longKey);
        LeanAccountWith4337 account = _createAs(initial, address(frameCode));
        address sender = address(account);
        _assertSigner(account, initial);
        _assertKey(sender, verifier, longKey);
        LeanSphincsSigner.Key memory key = _key("rotate");
        Core.Signer memory next = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        bytes32 digest = _begin(sender);
        model.proofFrame(verifier, longKey, 0, "");
        _proveLeanSphincs(key, 0, digest);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccountBase.setSigner, (next))));
        _assertSigner(account, next);
        assertEq(account.updateNonce(), 1);
        _proveLeanSphincs(key, 0, _begin(sender));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
    }

    function test_opaqueMappingCannotBeRecoveredFromTheClaim() public {
        Core.Signer memory initial = _signer(new HashedKeyAdapter(), "opaque key");
        vm.expectPartialRevert(Core.InvalidKey.selector);
        implementation.checkSigner(initial);
    }

    function test_preexistingRowIsInactiveUntilExplicitlyAdoptedAndCannotBeOverwrittenBySetup() public {
        Core.Signer memory initial = _signer(ecdsaVerifier, aliceBytes);
        LeanAccountWith4337 source = _create(initial);
        IPACEKeystore.Key memory row = PACE_KEYSTORE.readKey(address(source));
        assertEq(row.key, abi.encode(alice));
        assertEq(row.keyLength, 20);
        vm.prank(alice);
        PACE_KEYSTORE.setKey(row);

        _delegate(address(frameCode));
        LeanAccountWith4337 account = LeanAccountWith4337(payable(alice));
        assertEq(address(account.signer().verifier), address(0));
        _proveEcdsa(aliceKey, 0, _begin(alice));
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, Core.NoSigner.selector);
        bytes32 message = keccak256("app message");
        bytes memory proof = _ecdsa(aliceKey, account.messageHash(message));
        assertEq(account.isValidSignature(message, proof), bytes4(0xffffffff));

        Core.Signer memory other = _signer(ecdsaVerifier, abi.encodePacked(recipient));
        vm.prank(alice);
        vm.expectRevert(Core.SignerChanged.selector);
        account.initialize4337(other);
        assertEq(address(account.signer().verifier), address(0));
        vm.prank(alice);
        account.initialize4337(initial);
        _assertSigner(account, initial);
        _assertKey(alice, SECP256K1_VERIFIER, abi.encode(alice));
        assertEq(account.updateNonce(), 0);
    }
}
