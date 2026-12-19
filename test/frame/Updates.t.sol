// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {FrameSetup} from "./FrameSetup.sol";

contract FrameUpdatesTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    /// Place the guard on the source implementation so it remains callable across a migration.
    function _guard(address previousTarget, bool updated) private returns (bool) {
        model.beginGuard(previousTarget, updated);
        return _senderFrame(address(frameCode), 0, abi.encodeCall(frameCode.requireUpdateSuccess, ()));
    }

    /// The application batch starts with the guard. If the preceding update failed it gets skipped.
    function _guardedMigration(address sender, address destination) private {
        _proveEcdsa(aliceKey, 0, _begin(sender));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        bool updated = _senderFrame(sender, 0, abi.encodeCall(IPortableAccountCore.migrate, (destination, "")));
        bool passed = _guard(sender, updated);
        assertEq(passed, updated);
        if (passed) assertTrue(_senderFrame(address(counter), 0, abi.encodeCall(counter.increment, ())));
    }

    function test_guardSkipsApplicationAfterFailedUpdateAndAllowsSuccessfulRetry() public {
        IPortableAccountCore.Signer memory initial = _signer(ecdsaVerifier, aliceBytes);
        LeanAccountBase account = _createAs(initial, address(frameCode));
        _guardedMigration(address(account), address(counter));
        assertEq(counter.count(), 0);
        assertEq(account.implementation(), address(frameCode));
        assertEq(account.updateNonce(), 0);
        _guardedMigration(address(account), address(implementation));
        assertEq(counter.count(), 1);
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 1);
    }

    function test_guardRejectsSuccessAtAnUnrelatedTarget() public {
        IPortableAccountCore.Signer memory initial = _signer(ecdsaVerifier, aliceBytes);
        address sender = address(_createAs(initial, address(frameCode)));
        _proveEcdsa(aliceKey, 0, _begin(sender));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 0, ""));
        assertFalse(_guard(recipient, true));
    }

    function test_applicationFailurePreservesStandaloneAndBatchedFrameUpdates() public {
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccountCore.Signer memory initial = _signer(ecdsaVerifier, aliceBytes);
        IPortableAccountCore.Signer memory next = _signer(ecdsaVerifier, abi.encodePacked(bob));
        LeanAccountBase account = _createAs(initial, address(frameCode));
        address proxy = address(account);
        bytes32 hash = _begin(proxy);
        _proveEcdsa(aliceKey, 0, hash);
        _proveEcdsa(bobKey, 0, hash);
        _verify(proxy, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(proxy, 0, abi.encodeCall(account.setSigner, (next))));
        assertEq(account.updateNonce(), 1);
        _assertSigner(account, next);

        hash = _begin(proxy);
        _proveEcdsa(bobKey, 0, hash);
        _proveEcdsa(aliceKey, 0, hash);
        _verify(proxy, APPROVE_EXECUTION_AND_PAYMENT);
        bytes memory action = abi.encodeCall(account.setSignerAndMigrate, (initial, address(implementation), ""));
        vm.expectRevert(IPortableAccountCore.NotSelf.selector);
        account.setSignerAndMigrate(initial, address(implementation), "");
        assertTrue(_senderFrame(proxy, 0, action));
        assertTrue(_guard(proxy, true));
        // Empty calldata reverts at Counter, leaving the preceding signer and wallet updates intact.
        assertFalse(_senderFrame(address(counter), 0, ""));
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 3);
        _assertSigner(account, initial);
    }

    function test_frameRotationRequiresBothKeysAndRollsBackOnFailedDelegation() public {
        _delegate(address(frameCode));
        LeanAccountBase account = LeanAccountBase(payable(alice));
        LeanSphincsSigner.Key memory original = _key("original");
        IPortableAccountCore.Signer memory initial = _leanSphincsSigner(original.pkSeed, original.pkRoot);
        _proved(true, original);
        vm.prank(alice);
        account.initialize(initial);
        assertEq(account.updateNonce(), 0);

        LeanSphincsSigner.Key memory replacement = _key("replacement");
        IPortableAccountCore.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        bytes memory action = abi.encodeCall(account.setSignerAndMigrate, (next, address(implementation), ""));
        // A legacy EOA can self-call with its ECDSA key. It still needs the original PQ key.
        _proved(true, replacement);
        vm.prank(alice, alice);
        vm.expectRevert(_missing(leanSphincsProof, keccak256(_publicKey(original))));
        account.setSignerAndMigrate(next, address(implementation), "");

        _proved(false, original);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(alice, 0, action), "no replacement claim");
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, initial);

        bytes32 hash = _proved(false, original);
        _proveLeanSphincs(replacement, 0, hash);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        model.setRefuseDelegation(true);
        assertFalse(_senderFrame(alice, 0, action));
        assertEq(account.updateNonce(), 0);
        assertEq(model.pendingDelegate(alice), address(0));
        _assertSigner(account, initial);

        model.setRefuseDelegation(false);
        hash = _proved(false, original);
        _proveLeanSphincs(replacement, 0, hash);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(alice, 0, action));
        assertEq(model.pendingDelegate(alice), address(implementation));
        assertEq(account.updateNonce(), 2);
        _assertSigner(account, next);
    }

    function test_4337DelegateAcceptsOnlyTheEntryPointAndChecksTheIncomingProof() public {
        _delegate(address(frameCode));
        LeanAccountWith4337 account = LeanAccountWith4337(payable(alice));
        vm.deal(alice, 1 ether);
        LeanSphincsSigner.Key memory original = _key("original");
        IPortableAccountCore.Signer memory initial = _leanSphincsSigner(original.pkSeed, original.pkRoot);
        vm.prank(alice, alice);
        account.initialize4337(initial);

        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccountCore.Signer memory next = _signer(ecdsaVerifier, abi.encodePacked(bob));
        bytes32 digest = account.setSignerHash(next);
        bytes memory proof = _ecdsa(aliceKey, digest);
        vm.prank(address(entryPoint));
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSignerAndMigrate4337(next, proof, address(implementation), "");

        proof = _ecdsa(bobKey, digest);
        vm.prank(alice, alice);
        vm.expectPartialRevert(LeanAccountWith4337.NotFromEntryPoint.selector);
        account.setSignerAndMigrate4337(next, proof, address(implementation), "");
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, initial);

        // Begin a modeled transaction for SETSELFDELEGATE. Authorization comes entirely from the UserOp.
        _begin(alice);
        bytes memory action =
            abi.encodeCall(account.setSignerAndMigrate4337, (next, proof, address(implementation), ""));
        PackedUserOperation memory op = _op(alice, "", action);
        op.signature = _pack(original.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(model.pendingDelegate(alice), address(implementation));
        assertEq(account.updateNonce(), 2);
        _assertSigner(account, next);
    }
}
