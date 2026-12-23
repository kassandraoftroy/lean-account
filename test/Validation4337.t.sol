// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IPortableAccount} from "../src/interfaces/IPortableAccount.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {PaymentWallet} from "./utils/PaymentWallet.sol";
import {Setup} from "./utils/Setup.sol";

contract Validation4337Test is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function _owner(address owner) private view returns (IPortableAccount.Signer memory) {
        return _signer(ecdsaAuthenticator, abi.encodePacked(owner));
    }

    function _digest(PackedUserOperation memory op, bytes memory update) private view returns (bytes32) {
        LeanAccount account = LeanAccount(payable(op.sender));
        return account.validationUpdateHash(
            op.sender, account.updateNonce(), account.signer(), entryPoint.getUserOpHash(op), update
        );
    }

    function _sign(PackedUserOperation memory op, bytes memory update) private view {
        op.signature = _updateSignature(update, _ecdsa(aliceKey, _digest(op, update)));
    }

    function _expectRejection(uint256 index, bytes memory reason) private {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, index, "AA23 reverted", reason));
    }

    function test_validationUpdateHashMatchesWalletTypedData() public view {
        IPortableAccount.Signer memory initial = _owner(alice);
        address sender = factory.getAddress(initial, 0);
        bytes32 hash = keccak256("userOpHash");
        bytes memory update = abi.encodePacked(address(implementation));
        string memory typedData = string.concat(
            '{"primaryType":"ValidationUpdate","types":{"EIP712Domain":[',
            '{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"ValidationUpdate":[{"name":"version","type":"bytes4"},{"name":"state","type":"bytes32"},',
            '{"name":"userOpHash","type":"bytes32"},{"name":"execution","type":"bytes"}]},',
            '"domain":{"name":"LeanAccount","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(sender),
            '"},"message":{"version":"0x424c3031","state":"',
            vm.toString(keccak256(abi.encode(address(implementation), uint256(1), initial))),
            '","userOpHash":"',
            vm.toString(hash),
            '","execution":"',
            vm.toString(update),
            '"}}'
        );
        assertEq(
            implementation.validationUpdateHash(sender, 1, initial, hash, update), vm.eip712HashTypedData(typedData)
        );
    }

    function test_firstUserOpBindsDeploymentMigrationAndPaymentWithOnePqSignature() public {
        LeanSphincsSigner.Key memory key = _key("first migration");
        IPortableAccount.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        address predicted = factory.getAddress(initial, 7);
        PaymentWallet target = new PaymentWallet(entryPoint);
        bytes memory payment = abi.encodeCall(target.pay, (recipient, 1 ether));
        PackedUserOperation memory op = _deployOp(initial, 7, payment);
        assertEq(op.sender, predicted);
        vm.deal(predicted, 4 ether);
        bytes memory update = abi.encodePacked(address(target));
        // The proxy does not exist yet. Compute its digest on the factory's pinned implementation.
        bytes32 digest =
            implementation.validationUpdateHash(op.sender, 0, initial, entryPoint.getUserOpHash(op), update);
        bytes memory proof = key.sign(digest, 0);

        op.signature = _updateSignature(abi.encodePacked(address(implementation)), proof);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(op.sender.code.length, 0);
        assertEq(op.sender.balance, 4 ether);
        assertEq(entryPoint.getNonce(op.sender, 0), 0);
        assertEq(recipient.balance, 0);

        op.signature = _updateSignature(update, proof);
        assertLe(abi.encode(op).length, 8192);
        emit log_named_uint("PQ deployment, migration and payment bytes", abi.encode(op).length);
        _handle(op);
        PaymentWallet account = PaymentWallet(payable(predicted));
        assertEq(account.implementation(), address(target));
        assertEq(account.updateNonce(), 1);
        assertEq(entryPoint.getNonce(op.sender, 0), 1);
        _assertSigner(LeanAccount(payable(predicted)), initial);
        assertEq(recipient.balance, 1 ether);

        // The destination now verifies its own raw signature without Lean's mode prefix.
        op = _op(predicted, "", payment);
        op.signature = key.sign(entryPoint.getUserOpHash(op), 0);
        _handle(op);
        assertEq(recipient.balance, 2 ether);
    }

    function test_secondMigrationCannotRedirectPendingPayment() public {
        IPortableAccount.Signer memory initial = _owner(alice);
        LeanAccount account = _create(initial);
        LeanAccount target = new LeanAccount(entryPoint, frameHelper);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _pay(account, 1 ether);
        _sign(ops[0], abi.encodePacked(address(target)));
        ops[1] = _op(address(account), "", "");
        ops[1].nonce = 1;
        bytes memory update = abi.encodePacked(address(implementation));
        bytes32 digest =
            target.validationUpdateHash(address(account), 1, initial, entryPoint.getUserOpHash(ops[1]), update);
        ops[1].signature = _updateSignature(update, _ecdsa(aliceKey, digest));
        _expectRejection(1, abi.encodeWithSelector(LeanAccount.PendingExecution.selector));
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);
        assertEq(recipient.balance, 0);
        _handle(ops[0]);
        assertEq(account.implementation(), address(target));
        assertEq(recipient.balance, 1 ether);
    }

    function test_pqRotationRequiresBothProofsInOneUserOperation() public {
        LeanSphincsSigner.Key memory current = _key("before");
        LeanSphincsSigner.Key memory replacement = _key("after");
        LeanAccount account = _aliceAccount(current);
        IPortableAccount.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        PackedUserOperation memory op = _op(address(account), "", "");
        // Match the demo's validation update under the assumed larger mempool limits.
        op.accountGasLimits = bytes32((uint256(900_000) << 128) | 30_000);
        op.preVerificationGas = 750_000;

        bytes memory update = bytes.concat(bytes20(0), abi.encode(next, bytes("")));
        op.signature = _updateSignature(update, current.sign(_digest(op, update), 0));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount.InvalidProof.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, _leanSphincsSigner(current.pkSeed, current.pkRoot));

        bytes memory proof = replacement.sign(account.setSignerHash(next), 0);
        update = bytes.concat(bytes20(0), abi.encode(next, proof));
        op.signature = _updateSignature(update, current.sign(_digest(op, update), 0));
        assertGt(abi.encode(op).length, 8192);
        emit log_named_uint("inline PQ rotation bytes", abi.encode(op).length);
        _handle(op);
        _assertSigner(account, next);
        assertEq(account.updateNonce(), 1);
        assertEq(entryPoint.getNonce(address(account), 0), 1);
    }

    function test_rotationAndMigrationSurviveFailedPaymentAndOnlyNewKeyWorks() public {
        LeanSphincsSigner.Key memory original = _key("before");
        LeanAccount account = _aliceAccount(original);
        LeanAccount target = new LeanAccount(entryPoint, frameHelper);
        LeanSphincsSigner.Key memory replacement = _key("after");
        IPortableAccount.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        bytes memory proof = replacement.sign(account.setSignerHash(next), 0);

        PackedUserOperation memory op = _pay(account, 20 ether);
        // Two PQ proofs exceed the public mempool size limit. Submit directly to the EntryPoint.
        bytes memory update = bytes.concat(bytes20(address(target)), abi.encode(next, proof));
        op.signature = _updateSignature(update, original.sign(_digest(op, update), 0));
        assertGt(abi.encode(op).length, 8192);
        emit log_named_uint("PQ rotation, migration and payment bytes", abi.encode(op).length);
        _handleFailedExecution(op);
        assertEq(recipient.balance, 0);
        assertEq(account.implementation(), address(target));
        assertEq(account.updateNonce(), 2);
        _assertSigner(account, next);

        op = _pay(account, 1 ether);
        op.signature = _pack(original.sign(entryPoint.getUserOpHash(op), 0));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _pack(replacement.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        vm.prank(address(account));
        vm.expectRevert(LeanAccount.InvalidProof.selector);
        account.setSigner4337(next, "");
    }

    function test_rotationOnlyVerifiesIncomingKeyAndExecutesBatch() public {
        LeanAccount account = _create(_owner(alice));
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccount.Signer memory next = _owner(bob);

        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(counter), 0, abi.encodeCall(counter.increment, ()));
        calls[1] = Execution(recipient, 1 ether, "");
        PackedUserOperation memory op = _op(address(account), "", _batch(calls));

        bytes memory proof = _ecdsa(aliceKey, account.setSignerHash(next));
        _sign(op, bytes.concat(bytes20(0), abi.encode(next, proof)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount.InvalidProof.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
        assertEq(recipient.balance, 0);
        _assertSigner(account, _owner(alice));

        proof = _ecdsa(bobKey, account.setSignerHash(next));
        _sign(op, bytes.concat(bytes20(0), abi.encode(next, proof)));
        _handle(op);
        assertEq(account.updateNonce(), 1);
        assertEq(account.implementation(), address(implementation));
        assertEq(counter.count(), 1);
        assertEq(recipient.balance, 1 ether);
        _assertSigner(account, next);
    }

    function test_invalidMigrationRollsBackRotation() public {
        LeanAccount account = _create(_owner(alice));
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccount.Signer memory next = _owner(bob);
        bytes memory proof = _ecdsa(bobKey, account.setSignerHash(next));
        bytes memory rotation = abi.encode(next, proof);
        PackedUserOperation memory op = _pay(account, 1 ether);
        _sign(op, bytes.concat(bytes20(address(counter)), rotation));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount.InvalidImplementation.selector, address(counter)));
        _handle(op);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(account.updateNonce(), 0);
        assertEq(account.implementation(), address(implementation));
        _assertSigner(account, _owner(alice));
        assertEq(recipient.balance, 0);

        LeanAccount target = new LeanAccount(entryPoint, frameHelper);
        _sign(op, bytes.concat(bytes20(address(target)), rotation));
        _handle(op);
        assertEq(account.implementation(), address(target));
        assertEq(account.updateNonce(), 2);
        _assertSigner(account, next);
        assertEq(recipient.balance, 1 ether);
    }

    function test_updateCannotRunArbitrarySetupOrAnUnsupportedSelector() public {
        LeanAccount account = _create(_owner(alice));
        bytes memory action = abi.encodeCall(IPortableAccount.migrate, (address(implementation), ""));
        PackedUserOperation memory op = _op(address(account), "", action);
        _sign(op, abi.encodePacked(address(implementation)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount.UnsupportedExecution.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
        op.callData = "";
        _sign(op, abi.encodePacked(address(0)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount.InvalidUpdate.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
    }

    function test_malformedEnvelopeAndStaleAuthorityFailBeforeWriting() public {
        LeanAccount account = _create(_owner(alice));
        PackedUserOperation memory op = _op(address(account), "", "");
        bytes32 hash = entryPoint.getUserOpHash(op);
        assertEq(_validate(account, hash, "BL01"), 1);
        assertEq(_validate(account, hash, abi.encodePacked("BL01", type(uint32).max)), 1);
        assertEq(_validate(account, hash, _updateSignature(new bytes(19), "")), 1);

        bytes memory update = abi.encodePacked(address(implementation));
        bytes32 wrongNonce = account.validationUpdateHash(op.sender, 1, _owner(alice), hash, update);
        bytes32 wrongSigner = account.validationUpdateHash(op.sender, 0, _owner(recipient), hash, update);
        LeanAccount other = new LeanAccount(entryPoint, frameHelper);
        bytes32 wrongSource = other.validationUpdateHash(op.sender, 0, _owner(alice), hash, update);
        bytes32[4] memory invalid = [wrongNonce, wrongSigner, wrongSource, hash];
        for (uint256 i; i < invalid.length; ++i) {
            op.signature = _updateSignature(update, _ecdsa(aliceKey, invalid[i]));
            _expectFailedOp("AA24 signature error");
            _handle(op);
        }
        assertEq(account.updateNonce(), 0);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        _sign(op, update);
        _handle(op);
        assertEq(account.updateNonce(), 1);
    }

    function test_paymentRequiresSameEntryPointButMigrationAloneCanSwitch() public {
        LeanAccount account = _create(_owner(alice));
        LeanAccount other = new LeanAccount(new EntryPoint(), frameHelper);
        PackedUserOperation memory op = _pay(account, 1 ether);
        _sign(op, abi.encodePacked(address(other)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount.UnsupportedExecution.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
        assertEq(account.implementation(), address(implementation));
        assertEq(recipient.balance, 0);
        op.callData = "";
        _sign(op, abi.encodePacked(address(other)));
        _handle(op);
        assertEq(account.implementation(), address(other));
    }

    function test_delegatedEOACannotUseValidationTimeMigration() public {
        vm.setEvmVersion("prague");
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        LeanAccount account = LeanAccount(payable(alice));
        vm.deal(alice, 1 ether);
        IPortableAccount.Signer memory initial = _owner(alice);
        vm.prank(alice);
        account.initialize4337(initial);
        PackedUserOperation memory op = _op(alice, "", "");
        _sign(op, abi.encodePacked(address(implementation)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount.InvalidUpdate.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, initial);
    }

    function test_laterValidationCannotRedirectAPendingApplication() public {
        LeanAccount account = _create(_owner(alice));
        LeanAccount target = new LeanAccount(entryPoint, frameHelper);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _pay(account, 1 ether);
        ops[0].signature = _pack(_ecdsa(aliceKey, entryPoint.getUserOpHash(ops[0])));
        ops[1] = _op(address(account), "", "");
        ops[1].nonce = 1;
        _sign(ops[1], abi.encodePacked(address(target)));
        _expectRejection(1, abi.encodeWithSelector(LeanAccount.PendingExecution.selector));
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        assertEq(recipient.balance, 0);
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
    }
}
