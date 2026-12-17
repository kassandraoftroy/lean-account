// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

contract Validation4337Test is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function _list(address owner) private view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(owner));
    }

    function _digest(PackedUserOperation memory op, bytes memory update) private view returns (bytes32) {
        LeanAccountWith4337 account = LeanAccountWith4337(payable(op.sender));
        return account.validationUpdateHash(
            op.sender, account.updateNonce(), account.signers(), entryPoint.getUserOpHash(op), update
        );
    }

    function _sign(PackedUserOperation memory op, bytes memory update) private view {
        op.signature = _updateSignature(update, _pack(_ecdsa(aliceKey, _digest(op, update))));
    }

    function _expectRejection(uint256 index, bytes memory reason) private {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, index, "AA23 reverted", reason));
    }

    function test_validationUpdateHashMatchesWalletTypedData() public view {
        Core.Signer[] memory initial = _list(alice);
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

    function test_secondMigrationCannotRedirectPendingPayment() public {
        Core.Signer[] memory initial = _list(alice);
        LeanAccountWith4337 account = _create(initial);
        LeanAccountWith4337 target = new LeanAccountWith4337(entryPoint, frameHelper);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _pay(account, 1 ether);
        _sign(ops[0], abi.encodePacked(address(target)));
        ops[1] = _op(address(account), "", "");
        ops[1].nonce = 1;
        bytes memory update = abi.encodePacked(address(implementation));
        bytes32 digest =
            target.validationUpdateHash(address(account), 1, initial, entryPoint.getUserOpHash(ops[1]), update);
        ops[1].signature = _updateSignature(update, _pack(_ecdsa(aliceKey, digest)));
        _expectRejection(1, abi.encodeWithSelector(LeanAccountWith4337.PendingExecution.selector));
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);
        assertEq(recipient.balance, 0);
        _handle(ops[0]);
        assertEq(account.implementation(), address(target));
        assertEq(recipient.balance, 1 ether);
    }

    function test_rotationAndMigrationSurviveFailedPaymentAndOnlyNewKeyWorks() public {
        LeanSphincsSigner.Key memory original = _key("before");
        LeanAccountWith4337 account = _aliceAccount(original);
        LeanAccountWith4337 target = new LeanAccountWith4337(entryPoint, frameHelper);
        LeanSphincsSigner.Key memory replacement = _key("after");
        Core.Signer[] memory next = _leanSphincsSigners(replacement.pkSeed, replacement.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = replacement.sign(account.setSignersHash(next), 0);
        account.proveSigners4337(next, proofs);

        PackedUserOperation memory op = _pay(account, 20 ether);
        op.accountGasLimits = bytes32((uint256(495_000) << 128) | 250_000);
        op.preVerificationGas = 450_000;
        bytes memory update = bytes.concat(bytes20(address(target)), abi.encode(next, new bytes[](0)));
        op.signature = _updateSignature(update, _hybrid(aliceKey, original, _digest(op, update)));
        assertLe(abi.encode(op).length, 8192);
        emit log_named_uint("Staged rotation, migration and payment bytes", abi.encode(op).length);
        _handleFailedExecution(op);
        assertEq(recipient.balance, 0);
        assertEq(account.implementation(), address(target));
        assertEq(account.updateNonce(), 2);
        _assertSigners(account, next);

        op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, original, entryPoint.getUserOpHash(op));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _pack(replacement.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        vm.prank(address(account));
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSigners4337(next, new bytes[](0));
    }

    function test_rotationOnlyVerifiesIncomingKeyAndExecutesBatch() public {
        LeanAccountWith4337 account = _create(_list(alice));
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        Core.Signer[] memory next = _list(bob);
        bytes[] memory proofs = new bytes[](1);
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(counter), 0, abi.encodeCall(counter.increment, ()));
        calls[1] = Execution(recipient, 1 ether, "");
        PackedUserOperation memory op = _op(address(account), "", _batch(calls));

        proofs[0] = _ecdsa(aliceKey, account.setSignersHash(next));
        _sign(op, bytes.concat(bytes20(0), abi.encode(next, proofs)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccountWith4337.InvalidProof.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
        assertEq(recipient.balance, 0);
        _assertSigners(account, _list(alice));

        proofs[0] = _ecdsa(bobKey, account.setSignersHash(next));
        _sign(op, bytes.concat(bytes20(0), abi.encode(next, proofs)));
        _handle(op);
        assertEq(account.updateNonce(), 1);
        assertEq(account.implementation(), address(implementation));
        assertEq(counter.count(), 1);
        assertEq(recipient.balance, 1 ether);
        _assertSigners(account, next);
    }

    function test_invalidMigrationRollsBackRotationAndStagedProofConsumption() public {
        LeanAccountWith4337 account = _create(_list(alice));
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        Core.Signer[] memory next = _list(bob);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _ecdsa(bobKey, account.setSignersHash(next));
        account.proveSigners4337(next, proofs);
        bytes memory rotation = abi.encode(next, new bytes[](0));
        PackedUserOperation memory op = _pay(account, 1 ether);
        _sign(op, bytes.concat(bytes20(address(counter)), rotation));
        _expectRejection(0, abi.encodeWithSelector(Core.InvalidImplementation.selector, address(counter)));
        _handle(op);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(account.updateNonce(), 0);
        assertEq(account.implementation(), address(implementation));
        _assertSigners(account, _list(alice));
        assertEq(recipient.balance, 0);

        LeanAccountWith4337 target = new LeanAccountWith4337(entryPoint, frameHelper);
        _sign(op, bytes.concat(bytes20(address(target)), rotation));
        _handle(op);
        assertEq(account.implementation(), address(target));
        assertEq(account.updateNonce(), 2);
        _assertSigners(account, next);
        assertEq(recipient.balance, 1 ether);
    }

    function test_updateCannotRunArbitrarySetupOrAnUnsupportedSelector() public {
        LeanAccountWith4337 account = _create(_list(alice));
        bytes memory action = abi.encodeCall(Core.migrate, (address(implementation), ""));
        PackedUserOperation memory op = _op(address(account), "", action);
        _sign(op, abi.encodePacked(address(implementation)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccountWith4337.UnsupportedExecution.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
        op.callData = "";
        _sign(op, abi.encodePacked(address(0)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccountWith4337.InvalidUpdate.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
    }

    function test_malformedEnvelopeAndStaleAuthorityFailBeforeWriting() public {
        LeanAccountWith4337 account = _create(_list(alice));
        PackedUserOperation memory op = _op(address(account), "", "");
        bytes32 hash = entryPoint.getUserOpHash(op);
        assertEq(_validate(account, hash, "BL01"), 1);
        assertEq(_validate(account, hash, abi.encodePacked("BL01", type(uint32).max)), 1);
        assertEq(_validate(account, hash, _updateSignature(new bytes(19), "")), 1);

        bytes memory update = abi.encodePacked(address(implementation));
        bytes32 wrongNonce = account.validationUpdateHash(op.sender, 1, _list(alice), hash, update);
        bytes32 wrongList = account.validationUpdateHash(op.sender, 0, _list(recipient), hash, update);
        LeanAccountWith4337 other = new LeanAccountWith4337(entryPoint, frameHelper);
        bytes32 wrongSource = other.validationUpdateHash(op.sender, 0, _list(alice), hash, update);
        bytes32[4] memory invalid = [wrongNonce, wrongList, wrongSource, hash];
        for (uint256 i; i < invalid.length; ++i) {
            op.signature = _updateSignature(update, _pack(_ecdsa(aliceKey, invalid[i])));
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
        LeanAccountWith4337 account = _create(_list(alice));
        LeanAccountWith4337 other = new LeanAccountWith4337(new EntryPoint(), frameHelper);
        PackedUserOperation memory op = _pay(account, 1 ether);
        _sign(op, abi.encodePacked(address(other)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccountWith4337.UnsupportedExecution.selector));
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
        LeanAccountWith4337 account = LeanAccountWith4337(payable(alice));
        vm.deal(alice, 1 ether);
        Core.Signer[] memory list = _list(alice);
        vm.prank(alice);
        account.initialize4337(list);
        PackedUserOperation memory op = _op(alice, "", "");
        _sign(op, abi.encodePacked(address(implementation)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccountWith4337.InvalidUpdate.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
        _assertSigners(account, list);
    }

    function test_laterValidationCannotRedirectAPendingApplication() public {
        LeanAccountWith4337 account = _create(_list(alice));
        LeanAccountWith4337 target = new LeanAccountWith4337(entryPoint, frameHelper);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _pay(account, 1 ether);
        ops[0].signature = _pack(_ecdsa(aliceKey, entryPoint.getUserOpHash(ops[0])));
        ops[1] = _op(address(account), "", "");
        ops[1].nonce = 1;
        _sign(ops[1], abi.encodePacked(address(target)));
        _expectRejection(1, abi.encodeWithSelector(LeanAccountWith4337.PendingExecution.selector));
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        assertEq(recipient.balance, 0);
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
    }
}
