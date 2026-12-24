// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IPortableAccountClassic} from "../src/interfaces/IPortableAccountClassic.sol";
import {IKeyId} from "../src/interfaces/IKeyId.sol";
import {LeanAccount4337} from "../src/LeanAccount4337.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {PaymentWallet} from "./utils/PaymentWallet.sol";
import {Setup} from "./utils/Setup.sol";

contract Validation4337Test is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function _owner(address owner) private view returns (IPortableAccountCore.Signer memory) {
        return _signer(ecdsaAuthenticator, abi.encodePacked(owner));
    }

    function _digest(PackedUserOperation memory op, bytes memory update, IPortableAccountCore.Signer memory signer)
        private
        view
        returns (bytes32)
    {
        LeanAccount4337 account = LeanAccount4337(payable(op.sender));
        return account.validationUpdateHash(
            op.sender,
            account.updateNonce(),
            IKeyId(address(signer.authenticator)).keyId(signer.key),
            address(signer.authenticator),
            entryPoint.getUserOpHash(op),
            update
        );
    }

    function _sign(PackedUserOperation memory op, bytes memory update) private view {
        op.signature = _updateSignature(update, _owner(alice), _ecdsa(aliceKey, _digest(op, update, _owner(alice))));
    }

    function _expectRejection(uint256 index, bytes memory reason) private {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, index, "AA23 reverted", reason));
    }

    function test_validationUpdateHashMatchesWalletTypedData() public view {
        IPortableAccountCore.Signer memory initial = _owner(alice);
        bytes32 id = ecdsaAuthenticator.keyId(initial.key);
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
            vm.toString(keccak256(abi.encode(address(implementation), uint256(1), id, initial.authenticator))),
            '","userOpHash":"',
            vm.toString(hash),
            '","execution":"',
            vm.toString(update),
            '"}}'
        );
        assertEq(
            implementation.validationUpdateHash(sender, 1, id, address(initial.authenticator), hash, update),
            vm.eip712HashTypedData(typedData)
        );
    }

    function test_firstUserOpBindsDeploymentMigrationAndPaymentWithOnePqSignature() public {
        LeanSphincsSigner.Key memory key = _key("first migration");
        IPortableAccountCore.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        address predicted = factory.getAddress(initial, 7);
        PaymentWallet target = new PaymentWallet(entryPoint, keystore);
        bytes memory payment = abi.encodeCall(target.pay, (recipient, 1 ether));
        PackedUserOperation memory op = _deployOp(initial, 7, payment);
        assertEq(op.sender, predicted);
        vm.deal(predicted, 4 ether);
        bytes memory update = abi.encodePacked(address(target));
        // The proxy does not exist yet. Compute its digest on the factory's pinned implementation.
        bytes32 digest = implementation.validationUpdateHash(
            op.sender, 0, keccak256(initial.key), address(initial.authenticator), entryPoint.getUserOpHash(op), update
        );
        bytes memory proof = key.sign(digest, 0);

        op.signature = _updateSignature(abi.encodePacked(address(implementation)), initial, proof);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(op.sender.code.length, 0);
        assertEq(op.sender.balance, 4 ether);
        assertEq(entryPoint.getNonce(op.sender, 0), 0);
        assertEq(recipient.balance, 0);

        op.signature = _updateSignature(update, initial, proof);
        assertLe(abi.encode(op).length, 8192);
        emit log_named_uint("PQ deployment, migration and payment bytes", abi.encode(op).length);
        _handle(op);
        PaymentWallet account = PaymentWallet(payable(predicted));
        assertEq(account.implementation(), address(target));
        assertEq(account.updateNonce(), 1);
        assertEq(entryPoint.getNonce(op.sender, 0), 1);
        _assertSigner(LeanAccount4337(payable(predicted)), initial);
        assertEq(recipient.balance, 1 ether);

        // The destination accepts the same Keystore auth as the source account.
        op = _op(predicted, "", payment);
        op.signature = _auth(initial, key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 2 ether);
    }

    function test_secondMigrationCannotRedirectPendingPayment() public {
        IPortableAccountCore.Signer memory initial = _owner(alice);
        LeanAccount4337 account = _create(initial);
        LeanAccount4337 target = new LeanAccount4337(entryPoint, keystore);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _pay(account, 1 ether);
        _sign(ops[0], abi.encodePacked(address(target)));
        ops[1] = _op(address(account), "", "");
        ops[1].nonce = 1;
        bytes memory update = abi.encodePacked(address(implementation));
        bytes32 digest = target.validationUpdateHash(
            address(account),
            1,
            ecdsaAuthenticator.keyId(initial.key),
            address(initial.authenticator),
            entryPoint.getUserOpHash(ops[1]),
            update
        );
        ops[1].signature = _updateSignature(update, initial, _ecdsa(aliceKey, digest));
        _expectRejection(1, abi.encodeWithSelector(LeanAccount4337.PendingExecution.selector));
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
        LeanAccount4337 account = _aliceAccount(current);
        IPortableAccountCore.Signer memory initial = _leanSphincsSigner(current.pkSeed, current.pkRoot);
        IPortableAccountCore.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        PackedUserOperation memory op = _op(address(account), "", "");
        // Match the demo's validation update under the assumed larger mempool limits.
        op.accountGasLimits = bytes32((uint256(900_000) << 128) | 30_000);
        op.preVerificationGas = 750_000;

        bytes memory update = bytes.concat(bytes20(0), abi.encode(next, bytes("")));
        op.signature = _updateSignature(update, initial, current.sign(_digest(op, update, initial), 0));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount4337.InvalidProof.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, _leanSphincsSigner(current.pkSeed, current.pkRoot));

        bytes memory proof = replacement.sign(account.setSignerHash(next), 0);
        update = bytes.concat(bytes20(0), abi.encode(next, proof));
        op.signature = _updateSignature(update, initial, current.sign(_digest(op, update, initial), 0));
        assertGt(abi.encode(op).length, 8192);
        emit log_named_uint("inline PQ rotation bytes", abi.encode(op).length);
        _handle(op);
        _assertSigner(account, next);
        assertEq(account.updateNonce(), 1);
        assertEq(entryPoint.getNonce(address(account), 0), 1);
    }

    function test_rotationAndMigrationSurviveFailedPaymentAndOnlyNewKeyWorks() public {
        LeanSphincsSigner.Key memory original = _key("before");
        LeanAccount4337 account = _aliceAccount(original);
        IPortableAccountCore.Signer memory initial = _leanSphincsSigner(original.pkSeed, original.pkRoot);
        LeanAccount4337 target = new LeanAccount4337(entryPoint, keystore);
        LeanSphincsSigner.Key memory replacement = _key("after");
        IPortableAccountCore.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        bytes memory proof = replacement.sign(account.setSignerHash(next), 0);

        PackedUserOperation memory op = _pay(account, 20 ether);
        // Two PQ proofs exceed the public mempool size limit. Submit directly to the EntryPoint.
        bytes memory update = bytes.concat(bytes20(address(target)), abi.encode(next, proof));
        op.signature = _updateSignature(update, initial, original.sign(_digest(op, update, initial), 0));
        assertGt(abi.encode(op).length, 8192);
        emit log_named_uint("PQ rotation, migration and payment bytes", abi.encode(op).length);
        _handleFailedExecution(op);
        assertEq(recipient.balance, 0);
        assertEq(account.implementation(), address(target));
        assertEq(account.updateNonce(), 2);
        _assertSigner(account, next);

        op = _pay(account, 1 ether);
        op.signature = _auth(initial, original.sign(entryPoint.getUserOpHash(op), 0));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _auth(next, replacement.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        vm.prank(address(account));
        vm.expectRevert(LeanAccount4337.InvalidProof.selector);
        account.setSigner4337(keccak256(next.key), next, "");
    }

    function test_rotationOnlyVerifiesIncomingKeyAndExecutesBatch() public {
        LeanAccount4337 account = _create(_owner(alice));
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccountCore.Signer memory next = _owner(bob);

        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(counter), 0, abi.encodeCall(counter.increment, ()));
        calls[1] = Execution(recipient, 1 ether, "");
        PackedUserOperation memory op = _op(address(account), "", _batch(calls));

        bytes memory proof = _ecdsa(aliceKey, account.setSignerHash(next));
        _sign(op, bytes.concat(bytes20(0), abi.encode(next, proof)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount4337.InvalidProof.selector));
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
        LeanAccount4337 account = _create(_owner(alice));
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccountCore.Signer memory next = _owner(bob);
        bytes memory proof = _ecdsa(bobKey, account.setSignerHash(next));
        bytes memory rotation = abi.encode(next, proof);
        PackedUserOperation memory op = _pay(account, 1 ether);
        _sign(op, bytes.concat(bytes20(address(counter)), rotation));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount4337.InvalidImplementation.selector, address(counter)));
        _handle(op);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(account.updateNonce(), 0);
        assertEq(account.implementation(), address(implementation));
        _assertSigner(account, _owner(alice));
        assertEq(recipient.balance, 0);

        LeanAccount4337 target = new LeanAccount4337(entryPoint, keystore);
        _sign(op, bytes.concat(bytes20(address(target)), rotation));
        _handle(op);
        assertEq(account.implementation(), address(target));
        assertEq(account.updateNonce(), 2);
        _assertSigner(account, next);
        assertEq(recipient.balance, 1 ether);
    }

    function test_updateCannotRunArbitrarySetupOrAnUnsupportedSelector() public {
        LeanAccount4337 account = _create(_owner(alice));
        bytes memory action = abi.encodeCall(IPortableAccountClassic.migrate, (address(implementation), ""));
        PackedUserOperation memory op = _op(address(account), "", action);
        _sign(op, abi.encodePacked(address(implementation)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount4337.UnsupportedExecution.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
        op.callData = "";
        _sign(op, abi.encodePacked(address(0)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount4337.InvalidUpdate.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
    }

    function test_malformedEnvelopeAndStaleAuthorityFailBeforeWriting() public {
        LeanAccount4337 account = _create(_owner(alice));
        PackedUserOperation memory op = _op(address(account), "", "");
        bytes32 hash = entryPoint.getUserOpHash(op);
        assertEq(_validate(account, hash, abi.encodePacked(address(0), "BL01")), 1);
        assertEq(_validate(account, hash, abi.encodePacked(address(0), "BL01", type(uint32).max)), 1);
        assertEq(_validate(account, hash, _updateSignature(new bytes(19), _owner(alice), "")), 1);

        bytes memory update = abi.encodePacked(address(implementation));
        bytes32 wrongNonce = account.validationUpdateHash(
            op.sender, 1, bytes32(uint256(uint160(alice))), address(ecdsaAuthenticator), hash, update
        );
        bytes32 wrongSigner = account.validationUpdateHash(
            op.sender, 0, bytes32(uint256(uint160(address(recipient)))), address(ecdsaAuthenticator), hash, update
        );
        LeanAccount4337 other = new LeanAccount4337(entryPoint, keystore);
        bytes32 wrongSource = other.validationUpdateHash(
            op.sender, 0, bytes32(uint256(uint160(alice))), address(ecdsaAuthenticator), hash, update
        );
        bytes32[4] memory invalid = [wrongNonce, wrongSigner, wrongSource, hash];
        for (uint256 i; i < invalid.length; ++i) {
            op.signature = _updateSignature(update, _owner(alice), _ecdsa(aliceKey, invalid[i]));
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
        LeanAccount4337 account = _create(_owner(alice));
        LeanAccount4337 other = new LeanAccount4337(new EntryPoint(), keystore);
        PackedUserOperation memory op = _pay(account, 1 ether);
        _sign(op, abi.encodePacked(address(other)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount4337.UnsupportedExecution.selector));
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
        LeanAccount4337 account = LeanAccount4337(payable(alice));
        vm.deal(alice, 1 ether);
        IPortableAccountCore.Signer memory initial = _owner(alice);
        bytes memory proof = _ecdsa(aliceKey, implementation.sponsoredSetupHash(alice, initial));
        vm.prank(address(entryPoint.senderCreator()));
        account.initializeSponsored4337(initial, proof);
        PackedUserOperation memory op = _op(alice, "", "");
        _sign(op, abi.encodePacked(address(implementation)));
        _expectRejection(0, abi.encodeWithSelector(LeanAccount4337.NotPortableAccount.selector));
        _handle(op);
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, initial);
    }

    function test_laterValidationCannotRedirectAPendingApplication() public {
        LeanAccount4337 account = _create(_owner(alice));
        LeanAccount4337 target = new LeanAccount4337(entryPoint, keystore);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _pay(account, 1 ether);
        ops[0].signature = _auth(_owner(alice), _ecdsa(aliceKey, entryPoint.getUserOpHash(ops[0])));
        ops[1] = _op(address(account), "", "");
        ops[1].nonce = 1;
        _sign(ops[1], abi.encodePacked(address(target)));
        _expectRejection(1, abi.encodeWithSelector(LeanAccount4337.PendingExecution.selector));
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
        assertEq(recipient.balance, 0);
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
    }
}
