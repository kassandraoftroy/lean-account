// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TestPaymasterAcceptAll} from "account-abstraction/test/TestPaymasterAcceptAll.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {IPortableAccount} from "../src/interfaces/IPortableAccount.sol";
import {LeanAccount, SIGNER_STORAGE} from "../src/LeanAccount.sol";
import {LeanAccountFactory} from "../src/LeanAccountFactory.sol";
import {DefaultAuthenticators} from "../src/libraries/DefaultAuthenticators.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

contract DeploymentTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    bytes20 constant SEED = bytes20(keccak256("seed"));
    bytes20 constant ROOT = bytes20(keccak256("root"));

    /// External boundary for testing the optional profile's library checks.
    function checkedPq(bytes20 root) external view {
        DefaultAuthenticators.leanSphincsSigner(SEED, root);
    }

    function test_defaultProfileRequiresExactVerifierCode() public {
        address[2] memory dependencies = [address(leanSphincsAuthenticator), address(leanSphincs)];
        for (uint256 i; i < dependencies.length; ++i) {
            address dependency = dependencies[i];
            bytes memory expected = dependency.code;
            bytes memory err = abi.encodeWithSelector(DefaultAuthenticators.UnexpectedVerifierCode.selector, dependency);
            vm.etch(dependency, "");
            vm.expectRevert(err);
            this.checkedPq(ROOT);
            vm.etch(dependency, hex"00");
            vm.expectRevert(err);
            this.checkedPq(ROOT);
            vm.etch(dependency, expected);
        }
    }

    function test_defaultProfileRejectsInvalidInitialKeys() public {
        vm.expectPartialRevert(LeanAccount.InvalidKey.selector);
        this.checkedPq(0);
    }

    function test_deploymentRechecksExistingVerifierCode() public {
        Deploy script = new Deploy();
        script.deployVerifiers();
        address[4] memory dependencies = [
            address(ecdsaAuthenticator),
            address(leanSphincsAuthenticator),
            address(leanSphincs),
            address(DefaultAuthenticators.HYBRID)
        ];
        for (uint256 i; i < dependencies.length; ++i) {
            address dependency = dependencies[i];
            bytes memory expected = dependency.code;
            vm.etch(dependency, hex"00");
            vm.expectRevert(abi.encodeWithSelector(DefaultAuthenticators.UnexpectedVerifierCode.selector, dependency));
            script.deployVerifiers();
            vm.etch(dependency, expected);
        }
    }

    function test_deployScriptKeepsTheSameAddressWithOrWithoutEntryPoint() public {
        Deploy script = new Deploy();
        IPortableAccount.Signer memory initial = _leanSphincsSigner(SEED, ROOT);
        uint256 beforeDeploy = vm.snapshotState();

        vm.etch(address(entryPoint), "");
        (address firstFactory, address firstHelper, address firstWallet) = script.run();
        assertGt(firstWallet.code.length, 0);
        assertGt(firstHelper.code.length, 0);
        assertEq(address(LeanAccount(payable(firstWallet)).entryPoint()), address(entryPoint));
        address predicted = LeanAccountFactory(firstFactory).getAddress(initial, 7);

        assertTrue(vm.revertToState(beforeDeploy));
        vm.chainId(block.chainid + 1);
        assertGt(address(entryPoint).code.length, 0);
        (address secondFactory, address secondHelper, address secondWallet) = script.run();
        assertEq(secondFactory, firstFactory);
        assertEq(secondHelper, firstHelper);
        assertEq(secondWallet, firstWallet);
        assertGt(secondWallet.code.length, 0);
        assertEq(LeanAccountFactory(secondFactory).getAddress(initial, 7), predicted);
    }

    function test_hybridDeploymentAndFirstPaymentUseBothSignatures() public {
        LeanSphincsSigner.Key memory key = _key("hybrid deployment");
        IPortableAccount.Signer memory initial = DefaultAuthenticators.hybridSigner(alice, key.pkSeed, key.pkRoot);
        assertEq(address(initial.authenticator), address(DefaultAuthenticators.HYBRID));
        assertEq(initial.key, bytes.concat(bytes20(alice), _publicKey(key)));
        PackedUserOperation memory op = _deployOp(initial, 7, _singleCall(recipient, 1 ether, ""));
        vm.deal(op.sender, 2 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = _pack(bytes.concat(_ecdsa(aliceKey, hash), key.sign(hash, 0)));
        emit log_named_uint("hybrid deploy and pay bytes", abi.encode(op).length);
        assertLe(abi.encode(op).length, 8192);
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        _assertInstalled(op.sender, initial);
    }

    function test_predictedPqAccountPaysForItsOwnDeploymentAndFirstPayment() public {
        LeanSphincsSigner.Key memory key = _key("pq-only");
        IPortableAccount.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        PackedUserOperation memory op = _deployOp(initial, 7, _singleCall(recipient, 1 ether, ""));
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        assertEq(op.signature.length, 1 + LEAN_SPHINCS_SIGNATURE);
        assertLt(uint256(op.accountGasLimits) >> 128, 500_000, "verificationGasLimit");
        assertLe(abi.encode(op).length, 8192);
        emit log_named_uint("PQ-only deploy and pay bytes", abi.encode(op).length);
        assertEq(op.paymasterAndData.length, 0);
        _expectFailedOp("AA21 didn't pay prefund");
        _handle(op);
        assertEq(op.sender.code.length, 0);
        assertEq(entryPoint.balanceOf(op.sender), 0);
        // Fund only the undeployed address. Retry the identical signed operation.
        vm.deal(op.sender, 2 ether);
        uint256 beforeFees = beneficiary.balance;
        _handle(op);
        _logGas("PQ-only payment", op);
        assertEq(recipient.balance, 1 ether);
        uint256 fees = beneficiary.balance - beforeFees;
        assertGt(fees, 0);
        // Unused prefund is a deposit owned by Alice at EntryPoint.
        assertEq(op.sender.balance + entryPoint.balanceOf(op.sender) + recipient.balance + fees, 2 ether);
        _assertInstalled(op.sender, initial);
    }

    function test_paymasterSponsorsPqDeploymentAndFirstAction() public {
        LeanSphincsSigner.Key memory key = _key("sponsor");
        IPortableAccount.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        TestPaymasterAcceptAll sponsor = new TestPaymasterAcceptAll(entryPoint);
        sponsor.deposit{value: 1 ether}();
        PackedUserOperation memory op =
            _deployOp(initial, 7, _singleCall(address(counter), 0, abi.encodeCall(counter.increment, ())));
        op.paymasterAndData = abi.encodePacked(address(sponsor), uint128(100_000), uint128(0));
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        assertLe(abi.encode(op).length, 8192);
        emit log_named_uint("sponsored PQ deploy and action bytes", abi.encode(op).length);
        _handle(op);
        assertEq(counter.count(), 1);
        _assertInstalled(op.sender, initial);
        assertEq(op.sender.balance, 0);
        assertLt(sponsor.getDeposit(), 1 ether);
    }

    function test_wrongSignatureRollsBackDeploymentAndPrefund() public {
        LeanSphincsSigner.Key memory key = _key("invalid");
        IPortableAccount.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        PackedUserOperation memory op = _deployOp(initial, 7, _singleCall(recipient, 1 ether, ""));
        vm.deal(op.sender, 2 ether);
        op.signature = _pack(_key("different").sign(entryPoint.getUserOpHash(op), 0));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(op.sender.code.length, 0);
        assertEq(vm.load(op.sender, SIGNER_STORAGE), bytes32(0));
        assertEq(op.sender.balance, 2 ether);
        assertEq(entryPoint.balanceOf(op.sender), 0);
        assertEq(entryPoint.getNonce(op.sender, 0), 0);
        assertEq(recipient.balance, 0);
    }

    function test_signatureBindsFactoryCallAndFirstPayment() public {
        LeanSphincsSigner.Key memory key = _key("bound");
        IPortableAccount.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        bytes memory payment = _singleCall(recipient, 1 ether, "");
        PackedUserOperation memory op = _deployOp(initial, 7, payment);
        vm.deal(op.sender, 2 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));

        // Solidity accepts trailing bytes on the same factory call, but the signature binds them.
        bytes memory original = op.initCode;
        op.initCode = bytes.concat(original, hex"01");
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(op.sender.code.length, 0);
        op.initCode = original;
        op.callData = _singleCall(bundler, 1 ether, "");
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(op.sender.code.length, 0);
        op.callData = payment;
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        _assertInstalled(op.sender, initial);
    }

    function test_failedFirstActionKeepsAuthorizedDeployment() public {
        LeanSphincsSigner.Key memory key = _key("revert");
        IPortableAccount.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        PackedUserOperation memory op = _deployOp(initial, 7, _singleCall(recipient, 2 ether, ""));
        vm.deal(op.sender, 1 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handleFailedExecution(op);
        _assertInstalled(op.sender, initial);
        assertEq(recipient.balance, 0);
    }

    function _assertInstalled(address sender, IPortableAccount.Signer memory initial) private view {
        LeanAccount account = LeanAccount(payable(sender));
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);
        assertEq(entryPoint.getNonce(sender, 0), 1);
        _assertSigner(account, initial);
    }
}
