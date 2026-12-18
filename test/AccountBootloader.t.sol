// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TestPaymasterAcceptAll} from "account-abstraction/test/TestPaymasterAcceptAll.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {DefaultVerifiers} from "../src/libraries/DefaultVerifiers.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

contract AccountBootloaderTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    bytes20 constant SEED = bytes20(keccak256("seed"));
    bytes20 constant ROOT = bytes20(keccak256("root"));

    /// External boundary for testing the optional profile's library checks.
    function checkedHybrid(address owner, bytes20 root) external view {
        DefaultVerifiers.hybridSigners(owner, SEED, root);
    }

    function test_defaultProfileRequiresExactVerifierCode() public {
        address[3] memory dependencies = [address(ecdsaVerifier), address(leanSphincsVerifier), address(leanSphincs)];
        for (uint256 i; i < dependencies.length; ++i) {
            address dependency = dependencies[i];
            bytes memory expected = dependency.code;
            bytes memory err = abi.encodeWithSelector(DefaultVerifiers.UnexpectedVerifierCode.selector, dependency);
            vm.etch(dependency, "");
            vm.expectRevert(err);
            this.checkedHybrid(alice, ROOT);
            vm.etch(dependency, hex"00");
            vm.expectRevert(err);
            this.checkedHybrid(alice, ROOT);
            vm.etch(dependency, expected);
        }
    }

    function test_defaultProfileRejectsInvalidInitialKeys() public {
        vm.expectPartialRevert(Core.InvalidKey.selector);
        this.checkedHybrid(address(0), ROOT);
        vm.expectPartialRevert(Core.InvalidKey.selector);
        this.checkedHybrid(alice, 0);
    }

    function test_deploymentRechecksExistingVerifierCode() public {
        Deploy script = new Deploy();
        script.deployVerifiers();
        vm.etch(address(leanSphincs), hex"00");
        vm.expectRevert(abi.encodeWithSelector(DefaultVerifiers.UnexpectedVerifierCode.selector, address(leanSphincs)));
        script.deployVerifiers();
    }

    /// Alice signs only the installation. An existing account independently signs the UserOperation.
    function _relay(
        LeanSphincsSigner.Key memory key,
        uint256 deploymentNonce,
        address target,
        bytes memory paymasterAndData
    ) private returns (PackedUserOperation memory op, address predicted) {
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        predicted = factory.getAddress(initial, deploymentNonce);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = initialImplementation.migrationHash(predicted, target, "", deadline);
        bytes memory install = abi.encodeCall(
            factory.createAndMigrateWithSig,
            (initial, deploymentNonce, target, "", deadline, _hybrid(aliceKey, key, digest))
        );

        op = _relayOperation(address(factory), install, paymasterAndData);
        // The atomic hybrid relay exceeds the public mempool size limit. These tests use handleOps directly.
        assertEq(abi.encode(op).length, paymasterAndData.length == 0 ? 8416 : 8480);
    }

    function _relayOperation(address target, bytes memory install, bytes memory paymasterAndData)
        private
        returns (PackedUserOperation memory op)
    {
        (address owner, uint256 ownerKey) = makeAddrAndKey("relayer");
        Core.Signer[] memory relaySigners = new Core.Signer[](1);
        relaySigners[0] = _signer(ecdsaVerifier, abi.encodePacked(owner));
        address relayer = address(_create(relaySigners));
        op = _op(relayer, "", _singleCall(target, 0, install));
        // Signature verification for Alice happens in execution.
        op.accountGasLimits = bytes32((uint256(200_000) << 128) | 1_000_000);
        op.preVerificationGas = 450_000;
        op.paymasterAndData = paymasterAndData;
        op.signature = _pack(_ecdsa(ownerKey, entryPoint.getUserOpHash(op)));
        emit log_named_uint("relayed installation, abi.encode(op) bytes", abi.encode(op).length);
    }

    function test_pqOnlyRelayFitsExactlyWithoutPaymaster() public {
        LeanSphincsSigner.Key memory key = _key("PQ relay");
        Core.Signer[] memory initial = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        address predicted = factory.getAddress(initial, 0);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = initialImplementation.migrationHash(predicted, address(implementation), "", deadline);
        bytes memory install = abi.encodeCall(
            factory.createAndMigrateWithSig,
            (initial, 0, address(implementation), "", deadline, _pack(key.sign(digest, 0)))
        );
        PackedUserOperation memory op = _relayOperation(address(factory), install, "");
        assertEq(abi.encode(op).length, 8192);
        _handle(op);
        assertEq(LeanAccount(payable(predicted)).implementation(), address(implementation));
        _assertSigners(Core(predicted), initial);
    }

    function test_predeploymentKeepsSponsoredHybridRelayWithinSizeLimit() public {
        LeanSphincsSigner.Key memory key = _key("split relay");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        address predicted = factory.getAddress(initial, 0);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = initialImplementation.migrationHash(predicted, address(implementation), "", deadline);
        bytes memory install = abi.encodeCall(
            LeanAccount.migrateSigned, (address(implementation), "", deadline, _hybrid(aliceKey, key, digest))
        );
        // Anyone can record the committed signer list before the relay delivers the same authorization.
        assertEq(factory.create(initial, 0), predicted);
        TestPaymasterAcceptAll sponsor = new TestPaymasterAcceptAll(entryPoint);
        sponsor.deposit{value: 1 ether}();
        PackedUserOperation memory op =
            _relayOperation(predicted, install, abi.encodePacked(address(sponsor), uint128(100_000), uint128(0)));
        assertLe(abi.encode(op).length, 8192);
        vm.deal(op.sender, 0);
        _handle(op);
        assertEq(LeanAccount(payable(predicted)).implementation(), address(implementation));
        assertLt(sponsor.getDeposit(), 1 ether);
        _assertSigners(Core(predicted), initial);
    }

    function test_relayerPaysForInstallationThenAliceCanSendHerOwnUserOp() public {
        LeanSphincsSigner.Key memory key = _key("relay");
        (PackedUserOperation memory op, address predicted) = _relay(key, 0, address(implementation), "");
        uint256 funds = op.sender.balance;
        _handle(op);
        _logGas("relayed installation", op);

        LeanAccountWith4337 account = LeanAccountWith4337(payable(predicted));
        assertEq(account.implementation(), address(implementation));
        _assertSigners(account, _hybridSigners(alice, key));
        assertEq(account.updateNonce(), 1);
        assertEq(entryPoint.getNonce(op.sender, 0), 1);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(predicted.balance, 0);
        assertGt(beneficiary.balance, 0);
        assertEq(op.sender.balance + entryPoint.balanceOf(op.sender) + beneficiary.balance, funds);

        vm.deal(predicted, 2 ether);
        op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        assertLe(abi.encode(op).length, 8192);
        _handle(op);
        assertEq(entryPoint.getNonce(address(account), 0), 1);
        assertEq(recipient.balance, 1 ether);
    }

    function test_paymasterCanSponsorRelayToFramesOnlyDestination() public {
        TestPaymasterAcceptAll sponsor = new TestPaymasterAcceptAll(entryPoint);
        sponsor.deposit{value: 1 ether}();
        LeanAccount frames = new LeanAccount(new Core.Signer[](0), frameHelper);
        (PackedUserOperation memory op, address predicted) = _relay(
            _key("sponsor"), 7, address(frames), abi.encodePacked(address(sponsor), uint128(100_000), uint128(0))
        );
        vm.deal(op.sender, 0);
        _handle(op);
        assertEq(LeanAccount(payable(predicted)).implementation(), address(frames));
        assertEq(predicted.balance, 0);
        assertEq(op.sender.balance, 0);
        assertLt(sponsor.getDeposit(), 1 ether);
    }

    function test_expiredInstallationFailsInRelayExecutionAndRollsBackCreation() public {
        (PackedUserOperation memory op, address predicted) = _relay(_key("expired"), 0, address(implementation), "");
        vm.warp(block.timestamp + 1 days);
        _handleFailedExecution(op);
        assertEq(entryPoint.getNonce(op.sender, 0), 1);
        assertEq(entryPoint.getNonce(predicted, 0), 0);
        assertEq(predicted.code.length, 0);
    }

    function test_bootloaderCannotBeTheUserOperationSender() public {
        Core.Signer[] memory initial = DefaultVerifiers.hybridSigners(alice, SEED, ROOT);
        address proxy = factory.create(initial, 0);
        vm.deal(proxy, 1 ether);
        bytes memory migration = abi.encodeCall(Core.migrate, (address(implementation), ""));
        PackedUserOperation memory op = _op(proxy, "", migration);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", bytes("")));
        _handle(op);
        assertEq(entryPoint.getNonce(proxy, 0), 0);
        assertEq(proxy.balance, 1 ether);
        vm.prank(address(entryPoint));
        vm.expectRevert(Core.NotSelf.selector);
        Core(proxy).migrate(address(implementation), "");
    }
}
