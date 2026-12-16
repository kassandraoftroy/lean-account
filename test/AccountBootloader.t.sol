// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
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
    bytes18 constant SEED = bytes18(keccak256("seed"));
    bytes18 constant ROOT = bytes18(keccak256("root"));

    /// External boundary for testing the optional profile's library checks.
    function checkedHybrid(address owner, bytes18 root) external view {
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

        (address owner, uint256 ownerKey) = makeAddrAndKey("relayer");
        Core.Signer[] memory relaySigners = new Core.Signer[](1);
        relaySigners[0] = _signer(ecdsaVerifier, abi.encodePacked(owner));
        address relayer = address(_create(relaySigners));
        op = _op(relayer, "", abi.encodeCall(BaseAccount.execute, (address(factory), 0, install)));
        // Signature verification for Alice and proxy deployment happen in execution.
        op.accountGasLimits = bytes32((uint256(200_000) << 128) | 1_000_000);
        op.preVerificationGas = 450_000;
        op.paymasterAndData = paymasterAndData;
        op.signature = _pack(_ecdsa(ownerKey, entryPoint.getUserOpHash(op)));
        emit log_named_uint("relayed installation, abi.encode(op) bytes", abi.encode(op).length);
        assertLe(abi.encode(op).length, 8192);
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
        assertEq(account.getNonce(), 0);
        assertEq(predicted.balance, 0);
        assertGt(beneficiary.balance, 0);
        assertEq(op.sender.balance + entryPoint.balanceOf(op.sender) + beneficiary.balance, funds);

        vm.deal(predicted, 2 ether);
        op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(account.getNonce(), 1);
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
