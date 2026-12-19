// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TestPaymasterAcceptAll} from "account-abstraction/test/TestPaymasterAcceptAll.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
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

    function test_onePqSignatureDeploysAndPaysFromThePredictedAddress() public {
        LeanSphincsSigner.Key memory key = _key("native 4337 sender");
        Core.Signer[] memory initial = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        PackedUserOperation memory op = _deployOp(initial, 7, _singleCall(recipient, 1 ether, ""));
        vm.deal(op.sender, 2 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        assertEq(op.signature.length, 2 + LEAN_SPHINCS_SIGNATURE);
        assertLe(abi.encode(op).length, 8192);
        emit log_named_uint("PQ-only deploy and pay bytes", abi.encode(op).length);
        _handle(op);
        _logGas("PQ-only deploy and pay", op);
        assertEq(recipient.balance, 1 ether);
        _assertInstalled(op.sender, initial);
    }

    function test_hybridDeploymentAndFirstActionWithOneSignaturePerSigner() public {
        LeanSphincsSigner.Key memory key = _key("hybrid");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        PackedUserOperation memory op = _deployOp(initial, 0, _singleCall(recipient, 1 ether, ""));
        vm.deal(op.sender, 2 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        assertEq(op.signature.length, 4 + LEAN_SPHINCS_SIGNATURE + ECDSA_SIGNATURE);
        assertLe(abi.encode(op).length, 8192);
        emit log_named_uint("hybrid deploy and pay bytes", abi.encode(op).length);
        _handle(op);
        _logGas("hybrid deploy and pay", op);
        assertEq(recipient.balance, 1 ether);
        _assertInstalled(op.sender, initial);
    }

    function test_sponsorPaysForHybridDeploymentOfAnUnfundedAccount() public {
        LeanSphincsSigner.Key memory key = _key("sponsor");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        TestPaymasterAcceptAll sponsor = new TestPaymasterAcceptAll(entryPoint);
        sponsor.deposit{value: 1 ether}();
        PackedUserOperation memory op = _deployOp(initial, 42, "");
        op.paymasterAndData = abi.encodePacked(address(sponsor), uint128(100_000), uint128(0));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        assertLe(abi.encode(op).length, 8192);
        emit log_named_uint("sponsored hybrid deploy bytes", abi.encode(op).length);
        _handle(op);
        _assertInstalled(op.sender, initial);
        assertEq(op.sender.balance, 0);
        assertLt(sponsor.getDeposit(), 1 ether);
    }

    function test_invalidSignatureRollsBackCreationAndLeavesPrefundingUntouched() public {
        LeanSphincsSigner.Key memory key = _key("invalid");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        PackedUserOperation memory op = _deployOp(initial, 0, "");
        vm.deal(op.sender, 1 ether);
        bytes32 digest = entryPoint.getUserOpHash(op);
        op.signature = _pack(_ecdsa(aliceKey, digest));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(op.sender.code.length, 0);
        assertEq(op.sender.balance, 1 ether);
        assertEq(entryPoint.getNonce(op.sender, 0), 0);
        op.signature = _hybrid(aliceKey, key, digest);
        _handle(op);
        _assertInstalled(op.sender, initial);
    }

    function test_initCodeBoundToUserOpEvenWithIdenticalDecodedArguments() public {
        LeanSphincsSigner.Key memory key = _key("bound");
        PackedUserOperation memory op = _deployOp(_leanSphincsSigners(key.pkSeed, key.pkRoot), 1, "");
        vm.deal(op.sender, 1 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        op.initCode = bytes.concat(op.initCode, hex"00");
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(op.sender.code.length, 0);
    }

    function test_failedFirstActionKeepsAuthorizedDeployment() public {
        LeanSphincsSigner.Key memory key = _key("revert");
        Core.Signer[] memory initial = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        PackedUserOperation memory op = _deployOp(initial, 0, _singleCall(recipient, 2 ether, ""));
        vm.deal(op.sender, 1 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handleFailedExecution(op);
        _assertInstalled(op.sender, initial);
        assertEq(recipient.balance, 0);
    }

    function _assertInstalled(address sender, Core.Signer[] memory initial) private {
        LeanAccountWith4337 account = LeanAccountWith4337(payable(sender));
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);
        assertEq(entryPoint.getNonce(sender, 0), 1);
        _assertSigners(account, initial);
        vm.prank(sender);
        (address active,) = factory.bootContext();
        assertEq(active, address(0));
    }
}
