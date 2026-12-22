// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {FrameModel, LeanAccountHarness} from "./frame/FrameModel.sol";
import {FrameSetup} from "./frame/FrameSetup.sol";

/// Illustrate the migration check while a commitment is open. The fixture assumes a trusted
/// successor and leaves asset accounting and settlement to the wallet.
contract RestrictedWallet is LeanAccountHarness {
    address private immutable SUCCESSOR;

    error IncompatibleWallet(address target);

    constructor(IEntryPoint ep, address helper, FrameModel model, address successor)
        LeanAccountHarness(ep, helper, model)
    {
        SUCCESSOR = successor;
    }

    function _checkMigration(address target) internal view override {
        require(target == SUCCESSOR, IncompatibleWallet(target));
    }
}

contract MigrationPolicyTest is FrameSetup {
    address private source;
    address private successor;

    function setUp() public override {
        super.setUp();
        successor = address(new RestrictedWallet(entryPoint, frameHelper, model, address(0)));
        source = address(new RestrictedWallet(entryPoint, frameHelper, model, successor));
    }

    function _denied() private view returns (bytes memory) {
        return abi.encodeWithSelector(RestrictedWallet.IncompatibleWallet.selector, address(implementation));
    }

    function test_proxyRejectsSignerCompatibleWalletAndKeepsPolicyAfterMigration() public {
        Core.Signer memory initial = _signer(ecdsaVerifier, aliceBytes);
        LeanAccount account = _createAs(initial, source);
        assertEq(implementation.checkSigner(initial), RestrictedWallet(payable(successor)).checkSigner(initial));
        vm.startPrank(address(account));
        vm.expectRevert(_denied());
        account.migrate(address(implementation), "");
        assertEq(account.implementation(), source);
        assertEq(account.updateNonce(), 0);

        account.migrate(successor, "");
        assertEq(account.implementation(), successor);
        vm.expectRevert(_denied());
        account.migrate(address(implementation), "");
        vm.stopPrank();
        assertEq(account.updateNonce(), 1);
        _assertSigner(account, initial);
    }

    function test_delegatedWalletCanRotateIndependentlyAfterRejectedFrameMigration() public {
        _delegate(source);
        LeanAccount account = LeanAccount(payable(alice));
        Core.Signer memory initial = _signer(ecdsaVerifier, aliceBytes);
        _proveEcdsa(aliceKey, 0, _begin(alice));
        vm.prank(alice);
        account.initialize(initial);

        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        Core.Signer memory next = _signer(ecdsaVerifier, abi.encodePacked(bob));
        bytes32 hash = _begin(alice);
        _proveEcdsa(aliceKey, 0, hash);
        _proveEcdsa(bobKey, 0, hash);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(alice);
        vm.expectRevert(_denied());
        account.setSignerAndMigrate(next, address(implementation), "");
        assertEq(model.pendingDelegate(alice), address(0));
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, initial);

        hash = _begin(alice);
        _proveEcdsa(aliceKey, 0, hash);
        _proveEcdsa(bobKey, 0, hash);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(alice, 0, abi.encodeCall(account.setSigner, (next))));
        assertEq(account.updateNonce(), 1);
        _assertSigner(account, next);

        _proveEcdsa(bobKey, 0, _begin(alice));
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(alice, 0, abi.encodeCall(Core.migrate, (successor, ""))));
        assertEq(model.pendingDelegate(alice), successor);
        assertEq(account.updateNonce(), 2);
    }

    function test_validationUpdateCannotBypassMigrationPolicyByRotatingFirst() public {
        Core.Signer memory initial = _signer(ecdsaVerifier, aliceBytes);
        LeanAccount account = _createAs(initial, source);
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        Core.Signer memory next = _signer(ecdsaVerifier, abi.encodePacked(bob));
        bytes memory proof = _ecdsa(bobKey, account.setSignerHash(next));
        bytes memory update = bytes.concat(bytes20(address(implementation)), abi.encode(next, proof));
        PackedUserOperation memory op = _op(address(account), "", "");
        bytes32 digest = account.validationUpdateHash(op.sender, 0, initial, entryPoint.getUserOpHash(op), update);
        op.signature = _updateSignature(update, _ecdsa(aliceKey, digest));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", _denied()));
        _handle(op);
        assertEq(entryPoint.getNonce(op.sender, 0), 0);
        assertEq(account.implementation(), source);
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, initial);
    }
}
