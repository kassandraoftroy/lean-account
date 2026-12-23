// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccount} from "../src/interfaces/IPortableAccount.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

contract NestedMigration is LeanAccount {
    constructor(IEntryPoint entryPoint_, address helper) LeanAccount(entryPoint_, helper) {}

    function setup(address other) external {
        require(updateNonce() == 2);
        // The proxy still routes self-calls to its previous implementation during setup.
        this.migrate(other, "");
    }
}

contract UpdatesTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function test_rotationAndMigrationUseOneUpdateNonceAcrossImplementations() public {
        LeanSphincsSigner.Key memory key = _key("original");
        LeanAccount account = _aliceAccount(key);
        assertEq(account.updateNonce(), 0);

        LeanSphincsSigner.Key memory replacement = _key("replacement");
        IPortableAccount.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        bytes memory proof = replacement.sign(account.setSignerHash(next), 0);
        PackedUserOperation memory op = _selfOp(account, abi.encodeCall(account.setSigner4337, (next, proof)));
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(account.updateNonce(), 1);

        LeanAccount target = new LeanAccount(entryPoint, frameHelper);
        op = _op(address(account), "", abi.encodeCall(IPortableAccount.migrate, (address(target), "")));
        op.signature = _pack(replacement.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(account.implementation(), address(target));
        assertEq(account.updateNonce(), 2);
        _assertSigner(account, next);
    }

    function test_inlineProofAndCurrentAuthorizationCoverTheWholeBatch() public {
        LeanSphincsSigner.Key memory key = _key("current");
        LeanAccount account = _aliceAccount(key);
        LeanAccount target = new LeanAccount(entryPoint, frameHelper);
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccount.Signer memory next = _signer(ecdsaAuthenticator, abi.encodePacked(bob));
        bytes memory proof = _ecdsa(bobKey, account.setSignerHash(next));
        bytes memory action = abi.encodeCall(account.setSignerAndMigrate4337, (next, proof, address(target), ""));
        PackedUserOperation memory op = _op(address(account), "", action);

        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = _pack(_ecdsa(aliceKey, hash));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _pack(key.sign(hash, 0));
        op.callData = abi.encodeCall(account.setSignerAndMigrate4337, (next, proof, address(implementation), ""));
        _expectFailedOp("AA24 signature error");
        _handle(op);

        op.callData = action;
        vm.expectCall(address(target), abi.encodeCall(LeanAccount.checkSigner, (next)));
        _handle(op);
        assertEq(account.updateNonce(), 2);
        assertEq(account.implementation(), address(target));
        _assertSigner(account, next);
        op = _pay(account, 1 ether);
        op.signature = _pack(_ecdsa(bobKey, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(account.updateNonce(), 2);
    }

    function test_stagingAPqProofGrantsNoAuthorityAndKeepsRotationUnderTheSizeLimit() public {
        LeanSphincsSigner.Key memory current = _key("before");
        LeanSphincsSigner.Key memory replacement = _key("after");
        LeanAccount account = _aliceAccount(current);
        IPortableAccount.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        bytes32 digest = account.setSignerHash(next);
        bytes memory wrong = current.sign(digest, 0);
        vm.expectRevert(LeanAccount.InvalidProof.selector);
        account.proveSigner4337(next, wrong);
        account.proveSigner4337(next, replacement.sign(digest, 0));
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, _leanSphincsSigner(current.pkSeed, current.pkRoot));
        vm.expectRevert(LeanAccount.NotSelf.selector);
        account.setSigner4337(next, "");

        PackedUserOperation memory op = _op(address(account), "", "");
        op.accountGasLimits = bytes32((uint256(499_999) << 128) | 30_000);
        bytes memory update = bytes.concat(bytes20(0), abi.encode(next, bytes("")));
        bytes32 hash =
            account.validationUpdateHash(address(account), 0, account.signer(), entryPoint.getUserOpHash(op), update);
        op.signature = _updateSignature(update, current.sign(hash, 0));
        assertLe(abi.encode(op).length, 8192);
        emit log_named_uint("staged PQ rotation bytes", abi.encode(op).length);
        _handle(op);
        _assertSigner(account, next);
        assertEq(account.updateNonce(), 1);
        vm.prank(address(account));
        vm.expectRevert(LeanAccount.InvalidProof.selector);
        account.setSigner4337(next, "");
    }

    function test_nestedMigrationRollsBackRotationAndAllowsSignedRetry() public {
        LeanSphincsSigner.Key memory key = _key("current");
        LeanAccount account = _aliceAccount(key);
        LeanSphincsSigner.Key memory replacement = _key("replacement");
        IPortableAccount.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        bytes memory proof = replacement.sign(account.setSignerHash(next), 0);
        assertEq(account.updateNonce(), 0);

        NestedMigration target = new NestedMigration(entryPoint, frameHelper);
        bytes memory setup = abi.encodeCall(target.setup, (address(implementation)));
        bytes memory action = abi.encodeCall(account.setSignerAndMigrate4337, (next, proof, address(target), setup));
        PackedUserOperation memory op = _op(address(account), "", action);
        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = _pack(key.sign(hash, 0));
        vm.expectEmit(address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            hash, address(account), 0, abi.encodeWithSelector(LeanAccount.UpdateNonceChanged.selector)
        );
        _handle(op);
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, _leanSphincsSigner(key.pkSeed, key.pkRoot));

        LeanAccount other = new LeanAccount(entryPoint, frameHelper);
        action = abi.encodeCall(account.setSignerAndMigrate4337, (next, proof, address(other), ""));
        op = _op(address(account), "", action);
        assertEq(op.nonce, 1);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        assertGt(abi.encode(op).length, 8192);
        _handle(op);
        assertEq(account.implementation(), address(other));
        assertEq(account.updateNonce(), 2);
        _assertSigner(account, next);
        vm.prank(address(entryPoint));
        vm.expectRevert(LeanAccount.InvalidProof.selector);
        account.setSignerAndMigrate4337(next, "", address(implementation), "");
    }
}
