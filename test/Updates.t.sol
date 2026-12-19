// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IPortableImplementation} from "../src/interfaces/IPortableImplementation.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

contract NestedMigration is LeanAccountWith4337 {
    constructor(IEntryPoint entryPoint_, address helper) LeanAccountWith4337(entryPoint_, helper) {}

    function setup(address other) external {
        require(updateNonce() == 2);
        // The proxy still routes self-calls to its previous implementation during setup.
        this.migrate(other, "");
    }
}

contract UpdatesTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function test_rotationAndMigrationUseOneUpdateNonceAcrossImplementations() public {
        LeanSphincsSigner.Key memory key = _key("boot");
        LeanAccountWith4337 account = _aliceAccount(key);
        assertEq(account.updateNonce(), 0);

        LeanSphincsSigner.Key memory replacement = _key("replacement");
        IPortableAccountCore.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        bytes memory proof = replacement.sign(account.setSignerHash(next), 0);
        PackedUserOperation memory op = _selfOp(account, abi.encodeCall(account.setSigner4337, (next, proof)));
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(account.updateNonce(), 1);

        LeanAccountWith4337 target = new LeanAccountWith4337(entryPoint, frameHelper);
        op = _op(address(account), "", abi.encodeCall(IPortableAccountCore.migrate, (address(target), "")));
        op.signature = _pack(replacement.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(account.implementation(), address(target));
        assertEq(account.updateNonce(), 2);
        _assertSigner(account, next);
    }

    function test_inlineProofAndCurrentAuthorizationCoverTheWholeBatch() public {
        LeanSphincsSigner.Key memory key = _key("current");
        LeanAccountWith4337 account = _aliceAccount(key);
        LeanAccountWith4337 target = new LeanAccountWith4337(entryPoint, frameHelper);
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccountCore.Signer memory next = _signer(ecdsaVerifier, abi.encodePacked(bob));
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
        vm.expectCall(address(target), abi.encodeCall(IPortableImplementation.checkSigner, (next)));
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

    function test_nestedMigrationRollsBackRotationAndAllowsSignedRetry() public {
        LeanSphincsSigner.Key memory key = _key("current");
        LeanAccountWith4337 account = _aliceAccount(key);
        LeanSphincsSigner.Key memory replacement = _key("replacement");
        IPortableAccountCore.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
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
            hash, address(account), 0, abi.encodeWithSelector(IPortableAccountCore.UpdateNonceChanged.selector)
        );
        _handle(op);
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, _leanSphincsSigner(key.pkSeed, key.pkRoot));

        LeanAccountWith4337 other = new LeanAccountWith4337(entryPoint, frameHelper);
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
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSignerAndMigrate4337(next, "", address(implementation), "");
    }
}
