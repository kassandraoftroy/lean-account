// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IPortableImplementation} from "../src/interfaces/IPortableImplementation.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

contract NestedMigration is LeanAccount {
    constructor(address helper) LeanAccount(new Signer[](0), helper) {}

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
        IPortableAccountCore.Signer[] memory initial = _hybridSigners(alice, key);
        address proxy = factory.getAddress(initial);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = initialImplementation.migrationHash(proxy, address(implementation), "", deadline);
        factory.createAndMigrate(initial, address(implementation), "", deadline, _hybrid(aliceKey, key, digest));
        LeanAccountWith4337 account = LeanAccountWith4337(payable(proxy));
        vm.deal(proxy, 1 ether);
        assertEq(account.updateNonce(), 1);

        IPortableAccountCore.Signer[] memory next = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _sphincs(key, account.setSignersHash(next));
        PackedUserOperation memory op = _selfOp(account, abi.encodeCall(account.setSigners4337, (next, proofs)));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(account.updateNonce(), 2);

        LeanAccount target = new LeanAccount(new IPortableAccountCore.Signer[](0), frameHelper);
        op = _op(proxy, "", abi.encodeCall(IPortableAccountCore.migrate, (address(target), "")));
        op.signature = _by(0, _sphincs(key, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(account.implementation(), address(target));
        assertEq(account.updateNonce(), 3);
        _assertSigners(account, next);
    }

    function test_inlineProofAndCurrentAuthorizationCoverTheWholeBatch() public {
        LeanSphincsSigner.Key memory key = _key("current");
        LeanAccountWith4337 account = _aliceAccount(key);
        LeanAccountWith4337 target = new LeanAccountWith4337(entryPoint, frameHelper);
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccountCore.Signer[] memory next = new IPortableAccountCore.Signer[](1);
        next[0] = _signer(ecdsaVerifier, abi.encodePacked(bob));
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _ecdsa(bobKey, account.setSignersHash(next));
        bytes memory action = abi.encodeCall(account.setSignersAndMigrate4337, (next, proofs, address(target), ""));
        PackedUserOperation memory op = _op(address(account), "", action);

        bytes32 hash = entryPoint.getUserOpHash(op);
        // One member of the current signer is not that signer.
        op.signature = _by(0, _allOf(_members(alice, key), _pack(_ecdsa(aliceKey, hash))));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _hybrid(aliceKey, key, hash);
        op.callData = abi.encodeCall(account.setSignersAndMigrate4337, (next, proofs, address(implementation), ""));
        _expectFailedOp("AA24 signature error");
        _handle(op);

        op.callData = action;
        vm.expectCall(address(target), abi.encodeCall(IPortableImplementation.checkSigners, (next)));
        _handle(op);
        assertEq(account.updateNonce(), 2);
        assertEq(account.implementation(), address(target));
        _assertSigners(account, next);
        op = _pay(account, 1 ether);
        op.signature = _by(0, _ecdsa(bobKey, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(account.updateNonce(), 2);
    }

    function test_stagedProofSurvivesFailedBatchAndIsConsumedOnRetry() public {
        LeanSphincsSigner.Key memory key = _key("current");
        LeanAccountWith4337 account = _aliceAccount(key);
        LeanSphincsSigner.Key memory replacement = _key("replacement");
        IPortableAccountCore.Signer[] memory next = _leanSphincsSigners(replacement.pkSeed, replacement.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _sphincs(replacement, account.setSignersHash(next));
        account.proveSigners4337(next, proofs);
        assertEq(account.updateNonce(), 0);

        NestedMigration target = new NestedMigration(frameHelper);
        bytes memory setup = abi.encodeCall(target.setup, (address(implementation)));
        bytes[] memory staged = new bytes[](0);
        bytes memory action = abi.encodeCall(account.setSignersAndMigrate4337, (next, staged, address(target), setup));
        PackedUserOperation memory op = _op(address(account), "", action);
        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = _hybrid(aliceKey, key, hash);
        vm.expectEmit(address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            hash, address(account), 0, abi.encodeWithSelector(IPortableAccountCore.UpdateNonceChanged.selector)
        );
        _handle(op);
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);
        _assertSigners(account, _hybridSigners(alice, key));

        LeanAccountWith4337 other = new LeanAccountWith4337(entryPoint, frameHelper);
        action = abi.encodeCall(account.setSignersAndMigrate4337, (next, staged, address(other), ""));
        op = _op(address(account), "", action);
        assertEq(op.nonce, 1);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        assertLe(abi.encode(op).length, 8192);
        _handle(op);
        assertEq(account.implementation(), address(other));
        assertEq(account.updateNonce(), 2);
        _assertSigners(account, next);
        vm.prank(address(entryPoint));
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSignersAndMigrate4337(next, staged, address(implementation), "");
    }
}
