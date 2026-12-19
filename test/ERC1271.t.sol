// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {IFrameVerifier} from "../src/interfaces/IFrameVerifier.sol";
import {IVerifier} from "../src/interfaces/IVerifier.sol";
import {SetupWallet} from "./GenericBootloader.t.sol";
import {ModeledFrameHelper} from "./frame/FrameModel.sol";
import {FrameSetup} from "./frame/FrameSetup.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";

contract ClaimOnlyVerifier is IFrameVerifier {
    function isKey(bytes calldata key) external pure returns (bool) {
        return key.length == 20;
    }

    function frameClaim(bytes calldata key) external pure returns (address, uint8, bytes memory) {
        return (address(0x81a1), 32, abi.encode(address(bytes20(key))));
    }
}

contract ERC1271Test is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    bytes4 constant VALID = IERC1271.isValidSignature.selector;
    bytes4 constant INVALID = 0xffffffff;
    bytes32 constant HASH = keccak256("application message");

    function _single() private view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
    }

    function test_messageBindsAccountChainAndHashButAllowsAnyCaller() public {
        LeanAccountWith4337 account = _create(_single());
        LeanAccountWith4337 vault = _create(_single());
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("LeanAccount"),
                keccak256("1"),
                block.chainid,
                address(account)
            )
        );
        bytes32 message = keccak256(abi.encode(keccak256("AccountMessage(bytes32 hash)"), HASH));
        bytes32 digest = keccak256(abi.encodePacked(hex"1901", domain, message));
        assertEq(account.messageHash(HASH), digest);
        bytes memory proof = _pack(_ecdsa(aliceKey, digest));
        assertEq(account.isValidSignature(HASH, proof), VALID);
        vm.prank(recipient);
        assertEq(account.isValidSignature(HASH, proof), VALID);
        assertEq(account.isValidSignature(bytes32(0), proof), INVALID);
        assertEq(account.isValidSignature(HASH, _pack(_ecdsa(aliceKey, HASH))), INVALID);
        assertEq(vault.isValidSignature(HASH, proof), INVALID);
        vm.chainId(block.chainid + 1);
        assertEq(account.isValidSignature(HASH, proof), INVALID);
    }

    function test_hybridRequiresEveryInlineProofInOrder() public {
        LeanSphincsSigner.Key memory key = _key("message");
        LeanAccountWith4337 account = _aliceAccount(key);
        bytes32 digest = account.messageHash(HASH);
        bytes memory ecdsa = _ecdsa(aliceKey, digest);
        bytes memory pq = key.sign(digest, 0);
        bytes memory proof = _pack(ecdsa, pq);
        assertEq(account.isValidSignature(HASH, proof), VALID);
        assertEq(account.isValidSignature(HASH, _pack(ecdsa)), INVALID);
        assertEq(account.isValidSignature(HASH, _pack(pq, ecdsa)), INVALID);
        assertEq(account.isValidSignature(HASH, _pack(DUMMY_ECDSA_SIG, pq)), INVALID);
        assertEq(account.isValidSignature(HASH, _flipped(proof, proof.length - 1, 0)), INVALID);
        assertEq(account.isValidSignature(HASH, bytes.concat(proof, hex"00")), INVALID);
    }

    function test_emptyPolicyMalformedProofsAndMissingEvmVerifierReturnFailure() public {
        assertEq(implementation.isValidSignature(HASH, ""), INVALID);
        assertEq(implementation.isValidSignature(HASH, hex"01"), INVALID);
        LeanAccountWith4337 account = _create(_single());
        assertEq(account.isValidSignature(HASH, ""), INVALID);
        assertEq(account.isValidSignature(HASH, hex"004100"), INVALID);

        Core.Signer[] memory list = _single();
        list[0].verifier = IVerifier(address(new ClaimOnlyVerifier()));
        LeanAccountWith4337 claimOnly = _create(list);
        bytes memory proof = _pack(_ecdsa(aliceKey, claimOnly.messageHash(HASH)));
        assertEq(claimOnly.isValidSignature(HASH, proof), INVALID);
    }

    function test_claimModeOutsideFramesReturnsFailure() public {
        LeanAccountWith4337 account = _create(_single());
        // Run the deployed helper on an EVM where HASCLAIM halts exceptionally.
        bytes4 result = account.isValidSignature{gas: 200_000}(HASH, hex"01");
        assertEq(result, INVALID);
        assertEq(account.isValidSignature(HASH, _pack(_ecdsa(aliceKey, account.messageHash(HASH)))), VALID);
    }

    function test_sameHybridSignaturesWorkInlineAndAsTransactionLocalClaims() public {
        LeanSphincsSigner.Key memory key = _key("order");
        Core.Signer[] memory list = _hybridSigners(alice, key);
        LeanAccountWith4337 account = _create(list);
        LeanAccountWith4337 vault = _create(list);
        bytes32 digest = account.messageHash(HASH);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(aliceKey, digest);
        bytes memory pq = key.sign(digest, 0);
        bytes memory inlineProof = _pack(abi.encodePacked(r, s, v), pq);
        assertEq(account.isValidSignature(HASH, inlineProof), VALID);

        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        _begin(bundler);
        model.proofFrame(SECP256K1_VERIFIER, abi.encode(alice), digest, abi.encodePacked(v - 27, r, s));
        assertEq(account.isValidSignature(HASH, hex"01"), INVALID);
        model.proofFrame40(leanSphincsProof, _publicKey(key), digest, 0, pq);
        assertEq(account.isValidSignature(HASH, hex"01"), VALID);
        vm.prank(recipient);
        assertEq(account.isValidSignature(HASH, hex"01"), VALID);
        assertEq(account.isValidSignature(HASH, hex"0100"), INVALID);
        assertEq(account.isValidSignature(HASH, hex"02"), INVALID);
        assertEq(account.isValidSignature(digest, hex"01"), INVALID);
        assertEq(vault.isValidSignature(HASH, hex"01"), INVALID);
        assertFalse(model.senderApproved());
        assertEq(model.payer(), address(0));

        _begin(bundler);
        assertEq(account.isValidSignature(HASH, hex"01"), INVALID);
        assertEq(account.isValidSignature(HASH, inlineProof), VALID);
    }

    function test_messageClaimIsIndependentOfSenderApprovalAndSurvivesMigration() public {
        LeanAccountWith4337 account = _create(_single());
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        _proveEcdsa(aliceKey, 0, _begin(address(account)));
        _verify(address(account), APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(account.isValidSignature(HASH, hex"01"), INVALID);
        // Even a zero application hash must be wrapped before querying HASCLAIM.
        assertEq(account.isValidSignature(bytes32(0), hex"01"), INVALID);

        bytes32 digest = account.messageHash(HASH);
        bytes32 wrappedZero = account.messageHash(bytes32(0));
        _begin(address(account));
        _proveEcdsa(aliceKey, digest, digest);
        _proveEcdsa(aliceKey, wrappedZero, wrappedZero);
        assertEq(account.isValidSignature(bytes32(0), hex"01"), VALID);
        assertEq(account.isValidSignature(HASH, hex"01"), VALID);
        _verifyReverts(
            address(account), APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceFrameKeyHash)
        );

        // Switch to another implementation without changing the signers.
        _proveEcdsa(aliceKey, 0, _begin(address(account)));
        _proveEcdsa(aliceKey, digest, digest);
        _verify(address(account), APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(account.isValidSignature(HASH, hex"01"), VALID);
        assertTrue(_senderFrame(address(account), 0, abi.encodeCall(Core.migrate, (address(frameCode), ""))));
        assertEq(account.implementation(), address(frameCode));
        assertEq(account.updateNonce(), 1);
        assertEq(account.messageHash(HASH), digest);
        assertEq(account.isValidSignature(HASH, hex"01"), VALID);
    }

    function test_claimModeChecksDelegatedAccountAndRejectsLegacyAdapters() public {
        _delegate(address(implementation));
        LeanAccountWith4337 account = LeanAccountWith4337(payable(alice));
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        _proveEcdsa(aliceKey, 0, _begin(alice));
        vm.prank(alice);
        account.initialize(_single());

        bytes32 digest = account.messageHash(HASH);
        _begin(bundler);
        _proveEcdsa(aliceKey, digest, digest);
        assertEq(account.isValidSignature(HASH, hex"01"), VALID);
        bytes memory query = abi.encodeCall(IFrameVerifier.frameClaim, (aliceBytes));
        vm.mockCall(address(ecdsaVerifier), query, abi.encode(SECP256K1_VERIFIER, bytes32(uint256(uint160(alice)))));
        assertEq(account.isValidSignature(HASH, hex"01"), INVALID);
        assertEq(account.isValidSignature(HASH, _pack(_ecdsa(aliceKey, digest))), VALID);
    }

    function test_framesOnlyKeyCanProveAMessageButOneClaimCannotCountTwice() public {
        Core.Signer[] memory single = _single();
        single[0].verifier = IVerifier(address(new ClaimOnlyVerifier()));
        LeanAccountWith4337 account = _create(single);
        Core.Signer[] memory aliases = new Core.Signer[](2);
        aliases[0] = single[0];
        aliases[1] = _signer(ecdsaVerifier, abi.encodePacked(recipient));
        LeanAccountWith4337 duplicate = _create(aliases);
        // The account rejects duplicate claims at initialization. Simulate an adapter that changes later.
        vm.mockCall(
            address(ecdsaVerifier),
            abi.encodeCall(IFrameVerifier.frameClaim, (aliases[1].key)),
            abi.encode(SECP256K1_VERIFIER, uint8(32), abi.encode(alice))
        );
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        _begin(bundler);
        bytes32 digest = account.messageHash(HASH);
        _proveEcdsa(aliceKey, digest, digest);
        bytes32 other = duplicate.messageHash(HASH);
        _proveEcdsa(aliceKey, other, other);
        assertEq(account.isValidSignature(HASH, hex"01"), VALID);
        assertEq(duplicate.isValidSignature(HASH, hex"01"), INVALID);
    }

    function test_messageAndUserOpAreIndependentAndPaymentKeepsMessageValid() public {
        LeanAccountWith4337 account = _create(_single());
        PackedUserOperation memory op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes memory proof = _pack(_ecdsa(aliceKey, account.messageHash(hash)));
        op.signature = _pack(_ecdsa(aliceKey, hash));
        assertEq(account.isValidSignature(hash, op.signature), INVALID);
        assertEq(_validate(account, hash, proof), 1);
        assertEq(account.isValidSignature(hash, proof), VALID);
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(account.isValidSignature(hash, proof), VALID);
    }

    function test_rotationToPqOnlyAcceptsTheRetainedProof() public {
        LeanSphincsSigner.Key memory key = _key("retained");
        LeanAccountWith4337 account = _aliceAccount(key);
        bytes32 digest = account.messageHash(HASH);
        bytes memory pq = key.sign(digest, 0);
        bytes memory hybrid = _pack(_ecdsa(aliceKey, digest), pq);
        assertEq(account.isValidSignature(HASH, hybrid), VALID);
        assertEq(account.isValidSignature(HASH, _pack(pq)), INVALID);

        Core.Signer[] memory next = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = key.sign(account.setSignersHash(next), 0);
        vm.prank(address(account));
        account.setSigners4337(next, proofs);

        assertEq(account.messageHash(HASH), digest);
        assertEq(account.isValidSignature(HASH, hybrid), INVALID);
        assertEq(account.isValidSignature(HASH, _pack(pq)), VALID);
    }

    function test_restoringSignerRestoresSignatureValidity() public {
        LeanAccountWith4337 account = _create(_single());
        bytes memory proof = _pack(_ecdsa(aliceKey, account.messageHash(HASH)));
        assertEq(account.isValidSignature(HASH, proof), VALID);

        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        Core.Signer[] memory next = new Core.Signer[](1);
        next[0] = _signer(ecdsaVerifier, abi.encodePacked(bob));
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _ecdsa(bobKey, account.setSignersHash(next));
        vm.prank(address(account));
        account.setSigners4337(next, proofs);
        assertEq(account.isValidSignature(HASH, proof), INVALID);

        next = _single();
        proofs[0] = _ecdsa(aliceKey, account.setSignersHash(next));
        vm.prank(address(account));
        account.setSigners4337(next, proofs);
        assertEq(account.isValidSignature(HASH, proof), VALID);
    }

    function test_messageSurvivesFailedMigrationAndRoundTripBetweenImplementations() public {
        LeanAccountWith4337 account = _create(_single());
        SetupWallet other = new SetupWallet();
        bytes32 digest = account.messageHash(HASH);
        bytes memory proof = _pack(_ecdsa(aliceKey, digest));
        vm.startPrank(address(account));
        vm.expectRevert(Core.SignersChanged.selector);
        account.migrate(address(other), abi.encodeCall(other.changePolicy, ()));
        assertEq(account.isValidSignature(HASH, proof), VALID);
        account.migrate(address(frameCode), "");
        assertEq(account.implementation(), address(frameCode));
        assertEq(account.messageHash(HASH), digest);
        assertEq(account.isValidSignature(HASH, proof), VALID);
        account.migrate(address(implementation), "");
        vm.stopPrank();
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 2);
        assertEq(account.messageHash(HASH), digest);
        assertEq(account.isValidSignature(HASH, proof), VALID);
    }
}
