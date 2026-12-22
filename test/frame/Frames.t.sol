// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {IVerifier} from "../../src/interfaces/IVerifier.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {FrameCode} from "../../src/libraries/FrameCode.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {IPortableAccountCore} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {IFrameVerifier} from "../../src/interfaces/IFrameVerifier.sol";
import {FrameModel, ModeledFrameHelper} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// A scheme whose verifier knows nothing of frame transactions.
contract NoFrameVerifier is IVerifier {
    function isKey(bytes calldata) external pure returns (bool) {
        return true;
    }

    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return this.verify.selector;
    }
}

/// A third scheme, whose verifier says what its claim is in frame transactions: here the key itself, proved by a
/// verifier of its own.
contract ThirdScheme is IVerifier, IFrameVerifier {
    address immutable PROOF_VERIFIER;

    constructor(address proofVerifier) {
        PROOF_VERIFIER = proofVerifier;
    }

    function isKey(bytes calldata key) external pure returns (bool) {
        return key.length >= 32 && key.length <= 64;
    }

    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return this.verify.selector;
    }

    function frameClaim(bytes calldata key) external view returns (address, uint8, bytes memory) {
        return (PROOF_VERIFIER, 32, key);
    }
}

/// A verifier of PROOF frames that accepts every proof.
contract AcceptsEverything {
    fallback() external {}
}

/// Exercise the dual account through a modeled Frames transaction and the ERC-4337 EntryPoint.
contract FramesTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    // ------------------------------------------------------------------ helpers

    function _frameAccount(IPortableAccountCore.Signer memory signer) internal returns (LeanAccount account) {
        account = _createAs(signer, address(frameCode));
    }

    function _verify(LeanAccount account, uint256 flags) internal {
        _verify(address(account), flags);
    }

    function _verifyReverts(LeanAccount account, uint256 flags, bytes memory err) internal {
        _verifyReverts(address(account), flags, err);
    }

    function _verifyReverts(LeanAccount account, uint256 flags, bytes4 err) internal {
        _verifyReverts(address(account), flags, err);
    }

    // ------------------------------------------------------------------ Frame authorization

    /// A PROOF, a VERIFY frame and a payment from a PQ account.
    function test_frameTransaction() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_leanSphincsSigner(key.pkSeed, key.pkRoot));

        bytes32 sigHash = _begin(address(account));
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(model.senderApproved());
        assertEq(model.payer(), address(account));

        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
        assertEq(address(account).balance, 9 ether);
    }

    function test_hasClaimResolvesBothZeroQueriesAgainstExplicitProofs() public {
        LeanSphincsSigner.Key memory key = _key("zero queries");
        LeanAccount account = _frameAccount(_leanSphincsSigner(key.pkSeed, key.pkRoot));
        bytes32 head = _begin(address(account));
        bytes8 tail = model.sigHashSuffix();

        _proveEcdsa(aliceKey, head, head);
        model.proofFrame40(leanSphincsProof, _publicKey(key), head, tail, key.sign(head, tail));
        assertTrue(model.hasClaim(SECP256K1_VERIFIER, abi.encode(alice), 0));
        bytes memory query = abi.encodePacked(hex"03", uint256(uint160(leanSphincsProof)), hex"2828", _publicKey(key));
        assertEq(model.instruction(bytes.concat(query, new bytes(40))), bytes32(uint256(1)));
        assertEq(model.instruction(bytes.concat(query, head, tail)), bytes32(uint256(1)));
        assertEq(model.instruction(bytes.concat(query, head, bytes8(0))), bytes32(0));
        assertEq(model.instruction(bytes.concat(query, new bytes(39))), bytes32(0));
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
    }

    function test_verifyFrame_requiresTheConfiguredKeyVerifierAndTransactionHash() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_leanSphincsSigner(key.pkSeed, key.pkRoot));
        bytes memory publicKey = _publicKey(key);
        bytes memory missing = _missing(leanSphincsProof, keccak256(publicKey));

        bytes32 earlier = _begin(address(account));
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, missing);

        // A valid ECDSA proof cannot authorize this PQ account.
        _proveEcdsa(aliceKey, 0, earlier);
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, missing);

        _begin(address(account));
        _proveLeanSphincs(key, earlier, earlier);
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, missing);

        _proveLeanSphincs(_key("mallory"), 0, _begin(address(account)));
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, missing);

        _begin(address(account));
        model.proofFrame40(address(new AcceptsEverything()), publicKey, 0, 0, "");
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, missing);
        assertFalse(model.senderApproved());

        _proveLeanSphincs(key, 0, _begin(address(account)));
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(model.senderApproved());
    }

    function test_ecdsaFrameRequiresTheConfiguredAddress() public {
        LeanAccount account = _frameAccount(_signer(ecdsaVerifier, aliceBytes));
        (, uint256 malloryKey) = makeAddrAndKey("mallory");
        _proveEcdsa(malloryKey, 0, _begin(address(account)));
        _verifyReverts(
            account, APPROVE_EXECUTION_AND_PAYMENT, _missing(SECP256K1_VERIFIER, keccak256(abi.encode(alice)))
        );
        _proveEcdsa(aliceKey, 0, _begin(address(account)));
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
    }

    function test_transactionRequiresTheFullHashEvenWhenTheFirst32BytesMatch() public {
        LeanSphincsSigner.Key memory key = _key("transaction tail");
        LeanAccount account = _frameAccount(_leanSphincsSigner(key.pkSeed, key.pkRoot));
        bytes32 head = _begin(address(account));
        bytes memory publicKey = _publicKey(key);

        // The explicit application message has the same first word but a zero tail.
        model.proofFrame40(leanSphincsProof, publicKey, head, 0, key.sign(head, 0));
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, _missing(leanSphincsProof, keccak256(publicKey)));
        _proveLeanSphincs(key, 0, head);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// A PROOF frame whose signature is not valid makes the transaction invalid: no frame of it runs.
    function test_aProofThatDoesNotHoldInvalidatesTheTransaction() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_leanSphincsSigner(key.pkSeed, key.pkRoot));
        bytes32 sigHash = _begin(address(account));
        bytes memory invalid = abi.encodeWithSelector(FrameModel.Invalid.selector, "a claim does not hold");

        vm.expectRevert(invalid);
        this.proveEcdsa(aliceKey, 0, keccak256("another transaction"));
        bytes memory publicKey = _publicKey(key);
        bytes memory signature = key.sign(keccak256("another transaction"), 0);
        vm.expectRevert(invalid);
        model.proofFrame40(leanSphincsProof, publicKey, 0, 0, signature);
        // Reject the old hashed-key claim with the public key prepended to the proof.
        signature = key.sign(sigHash, model.sigHashSuffix());
        vm.expectRevert(invalid);
        model.proofFrame40(
            leanSphincsProof, abi.encode(keccak256(publicKey)), 0, 0, abi.encodePacked(publicKey, signature)
        );
        model.proofFrame40(leanSphincsProof, publicKey, 0, 0, signature);
    }

    function proveEcdsa(uint256 privateKey, bytes32 message, bytes32 hash) external {
        _proveEcdsa(privateKey, message, hash);
    }

    /// The account approves what the frame's flags allow, and those are part of what the signer signed.
    function test_verifyFrame_approvesWhatTheFlagsAllow() public {
        IPortableAccountCore.Signer memory signer = _signer(ecdsaVerifier, abi.encodePacked(alice));
        LeanAccount account = _frameAccount(signer);

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _verify(account, APPROVE_EXECUTION);
        assertTrue(model.senderApproved());
        assertEq(model.payer(), address(0), "execution only");

        // a second VERIFY frame of the same transaction: the payment
        _verify(account, APPROVE_PAYMENT);
        assertEq(model.payer(), address(account));

        sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(account, 0, LeanAccountBase.NothingToApprove.selector);
        // the atomic batch flag is not an approval scope
        _verifyReverts(account, 4, LeanAccountBase.NothingToApprove.selector);
    }

    /// Each account uses its own signer to approve its part of the transaction.
    function test_anAccountPaysForAnother() public {
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        LeanAccount sender = _frameAccount(_signer(ecdsaVerifier, aliceBytes));
        LeanAccount sponsor = _frameAccount(_signer(ecdsaVerifier, abi.encodePacked(bob)));

        // the sponsor does not pay without the claim of its signer
        bytes32 sigHash = _begin(address(sender));
        _proveEcdsa(aliceKey, 0, sigHash);
        _verify(sender, APPROVE_EXECUTION);
        _verifyReverts(sponsor, APPROVE_PAYMENT, _missing(SECP256K1_VERIFIER, keccak256(abi.encode(bob))));

        sigHash = _begin(address(sender));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveEcdsa(bobKey, 0, sigHash);
        _verify(sender, APPROVE_EXECUTION);
        _verify(sponsor, APPROVE_PAYMENT);
        assertEq(model.payer(), address(sponsor));

        // and it approves no execution for a transaction it does not send: the protocol refuses
        sigHash = _begin(address(sender));
        _proveEcdsa(bobKey, 0, sigHash);
        _verifyReverts(
            sponsor,
            APPROVE_EXECUTION,
            abi.encodeWithSelector(FrameModel.ApproveReverts.selector, "only the sender approves execution")
        );
    }

    function test_verifyFrame_onlyInAVerifyFrame() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_leanSphincsSigner(key.pkSeed, key.pkRoot));
        bytes32 sigHash = _begin(address(account));
        _proveLeanSphincs(key, 0, sigHash);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);

        address[4] memory callers = [address(this), address(account), address(entryPoint), alice];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanAccountBase.NotFrameEntryPoint.selector);
            account.verifyFrame();
        }
        assertFalse(model.senderApproved());
    }

    /// The implementation itself is not an account: it has no signer, and approves nothing.
    function test_verifyFrame_theImplementationApprovesNothing() public {
        _begin(address(frameCode));
        _verifyReverts(frameCode, APPROVE_EXECUTION_AND_PAYMENT, IPortableAccountCore.NoSigner.selector);
    }

    function test_dualAccountRefusesASchemeWithoutAFrameVerifier() public {
        IVerifier verifier = new NoFrameVerifier();
        IPortableAccountCore.Signer memory signer = _signer(verifier, "a key");
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, verifier, "a key"));
        implementation.checkSigner(signer);
    }

    // ------------------------------------------------------------------ rotation through SENDER frames

    function test_replaceEcdsaWithLeanSphincs() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_signer(ecdsaVerifier, aliceBytes));
        IPortableAccountCore.Signer memory next = _leanSphincsSigner(key.pkSeed, key.pkRoot);

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(address(account), 0, abi.encodeCall(LeanAccountBase.setSigner, (next))));
        _assertSigner(account, next);

        _proveEcdsa(aliceKey, 0, _begin(address(account)));
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, _missing(leanSphincsProof, keccak256(next.key)));
        _proveLeanSphincs(key, 0, _begin(address(account)));
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    function test_frameRotationRequiresReplacementProofAndChangesBothTransports() public {
        LeanSphincsSigner.Key memory original = _key("alice");
        LeanSphincsSigner.Key memory replacement = _key("alice, replacement");
        IPortableAccountCore.Signer memory current = _leanSphincsSigner(original.pkSeed, original.pkRoot);
        IPortableAccountCore.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        LeanAccount account = _frameAccount(current);
        bytes memory update = abi.encodeCall(LeanAccountBase.setSigner, (next));

        _proveLeanSphincs(original, 0, _begin(address(account)));
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(address(account), 0, update), "new signer has not proved possession");
        _assertSigner(account, current);
        assertEq(account.updateNonce(), 0);

        bytes32 sigHash = _begin(address(account));
        _proveLeanSphincs(original, 0, sigHash);
        _proveLeanSphincs(replacement, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(address(account), 0, update));
        _assertSigner(account, next);
        assertEq(account.updateNonce(), 1);

        bytes32 userOpHash = keccak256("user operation after native rotation");
        assertEq(_validate(account, userOpHash, _pack(original.sign(userOpHash, 0))), SIG_VALIDATION_FAILED);
        assertEq(_validate(account, userOpHash, _pack(replacement.sign(userOpHash, 0))), SIG_VALIDATION_SUCCESS);

        _proveLeanSphincs(original, 0, _begin(address(account)));
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, _missing(leanSphincsProof, keccak256(next.key)));
        _proveLeanSphincs(replacement, 0, _begin(address(account)));
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
    }

    // ------------------------------------------------------------------ from an account of today

    /// One UserOperation deploys and pays. Once Frames becomes available, this very
    /// proxy can use either transport with the same signer and without an implementation change.
    function test_pqAccountUsesFramesWithoutMigrationAndKeeps4337() public {
        LeanSphincsSigner.Key memory key = _key("before Frames");
        IPortableAccountCore.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        address sender = factory.getAddress(initial, 0);
        LeanAccount account = LeanAccount(payable(sender));
        vm.deal(sender, 10 ether);
        assertEq(sender.code.length, 0);

        PackedUserOperation memory op = _deployOp(initial, 0, _singleCall(recipient, 1 ether, ""));
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(account.implementation(), address(implementation));
        _assertSigner(account, initial);

        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        _proveLeanSphincs(key, 0, _begin(sender));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 2 ether);

        op = _pay(account, 1 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 3 ether);
        assertEq(account.implementation(), address(implementation));
        _assertSigner(account, initial);
    }

    function test_4337RotationChangesTheSignerRequiredByFrames() public {
        LeanSphincsSigner.Key memory original = _key("alice");
        LeanSphincsSigner.Key memory replacement = _key("alice, second key");
        LeanAccount account = _frameAccount(_leanSphincsSigner(original.pkSeed, original.pkRoot));
        IPortableAccountCore.Signer memory next = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        bytes memory proof = replacement.sign(account.setSignerHash(next), 0);
        PackedUserOperation memory op = _selfOp(account, abi.encodeCall(LeanAccount.setSigner4337, (next, proof)));
        op.signature = _pack(original.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        _assertSigner(account, next);

        _proveLeanSphincs(original, 0, _begin(address(account)));
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, _missing(leanSphincsProof, keccak256(next.key)));

        _proveLeanSphincs(replacement, 0, _begin(address(account)));
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    /// Alice can authorize a proxy upgrade via Frames and immediately use the same key through ERC-4337.
    function test_proxyUpgradeThroughFramesKeeps4337Signer() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        LeanAccount account = _frameAccount(initial);
        bytes32 digest = _begin(address(account));
        _proveLeanSphincs(key, 0, digest);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        bytes memory upgrade = abi.encodeCall(IPortableAccountCore.migrate, (address(implementation), ""));
        assertTrue(_senderFrame(address(account), 0, upgrade));
        assertEq(account.implementation(), address(implementation));
        _assertSigner(account, initial);

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    // ------------------------------------------------------------------ the claims of the schemes

    /// Each adapter names its own Frames claim.
    function test_frameClaim() public {
        bytes memory publicKey = abi.encodePacked(bytes20(keccak256("seed")), bytes20(keccak256("root")));
        (address verifier, uint8 length, bytes memory key) =
            frameCode.frameClaim(ecdsaVerifier, abi.encodePacked(alice));
        assertEq(verifier, SECP256K1_VERIFIER);
        assertEq(length, 32);
        assertEq(key, abi.encode(alice));
        (verifier, length, key) = frameCode.frameClaim(leanSphincsVerifier, publicKey);
        assertEq(verifier, leanSphincsProof);
        assertEq(length, 40);
        assertEq(key, publicKey);

        address proofVerifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(proofVerifier);
        (verifier, length, key) = frameCode.frameClaim(third, abi.encodePacked(keccak256("a key")));
        assertEq(verifier, proofVerifier);
        assertEq(key, abi.encode(keccak256("a key")));

        (verifier, length, key) = frameCode.frameClaim(new NoFrameVerifier(), "a key");
        assertEq(verifier, address(0));
        assertEq(key.length, 0);
        (verifier, length, key) = frameCode.frameClaim(IVerifier(makeAddr("nothing")), "a key");
        assertEq(verifier, address(0));
    }

    function test_checkSignerRejectsUnsupportedMessageWidths() public {
        IPortableAccountCore.Signer memory signer = _signer(ecdsaVerifier, aliceBytes);
        bytes memory query = abi.encodeCall(IFrameVerifier.frameClaim, (aliceBytes));
        uint8[4] memory widths = [0, 31, 39, 41];
        for (uint256 i; i < widths.length; ++i) {
            vm.mockCall(address(ecdsaVerifier), query, abi.encode(SECP256K1_VERIFIER, widths[i], abi.encode(alice)));
            vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, ecdsaVerifier, aliceBytes));
            implementation.checkSigner(signer);
        }
    }

    function test_frameKeysMustBeNonzeroAndBetween32And64Bytes() public {
        address verifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(verifier);
        bytes[3] memory invalid =
            [bytes.concat(bytes30(0), hex"01"), new bytes(64), bytes.concat(new bytes(64), hex"01")];
        for (uint256 i; i < invalid.length; ++i) {
            IPortableAccountCore.Signer memory candidate = _signer(third, invalid[i]);
            vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, third, invalid[i]));
            implementation.checkSigner(candidate);
        }

        // Keys with equal first words must still be distinguished by their last byte.
        bytes memory key = bytes.concat(new bytes(63), hex"01");
        LeanAccount account = _frameAccount(_signer(third, key));
        _begin(address(account));
        model.proofFrame(verifier, bytes.concat(new bytes(63), hex"02"), 0, "");
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, _missing(verifier, keccak256(key)));
        model.proofFrame(verifier, key, 0, "");
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// The account requires the claim named by its adapter.
    function test_aThirdSchemeNamesItsOwnClaim() public {
        address proofVerifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(proofVerifier);
        bytes32 thirdKey = keccak256("a key");
        LeanAccount account = _frameAccount(_signer(third, abi.encodePacked(thirdKey)));

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, _missing(proofVerifier, keccak256(abi.encode(thirdKey))));
        model.proofFrame(proofVerifier, abi.encode(thirdKey), 0, "");
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(model.senderApproved());

        // The row id commits to the 32-byte width even if this verifier accepts both.
        _begin(address(account));
        model.proofFrame40(proofVerifier, abi.encode(thirdKey), 0, 0, "");
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, _missing(proofVerifier, keccak256(abi.encode(thirdKey))));
    }

    function test_transactionProofWidthsDoNotRelaxERC1271() public {
        address verifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(verifier);
        bytes memory key = abi.encode(keccak256("a key"));
        LeanAccount account = _frameAccount(_signer(third, key));
        bytes32 hash = keccak256("order");
        bytes32 digest = account.messageHash(hash);
        _begin(address(account));
        model.proofFrame40(verifier, key, digest, 0, "");
        assertEq(account.isValidSignature(hash, hex"01"), bytes4(0xffffffff));
        vm.mockCall(
            address(third), abi.encodeCall(IFrameVerifier.frameClaim, (key)), abi.encode(verifier, uint8(40), key)
        );
        assertEq(account.isValidSignature(hash, hex"01"), bytes4(0xffffffff));
        vm.clearMockedCalls();
        model.proofFrame(verifier, key, digest, "");
        assertEq(account.isValidSignature(hash, hex"01"), bytes4(0x1626ba7e));
    }

    function test_adapterCannotRedirectTheEnrolledFrameVerifier() public {
        address enrolled = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(enrolled);
        bytes memory key = abi.encode(keccak256("a key"));
        LeanAccount account = _frameAccount(_signer(third, key));
        address other = address(new AcceptsEverything());
        vm.mockCall(address(third), abi.encodeCall(IFrameVerifier.frameClaim, (key)), abi.encode(other, uint8(32), key));
        _begin(address(account));
        model.proofFrame(other, key, 0, "");
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, _missing(enrolled, keccak256(key)));
        assertFalse(model.senderApproved());
        // Even with the adapter unavailable the account can still use its native key.
        vm.etch(address(third), "");
        _begin(address(account));
        model.proofFrame(enrolled, key, 0, "");
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(model.senderApproved());
    }

    // ------------------------------------------------------------------ the same account, both ways

    /// The same signer authorizes both transaction types.
    function test_theSameAccountValidatesUserOperations() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_leanSphincsSigner(key.pkSeed, key.pkRoot));
        assertEq(address(account.entryPoint()), address(entryPoint));

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        bytes32 sigHash = _begin(address(account));
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 2 ether);
    }

    /// On a chain without Frames, the same key still authorizes a UserOperation.
    function test_withoutFrameTransactions_verifyFrameReverts() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer memory signer = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        LeanAccount account = _create(signer);

        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        account.verifyFrame{gas: 500_000}();

        bytes32 userOpHash = keccak256("an operation");
        assertEq(_validate(account, userOpHash, _pack(key.sign(userOpHash, 0))), SIG_VALIDATION_SUCCESS);
    }

    /// The shared helper is the exact code compiled by script/yul.py.
    function test_theAccountUsesTheSharedHelper() public {
        address helper = implementation.frameHelper();
        assertEq(helper, frameHelper);
        assertEq(helper.code, FrameCode.FRAME_HELPER_RUNTIME);
        // an account, a proxy to that code, reaches the same helper
        LeanAccount account = _aliceAccount(_key("alice"));
        assertEq(account.frameHelper(), frameHelper);
    }

    function test_theAccountRejectsAnUnrecognizedHelper() public {
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        new LeanAccount(entryPoint, recipient);
        address otherHelper = address(new AcceptsEverything());
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        new LeanAccount(entryPoint, otherHelper);
    }

    /// Trap any TLOAD or TSTORE in the dual wallet while validating a Frame. These
    /// instructions belong exclusively to the ERC-4337 pending execution check.
    function test_verifyFrameDoesNotUseTransientStorage() public {
        bytes memory code = address(frameCode).code;
        for (uint256 i; i < code.length; ++i) {
            uint8 op = uint8(code[i]);
            if (op == 0x5c || op == 0x5d) code[i] = 0xfe;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
        vm.etch(address(frameCode), code);
        IPortableAccountCore.Signer memory signer = _signer(ecdsaVerifier, aliceBytes);
        LeanAccount account = _frameAccount(signer);
        _proveEcdsa(aliceKey, 0, _begin(address(account)));
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(model.senderApproved());
    }

    /// Check instructions excluded from the entire dual account runtime. This cannot cover
    /// instructions used in other paths, such as SSTORE in execution or TSTORE in ERC-4337.
    function test_theCodeHasNoInstructionBannedInValidation() public view {
        bytes memory code = address(implementation).code;
        uint256 end = code.length - 2 - ((uint256(uint8(code[code.length - 2])) << 8) | uint8(code[code.length - 1]));
        assertEq(uint8(code[end]), 0xa2, "the metadata: a CBOR map of two entries");
        assertEq(uint8(code[end - 1]), 0xfe, "INVALID before the metadata");
        uint256[256] memory count;
        for (uint256 i = 0; i < end - 1; i++) {
            uint8 op = uint8(code[i]);
            count[op]++;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
        // GASPRICE BLOCKHASH COINBASE TIMESTAMP NUMBER PREVRANDAO GASLIMIT BASEFEE BLOBBASEFEE SLOTNUM
        // CREATE CREATE2 SETDELEGATE INVALID SELFDESTRUCT BALANCE SELFBALANCE, and CALLCODE
        uint8[18] memory banned = [
            0x3a, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x48, 0x4a, 0x4b, 0xf0, 0xf5, 0xf6, 0xfe, 0xff, 0x31, 0x47, 0xf2
        ];
        for (uint256 i = 0; i < banned.length; i++) {
            assertEq(count[banned[i]], 0, string.concat("instruction ", vm.toString(banned[i])));
        }
        // the instructions of EIP-8141 are in the helper, not here
        assertEq(count[0xaa] + count[0xb0] + count[0xb1] + count[0xb2] + count[0xb3] + count[0xb4], 0);
        assertGt(count[0xf4], 0, "DELEGATECALL, to the helper");
    }
}
