// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {IVerifier} from "../../src/interfaces/IVerifier.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {FrameCode} from "../../src/libraries/FrameCode.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {IPortableAccountCore} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {IFrameVerifier} from "../../src/interfaces/IFrameVerifier.sol";
import {FrameModel} from "./FrameModel.sol";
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
        return key.length == 32;
    }

    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return this.verify.selector;
    }

    function frameClaims(bytes calldata key, bytes calldata) external view returns (Claim[] memory claims) {
        claims = new Claim[](1);
        claims[0] = Claim(PROOF_VERIFIER, bytes32(key));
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

    function _frameAccount(IPortableAccountCore.Signer[] memory signers)
        internal
        returns (LeanAccountWith4337 account)
    {
        account = _createAs(signers, address(frameCode));
    }

    function _verify(LeanAccountWith4337 account, uint256 flags) internal {
        _verify(address(account), flags);
    }

    function _verifyReverts(LeanAccountWith4337 account, uint256 flags, bytes memory err) internal {
        _verifyReverts(address(account), flags, err);
    }

    function _verifyReverts(LeanAccountWith4337 account, uint256 flags, bytes4 err) internal {
        _verifyReverts(address(account), flags, err);
    }

    // ------------------------------------------------------------------ the default account

    /// A frame transaction of a default account: two PROOF frames, the VERIFY frame with the two members of its
    /// signer, a payment.
    function test_frameTransaction() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _frameAccount(_hybridSigners(alice, key));

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(model.senderApproved());
        assertEq(model.payer(), address(account));

        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
        assertEq(address(account).balance, 9 ether);
    }

    /// Every claim of the signer that signs, on the signature hash of this transaction, by the verifier its
    /// scheme names. The default signer has two: one for each of its members.
    function test_verifyFrame_needsEveryClaimOfTheSigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _frameAccount(_hybridSigners(alice, key));
        bytes memory members = _remember(_members(alice, key));
        bytes32 ecdsaKey = bytes32(uint256(uint160(alice)));
        bytes32 leanSphincsKey = keccak256(_publicKey(key));
        bytes memory noEcdsa = _missing(0, SECP256K1_VERIFIER, ecdsaKey);
        bytes memory noLeanSphincs = _missing(1, leanSphincsProof, leanSphincsKey);

        // no PROOF frame at all
        bytes32 sigHash = _begin(address(account));
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noEcdsa);

        // one of the two
        _begin(address(account));
        _proveLeanSphincs(key, 0, model.sigHash());
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noEcdsa);
        _begin(address(account));
        _proveEcdsa(aliceKey, 0, model.sigHash());
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noLeanSphincs);

        // both, of an earlier transaction: its claims are not this one's
        bytes32 earlier = sigHash;
        sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, earlier, earlier);
        _proveLeanSphincs(key, earlier, earlier);
        assertTrue(model.hasClaim(SECP256K1_VERIFIER, ecdsaKey, earlier));
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noEcdsa);

        // ECDSA of another key
        sigHash = _begin(address(account));
        (, uint256 malloryKey) = makeAddrAndKey("mallory");
        _proveEcdsa(malloryKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noEcdsa);

        // leanSphincs of another key
        sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(_key("mallory"), 0, sigHash);
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noLeanSphincs);

        // the right keys, proved by a verifier that accepts everything: not the verifiers of the account's schemes
        sigHash = _begin(address(account));
        address anything = address(new AcceptsEverything());
        model.proofFrame(anything, ecdsaKey, 0, "");
        model.proofFrame(anything, leanSphincsKey, 0, "");
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noEcdsa);
        assertFalse(model.senderApproved());

        // both, of this transaction: but without the members the signer names no claim, with one member or
        // with the members in the other order it names claims of another id, and the account has one signer
        sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        bytes memory invalid =
            abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, address(allOf), account.signers()[0].id);
        bytes memory ecdsaMember = _member(ecdsaVerifier, abi.encodePacked(alice));
        bytes memory leanSphincsMember = _member(leanSphincsVerifier, _publicKey(key));
        assertEq(members, bytes.concat(ecdsaMember, leanSphincsMember));
        _verifyReverts(address(account), APPROVE_EXECUTION_AND_PAYMENT, 0, "", invalid);
        _verifyReverts(address(account), APPROVE_EXECUTION_AND_PAYMENT, 0, ecdsaMember, invalid);
        _verifyReverts(
            address(account), APPROVE_EXECUTION_AND_PAYMENT, 0, bytes.concat(leanSphincsMember, ecdsaMember), invalid
        );
        _verifyReverts(
            address(account),
            APPROVE_EXECUTION_AND_PAYMENT,
            1,
            members,
            abi.encodeWithSelector(IPortableAccountCore.NoSigners.selector)
        );
        assertFalse(model.senderApproved());

        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(model.senderApproved());
    }

    /// A PROOF frame whose signature is not valid makes the transaction invalid: no frame of it runs.
    function test_aProofThatDoesNotHoldInvalidatesTheTransaction() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _frameAccount(_hybridSigners(alice, key));
        bytes32 sigHash = _begin(address(account));
        bytes memory invalid = abi.encodeWithSelector(FrameModel.Invalid.selector, "a claim does not hold");

        vm.expectRevert(invalid);
        this.proveEcdsa(aliceKey, 0, keccak256("another transaction"));
        bytes memory publicKey = _publicKey(key);
        bytes memory signature = key.sign(keccak256("another transaction"), 0);
        vm.expectRevert(invalid);
        model.proofFrame(leanSphincsProof, keccak256(publicKey), 0, abi.encodePacked(publicKey, signature));
        // the proof is the public key then the signature: not the signature alone
        signature = key.sign(sigHash, 0);
        vm.expectRevert(invalid);
        model.proofFrame(leanSphincsProof, keccak256(publicKey), 0, signature);
        model.proofFrame(leanSphincsProof, keccak256(publicKey), 0, abi.encodePacked(publicKey, signature));
    }

    function proveEcdsa(uint256 privateKey, bytes32 message, bytes32 hash) external {
        _proveEcdsa(privateKey, message, hash);
    }

    /// The account approves what the frame's flags allow, and those are part of what the signers signed.
    function test_verifyFrame_approvesWhatTheFlagsAllow() public {
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        LeanAccountWith4337 account = _frameAccount(signers);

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

    /// One account pays for the transaction of another: each approves its part, on the claims of its own signers.
    function test_anAccountPaysForAnother() public {
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        LeanAccountWith4337 sender = _frameAccount(signers);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(bob));
        LeanAccountWith4337 sponsor = _frameAccount(signers);

        // the sponsor does not pay without the claim of its signer
        bytes32 sigHash = _begin(address(sender));
        _proveEcdsa(aliceKey, 0, sigHash);
        _verify(sender, APPROVE_EXECUTION);
        _verifyReverts(
            sponsor,
            APPROVE_PAYMENT,
            abi.encodeWithSelector(
                LeanAccountBase.MissingClaim.selector, 0, SECP256K1_VERIFIER, bytes32(uint256(uint160(bob)))
            )
        );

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
        LeanAccountWith4337 account = _frameAccount(_hybridSigners(alice, key));
        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        bytes memory members = _members(alice, key);

        address[4] memory callers = [address(this), address(account), address(entryPoint), alice];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanAccountBase.NotFrameEntryPoint.selector);
            account.verifyFrame(0, members);
        }
        assertFalse(model.senderApproved());
    }

    /// The implementation itself is not an account: it has no signer, and approves nothing.
    function test_verifyFrame_theImplementationApprovesNothing() public {
        _begin(address(frameCode));
        _verifyReverts(frameCode, APPROVE_EXECUTION_AND_PAYMENT, IPortableAccountCore.NoSigners.selector);
    }

    function test_dualAccountRefusesASchemeWithoutAFrameVerifier() public {
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](1);
        IVerifier verifier = new NoFrameVerifier();
        signers[0] = _signer(verifier, "a key");
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, verifier, bytes32("a key")));
        implementation.checkSigners(signers);
    }

    // ------------------------------------------------------------------ the signers, by SENDER frames

    /// Dropping ECDSA: a frame transaction, proved by both keys, with a SENDER frame by which the account replaces
    /// its signer of both keys with the leanSphincs key alone. The next transaction needs that claim alone.
    function test_dropEcdsa() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _frameAccount(_hybridSigners(alice, key));
        IPortableAccountCore.Signer[] memory next = _leanSphincsSigners(key.pkSeed, key.pkRoot);

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(
            _senderFrame(address(account), 0, abi.encodeCall(LeanAccountBase.setSigners, (next, new bytes[](1))))
        );
        _assertSigners(account, next);

        sigHash = _begin(address(account));
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    /// A signer that joins the list in Frames proves itself by its claims on the canonical transaction hash. A
    /// signer that stays proves nothing. From then on each of the two signs alone.
    function test_setSignersRequiresTheClaimsOfASignerThatJoins() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _frameAccount(_hybridSigners(alice, key));
        bytes memory members = _remember(_members(alice, key));
        (address guardian, uint256 guardianKey) = makeAddrAndKey("guardian");
        bytes32 guardianWord = bytes32(uint256(uint160(guardian)));
        IPortableAccountCore.Signer[] memory current = account.signers();
        IPortableAccountCore.Signer[] memory next = new IPortableAccountCore.Signer[](2);
        next[0] = current[0];
        next[1] = _signer(ecdsaVerifier, abi.encodePacked(guardian));
        bytes memory update = abi.encodeCall(LeanAccountBase.setSigners, (next, new bytes[](2)));

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(address(account), 0, update), "new signer has not proved possession");
        // one entry of data for each signer of the new list
        assertFalse(
            _senderFrame(address(account), 0, abi.encodeCall(LeanAccountBase.setSigners, (next, new bytes[](1))))
        );
        _assertSigners(account, current);

        sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _proveEcdsa(guardianKey, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(address(account), 0, update));
        _assertSigners(account, next);

        // each signer authorizes a user operation alone, under its own index
        bytes32 userOpHash = keccak256("user operation after native rotation");
        assertEq(_validate(account, userOpHash, _hybrid(aliceKey, key, userOpHash)), SIG_VALIDATION_SUCCESS);
        assertEq(_validate(account, userOpHash, _by(1, _ecdsa(guardianKey, userOpHash))), SIG_VALIDATION_SUCCESS);
        assertEq(_validate(account, userOpHash, _by(0, _ecdsa(guardianKey, userOpHash))), SIG_VALIDATION_FAILED);
        assertEq(_validate(account, userOpHash, _by(1, _ecdsa(aliceKey, userOpHash))), SIG_VALIDATION_FAILED);

        // and a frame transaction alone
        sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verifyReverts(
            address(account), APPROVE_EXECUTION_AND_PAYMENT, 1, "", _missing(0, SECP256K1_VERIFIER, guardianWord)
        );
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(model.senderApproved());

        sigHash = _begin(address(account));
        _proveEcdsa(guardianKey, 0, sigHash);
        _verifyReverts(
            address(account), APPROVE_EXECUTION_AND_PAYMENT, 0, members, _missing(0, SECP256K1_VERIFIER, aliceWord)
        );
        _verify(address(account), APPROVE_EXECUTION_AND_PAYMENT, 1, "");
        assertTrue(model.senderApproved());
    }

    // ------------------------------------------------------------------ from an account of today

    /// A signed installation needs no Frame opcode. A separate UserOperation and a subsequent
    /// Frame transaction both use the same address, implementation and signer list.
    function test_relayedInstallationWorksBeforeAndAfterFrames() public {
        LeanSphincsSigner.Key memory key = _key("before Frames");
        IPortableAccountCore.Signer[] memory initial = _hybridSigners(alice, key);
        address sender = factory.getAddress(initial);
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 hash = initialImplementation.migrationHash(sender, address(frameCode), "", deadline);
        factory.createAndMigrate(initial, address(frameCode), "", deadline, _hybrid(aliceKey, key, hash));
        LeanAccountWith4337 account = LeanAccountWith4337(payable(sender));
        assertEq(account.implementation(), address(frameCode));
        _assertSigners(account, initial);

        vm.deal(sender, 1 ether);
        PackedUserOperation memory op = _pay(account, 1 wei);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 1 wei);

        bytes32 digest = _begin(sender);
        _proveEcdsa(aliceKey, 0, digest);
        _proveLeanSphincs(key, 0, digest);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 wei, ""));
        assertEq(recipient.balance, 2 wei);
        assertEq(account.implementation(), address(frameCode));
    }

    /// A PQ-only account can use UserOperations before Frames and later alternate between the two transports.
    function test_pqAccountUsesFramesWithoutMigrationAndKeeps4337() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        LeanAccountWith4337 account = _frameAccount(signers);
        address originalImplementation = account.implementation();

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _by(0, _sphincs(key, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        bytes32 sigHash = _begin(address(account));
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 2 ether);

        op = _pay(account, 1 ether);
        op.signature = _by(0, _sphincs(key, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(recipient.balance, 3 ether);
        assertEq(account.implementation(), originalImplementation);
        _assertSigners(account, signers);
    }

    function test_4337RotationChangesTheSignerRequiredByFrames() public {
        LeanSphincsSigner.Key memory original = _key("alice");
        LeanSphincsSigner.Key memory replacement = _key("alice, second key");
        LeanAccountWith4337 account = _frameAccount(_leanSphincsSigners(original.pkSeed, original.pkRoot));
        IPortableAccountCore.Signer[] memory next = _leanSphincsSigners(replacement.pkSeed, replacement.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _sphincs(replacement, account.setSignersHash(next));
        account.proveSigners4337(next, proofs);

        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(LeanAccountWith4337.setSigners4337, (next, new bytes[](0))));
        op.signature = _by(0, _sphincs(original, entryPoint.getUserOpHash(op)));
        _handle(op);
        _assertSigners(account, next);

        _proveLeanSphincs(original, 0, _begin(address(account)));
        _verifyReverts(
            account,
            APPROVE_EXECUTION_AND_PAYMENT,
            abi.encodeWithSelector(LeanAccountBase.MissingClaim.selector, 0, leanSphincsProof, next[0].id)
        );

        _proveLeanSphincs(replacement, 0, _begin(address(account)));
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    /// Alice can authorize a proxy upgrade via Frames and immediately use the same keys through ERC-4337.
    function test_proxyUpgradeThroughFramesKeeps4337Signers() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory initial = _hybridSigners(alice, key);
        LeanAccountWith4337 account = _frameAccount(initial);
        bytes32 digest = _begin(address(account));
        _proveEcdsa(aliceKey, 0, digest);
        _proveLeanSphincs(key, 0, digest);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        bytes memory upgrade = abi.encodeCall(IPortableAccountCore.migrate, (address(implementation), ""));
        assertTrue(_senderFrame(address(account), 0, upgrade));
        assertEq(account.implementation(), address(implementation));
        _assertSigners(account, initial);

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    // ------------------------------------------------------------------ the claims of the schemes

    /// What stands for a signature of each signer in a frame transaction: for the two schemes of a default
    /// account, what the code was deployed with; for the default signer, the claims of its two members; for
    /// another, what its verifier says, if it says anything.
    function test_frameClaims() public {
        bytes memory publicKey = abi.encodePacked(bytes18(keccak256("seed")), bytes18(keccak256("root")));
        IFrameVerifier.Claim[] memory claims =
            frameCode.frameClaims(_signer(ecdsaVerifier, abi.encodePacked(alice)), "");
        assertEq(claims.length, 1);
        assertEq(claims[0].verifier, SECP256K1_VERIFIER);
        assertEq(claims[0].key, bytes32(uint256(uint160(alice))));
        claims = frameCode.frameClaims(_signer(leanSphincsVerifier, publicKey), "");
        assertEq(claims.length, 1);
        assertEq(claims[0].verifier, leanSphincsProof);
        assertEq(claims[0].key, keccak256(publicKey));

        bytes memory members =
            bytes.concat(_member(ecdsaVerifier, abi.encodePacked(alice)), _member(leanSphincsVerifier, publicKey));
        claims = frameCode.frameClaims(_allOfSigner(members), members);
        assertEq(claims.length, 2);
        assertEq(claims[0].verifier, SECP256K1_VERIFIER);
        assertEq(claims[0].key, bytes32(uint256(uint160(alice))));
        assertEq(claims[1].verifier, leanSphincsProof);
        assertEq(claims[1].key, keccak256(publicKey));
        assertEq(frameCode.frameClaims(_allOfSigner(members), "").length, 0);

        address proofVerifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(proofVerifier);
        claims = frameCode.frameClaims(_signer(third, abi.encodePacked(keccak256("a key"))), "");
        assertEq(claims.length, 1);
        assertEq(claims[0].verifier, proofVerifier);
        assertEq(claims[0].key, keccak256("a key"));

        assertEq(frameCode.frameClaims(_signer(new NoFrameVerifier(), "a key"), "").length, 0);
        assertEq(frameCode.frameClaims(_signer(IVerifier(makeAddr("nothing")), "a key"), "").length, 0);
    }

    /// An account with a signer of a third scheme: a frame transaction by that signer needs the claim the scheme
    /// names. The same scheme as a member of an AllOf signer adds its claim to the other member's.
    function test_aThirdSchemeNamesItsOwnClaim() public {
        address proofVerifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(proofVerifier);
        bytes32 thirdKey = keccak256("a key");
        bytes memory members =
            bytes.concat(_member(ecdsaVerifier, abi.encodePacked(alice)), _member(third, abi.encodePacked(thirdKey)));
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](3);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        signers[1] = _signer(third, abi.encodePacked(thirdKey));
        signers[2] = _allOfSigner(members);
        LeanAccountWith4337 account = _frameAccount(signers);
        bytes memory noThird = _missing(0, proofVerifier, thirdKey);

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(address(account), APPROVE_EXECUTION_AND_PAYMENT, 1, "", noThird);
        _verifyReverts(
            address(account), APPROVE_EXECUTION_AND_PAYMENT, 2, members, _missing(1, proofVerifier, thirdKey)
        );
        model.proofFrame(proofVerifier, thirdKey, 0, "");
        _verify(address(account), APPROVE_EXECUTION_AND_PAYMENT, 2, members);
        assertTrue(model.senderApproved());

        _begin(address(account));
        model.proofFrame(proofVerifier, thirdKey, 0, "");
        _verifyReverts(
            address(account), APPROVE_EXECUTION_AND_PAYMENT, 2, members, _missing(0, SECP256K1_VERIFIER, aliceWord)
        );
        _verify(address(account), APPROVE_EXECUTION_AND_PAYMENT, 1, "");
        assertTrue(model.senderApproved());
    }

    // ------------------------------------------------------------------ the same account, both ways

    /// The same signer authorizes both transaction types.
    function test_theSameAccountValidatesUserOperations() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccountWith4337 account = _frameAccount(_hybridSigners(alice, key));
        assertEq(address(account.entryPoint()), address(entryPoint));

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 2 ether);
    }

    /// Where there are no frame transactions, the instructions of EIP-8141 are not instructions: `verifyFrame`
    /// reverts, while the same keys still authorize a UserOperation.
    function test_withoutFrameTransactions_verifyFrameReverts() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _hybridSigners(alice, key);
        LeanAccountWith4337 account = _create(signers);
        bytes memory members = _members(alice, key);

        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        account.verifyFrame{gas: 500_000}(0, members);

        bytes32 userOpHash = keccak256("an operation");
        assertEq(_validate(account, userOpHash, _hybrid(aliceKey, key, userOpHash)), SIG_VALIDATION_SUCCESS);
    }

    /// The shared helper is the exact code compiled by script/yul.py.
    function test_theAccountUsesTheSharedHelper() public {
        address helper = implementation.frameHelper();
        assertEq(helper, frameHelper);
        assertEq(helper.code, FrameCode.FRAME_HELPER_RUNTIME);
        // an account, a proxy to that code, reaches the same helper
        LeanAccountWith4337 account = _aliceAccount(_key("alice"));
        assertEq(account.frameHelper(), frameHelper);
    }

    function test_theAccountRejectsAnUnrecognizedHelper() public {
        address otherHelper = address(new AcceptsEverything());
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        new LeanAccountWith4337(entryPoint, otherHelper);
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
        IPortableAccountCore.Signer[] memory list = new IPortableAccountCore.Signer[](1);
        list[0] = _signer(ecdsaVerifier, aliceBytes);
        LeanAccountWith4337 account = _frameAccount(list);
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
