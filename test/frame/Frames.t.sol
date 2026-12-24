// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";

import {EcdsaAuthenticator} from "../../src/authenticators/EcdsaAuthenticator.sol";
import {LeanSphincsAuthenticator} from "../../src/authenticators/LeanSphincsAuthenticator.sol";
import {IAuthenticator} from "../../src/interfaces/IAuthenticator.sol";
import {IKeyId} from "../../src/interfaces/IKeyId.sol";
import {LeanAccount4337} from "../../src/LeanAccount4337.sol";
import {FrameEcdsaAuthenticator} from "../../src/authenticators/FrameEcdsaAuthenticator.sol";
import {FrameLeanSphincsAuthenticator} from "../../src/authenticators/FrameLeanSphincsAuthenticator.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {IPortableAccountCore} from "../../src/interfaces/IPortableAccountCore.sol";
import {FrameModel} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// An authenticator without the enrollment extension.
contract WithoutKeyId is IAuthenticator {
    function authenticate(bytes32, bytes calldata data) external pure returns (bytes32) {
        return keccak256(data);
    }

    function authenticateTransaction(bytes calldata data) external pure returns (bytes32) {
        return keccak256(data);
    }
}

/// A claim-only authenticator that looks up 32-byte messages in the modeled claim set.
contract ThirdScheme is IAuthenticator, IKeyId {
    FrameModel immutable MODEL;
    address immutable PROOF_VERIFIER;

    constructor(FrameModel model, address proofVerifier) {
        MODEL = model;
        PROOF_VERIFIER = proofVerifier;
    }

    function keyId(bytes calldata key) public pure returns (bytes32) {
        if (key.length < 32 || key.length > 64 || keccak256(key) == keccak256(new bytes(key.length))) return 0;
        return keccak256(key);
    }

    function authenticate(bytes32 hash, bytes calldata key) external view returns (bytes32) {
        return hash != 0 && MODEL.hasClaim(PROOF_VERIFIER, key, hash) ? keyId(key) : bytes32(0);
    }

    function authenticateTransaction(bytes calldata key) external view returns (bytes32) {
        return MODEL.hasClaim(PROOF_VERIFIER, key, 0) ? keyId(key) : bytes32(0);
    }
}

/// A verifier of PROOF frames that accepts every proof.
contract AcceptsEverything {
    fallback() external {}
}

/// Frame proofs are consumed by optional authenticators. The classic account only calls the Keystore.
contract FramesTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function test_optionalAuthenticatorsRequireTheRealHelperAndVerifier() public {
        vm.expectRevert();
        new FrameEcdsaAuthenticator(recipient);
        vm.expectRevert();
        new FrameLeanSphincsAuthenticator(leanSphincs, LEAN_SPHINCS_VERIFIER, address(counter));
        vm.expectRevert(FrameLeanSphincsAuthenticator.NoFrameVerifier.selector);
        new FrameLeanSphincsAuthenticator(leanSphincs, address(0), frameHelper);
    }

    function test_classicAuthenticatorsDoNotAcceptClaims() public {
        EcdsaAuthenticator inlineEcdsa = new EcdsaAuthenticator();
        LeanSphincsAuthenticator inlinePq = new LeanSphincsAuthenticator(leanSphincs);
        LeanSphincsSigner.Key memory key = _key("proof mode");
        bytes memory publicKey = _publicKey(key);
        bytes32 hash = _begin(alice);
        _proveLeanSphincs(key, 0, hash);
        _proveEcdsa(aliceKey, 0, hash);
        assertEq(inlineEcdsa.authenticateTransaction(aliceBytes), bytes32(0));
        assertEq(inlinePq.authenticateTransaction(publicKey), bytes32(0));
        assertEq(frameEcdsa.authenticateTransaction(aliceBytes), aliceKeyId);
        assertEq(framePq.authenticateTransaction(publicKey), keccak256(publicKey));
        assertEq(frameEcdsa.authenticateTransaction(bytes.concat(aliceBytes, _ecdsa(aliceKey, hash))), bytes32(0));
        assertEq(framePq.authenticateTransaction(bytes.concat(publicKey, hex"00")), bytes32(0));
        assertEq(frameEcdsa.keyId(aliceBytes), inlineEcdsa.keyId(aliceBytes));
        assertEq(framePq.keyId(publicKey), inlinePq.keyId(publicKey));
    }

    function test_inlineProofsNeverConsultLiveClaims() public {
        bytes32 hash = keccak256("inline only");
        LeanSphincsSigner.Key memory key = _key("inline");
        bytes memory pk = _publicKey(key);
        bytes memory proof = key.sign(hash, 0);
        _begin(bundler);
        _proveEcdsa(aliceKey, hash, hash);
        model.proofFrame40(LEAN_SPHINCS_VERIFIER, pk, hash, 0, proof);
        assertEq(frameEcdsa.authenticate(hash, aliceBytes), aliceKeyId);
        assertEq(framePq.authenticate(hash, pk), keccak256(pk));

        vm.expectCall(frameHelper, bytes(""), 0);
        assertEq(frameEcdsa.authenticate(hash, bytes.concat(aliceBytes, _ecdsa(aliceKey, hash))), aliceKeyId);
        assertEq(framePq.authenticate(hash, bytes.concat(pk, proof)), keccak256(pk));
        assertEq(frameEcdsa.authenticate(hash, bytes.concat(aliceBytes, _ecdsa(aliceKey, bytes32(0)))), bytes32(0));
        assertEq(framePq.authenticate(hash, bytes.concat(pk, _flipped(proof, proof.length - 1, 0))), bytes32(0));
        assertEq(frameEcdsa.authenticate(hash, bytes.concat(aliceBytes, hex"00")), bytes32(0));
        assertEq(framePq.authenticate(hash, bytes.concat(pk, hex"00")), bytes32(0));
    }

    function test_onlyFullKeystoreRowsCanAuthorizeTransactions() public {
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccountCore.Signer memory reserved = _signer(frameEcdsa, abi.encodePacked(bob));
        bytes32 id = bytes32(uint256(uint160(bob)));
        bytes12 config = bytes12(uint96(1));
        vm.startPrank(alice);
        keystore.addSigner(aliceKeyId, 0, address(frameEcdsa));
        keystore.addSigner(id, config, address(frameEcdsa));
        vm.stopPrank();
        _proveEcdsa(bobKey, 0, _begin(alice));
        (bytes32 authenticated, bytes12 flags) = keystore.authenticateTransaction(alice, _auth(reserved));
        assertEq(authenticated, id);
        assertEq(flags, config);
        assertEq(_transactionSigner(alice, reserved), bytes32(0));
        _proveEcdsa(aliceKey, 0, _begin(alice));
        assertEq(_transactionSigner(alice, _signer(frameEcdsa, aliceBytes)), aliceKeyId);
    }

    function test_hasClaimResolvesBothZeroQueriesAgainstExplicitProofs() public {
        LeanSphincsSigner.Key memory key = _key("zero queries");
        IPortableAccountCore.Signer memory signer = _signer(framePq, _publicKey(key));
        LeanAccount4337 account = _create(signer);
        bytes32 head = _begin(address(account));
        bytes8 tail = model.sigHashSuffix();

        _proveEcdsa(aliceKey, head, head);
        model.proofFrame40(LEAN_SPHINCS_VERIFIER, _publicKey(key), head, tail, key.sign(head, tail));
        assertTrue(model.hasClaim(SECP256K1_VERIFIER, abi.encode(alice), 0));
        bytes memory query =
            abi.encodePacked(hex"03", uint256(uint160(LEAN_SPHINCS_VERIFIER)), hex"2828", _publicKey(key));
        assertEq(model.instruction(bytes.concat(query, new bytes(40))), bytes32(uint256(1)));
        assertEq(model.instruction(bytes.concat(query, head, tail)), bytes32(uint256(1)));
        assertEq(model.instruction(bytes.concat(query, head, bytes8(0))), bytes32(0));
        assertEq(model.instruction(bytes.concat(query, new bytes(39))), bytes32(0));
        assertEq(_transactionSigner(address(account), signer), implementation.checkSigner(signer));
    }

    function test_requiresTheConfiguredKeyVerifierAndTransactionHash() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer memory signer = _signer(framePq, _publicKey(key));
        LeanAccount4337 account = _create(signer);
        bytes memory publicKey = _publicKey(key);

        bytes32 earlier = _begin(address(account));
        assertEq(_transactionSigner(address(account), signer), bytes32(0));

        // A valid ECDSA proof cannot authorize this PQ account.
        _proveEcdsa(aliceKey, 0, earlier);
        assertEq(_transactionSigner(address(account), signer), bytes32(0));

        _begin(address(account));
        _proveLeanSphincs(key, earlier, earlier);
        assertEq(_transactionSigner(address(account), signer), bytes32(0));

        _proveLeanSphincs(_key("mallory"), 0, _begin(address(account)));
        assertEq(_transactionSigner(address(account), signer), bytes32(0));

        _begin(address(account));
        model.proofFrame40(address(new AcceptsEverything()), publicKey, 0, 0, "");
        assertEq(_transactionSigner(address(account), signer), bytes32(0));

        _proveLeanSphincs(key, 0, _begin(address(account)));
        assertEq(_transactionSigner(address(account), signer), implementation.checkSigner(signer));
    }

    function test_ecdsaFrameRequiresTheConfiguredAddress() public {
        IPortableAccountCore.Signer memory signer = _signer(frameEcdsa, aliceBytes);
        LeanAccount4337 account = _create(signer);
        (, uint256 malloryKey) = makeAddrAndKey("mallory");
        _proveEcdsa(malloryKey, 0, _begin(address(account)));
        assertEq(_transactionSigner(address(account), signer), bytes32(0));
        _proveEcdsa(aliceKey, 0, _begin(address(account)));
        assertEq(_transactionSigner(address(account), signer), implementation.checkSigner(signer));
    }

    function test_transactionRequiresTheFullHashEvenWhenTheFirst32BytesMatch() public {
        LeanSphincsSigner.Key memory key = _key("transaction tail");
        IPortableAccountCore.Signer memory signer = _signer(framePq, _publicKey(key));
        LeanAccount4337 account = _create(signer);
        bytes32 head = _begin(address(account));
        bytes memory publicKey = _publicKey(key);

        // The explicit application message has the same first word but a zero tail.
        model.proofFrame40(LEAN_SPHINCS_VERIFIER, publicKey, head, 0, key.sign(head, 0));
        assertEq(_transactionSigner(address(account), signer), bytes32(0));
        _proveLeanSphincs(key, 0, head);
        assertEq(_transactionSigner(address(account), signer), implementation.checkSigner(signer));
    }

    /// A PROOF frame whose signature is not valid makes the transaction invalid: no frame of it runs.
    function test_aProofThatDoesNotHoldInvalidatesTheTransaction() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer memory signer = _signer(framePq, _publicKey(key));
        LeanAccount4337 account = _create(signer);
        bytes32 sigHash = _begin(address(account));
        bytes memory invalid = abi.encodeWithSelector(FrameModel.Invalid.selector, "a claim does not hold");

        vm.expectRevert(invalid);
        this.proveEcdsa(aliceKey, 0, keccak256("another transaction"));
        bytes memory publicKey = _publicKey(key);
        bytes memory signature = key.sign(keccak256("another transaction"), 0);
        vm.expectRevert(invalid);
        model.proofFrame40(LEAN_SPHINCS_VERIFIER, publicKey, 0, 0, signature);
        // Reject the old hashed-key claim with the public key prepended to the proof.
        signature = key.sign(sigHash, model.sigHashSuffix());
        vm.expectRevert(invalid);
        model.proofFrame40(
            LEAN_SPHINCS_VERIFIER, abi.encode(keccak256(publicKey)), 0, 0, abi.encodePacked(publicKey, signature)
        );
        model.proofFrame40(LEAN_SPHINCS_VERIFIER, publicKey, 0, 0, signature);
    }

    function proveEcdsa(uint256 privateKey, bytes32 message, bytes32 hash) external {
        _proveEcdsa(privateKey, message, hash);
    }

    function test_enrollmentRequiresTheKeyIdExtension() public {
        IAuthenticator authenticator = new WithoutKeyId();
        IPortableAccountCore.Signer memory signer = _signer(authenticator, "a key");
        vm.expectRevert(abi.encodeWithSelector(LeanAccount4337.InvalidKey.selector, authenticator, "a key"));
        implementation.checkSigner(signer);
    }

    function test_authenticatorsReturnTheRegisteredIdOnlyForTheRightMessageWidth() public {
        bytes memory publicKey = _publicKey(_key("width"));
        assertEq(frameEcdsa.keyId(aliceBytes), aliceKeyId);
        assertEq(framePq.keyId(publicKey), keccak256(publicKey));

        // Let the proof step succeed for either width so the authenticator must distinguish them.
        bytes memory permissive = address(new AcceptsEverything()).code;
        vm.etch(SECP256K1_VERIFIER, permissive);
        vm.etch(LEAN_SPHINCS_VERIFIER, permissive);
        _begin(alice);
        model.proofFrame40(SECP256K1_VERIFIER, abi.encode(alice), 0, 0, "");
        model.proofFrame(LEAN_SPHINCS_VERIFIER, publicKey, 0, "");
        assertEq(frameEcdsa.authenticateTransaction(aliceBytes), bytes32(0));
        assertEq(framePq.authenticateTransaction(publicKey), bytes32(0));

        model.proofFrame(SECP256K1_VERIFIER, abi.encode(alice), 0, "");
        model.proofFrame40(LEAN_SPHINCS_VERIFIER, publicKey, 0, 0, "");
        assertEq(frameEcdsa.authenticateTransaction(aliceBytes), aliceKeyId);
        assertEq(framePq.authenticateTransaction(publicKey), keccak256(publicKey));
        // A zero application message cannot query the transaction alias.
        assertEq(frameEcdsa.authenticate(0, aliceBytes), bytes32(0));
        assertEq(framePq.authenticate(0, publicKey), bytes32(0));
    }

    function test_frameKeysMustBeNonzeroAndBetween32And64Bytes() public {
        address verifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(model, verifier);
        bytes[3] memory invalid =
            [bytes.concat(bytes30(0), hex"01"), new bytes(64), bytes.concat(new bytes(64), hex"01")];
        for (uint256 i; i < invalid.length; ++i) {
            IPortableAccountCore.Signer memory candidate = _signer(third, invalid[i]);
            vm.expectRevert(abi.encodeWithSelector(LeanAccount4337.InvalidKey.selector, third, invalid[i]));
            implementation.checkSigner(candidate);
        }

        // Keys with equal first words must still be distinguished by their last byte.
        bytes memory key = bytes.concat(new bytes(63), hex"01");
        IPortableAccountCore.Signer memory signer = _signer(third, key);
        LeanAccount4337 account = _create(signer);
        _begin(address(account));
        model.proofFrame(verifier, bytes.concat(new bytes(63), hex"02"), 0, "");
        assertEq(_transactionSigner(address(account), signer), bytes32(0));
        model.proofFrame(verifier, key, 0, "");
        assertEq(_transactionSigner(address(account), signer), implementation.checkSigner(signer));
    }

    /// Each authenticator decides which claims prove its key.
    function test_aThirdSchemeChecksItsOwnClaim() public {
        address proofVerifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(model, proofVerifier);
        bytes32 thirdKey = keccak256("a key");
        IPortableAccountCore.Signer memory signer = _signer(third, abi.encodePacked(thirdKey));
        LeanAccount4337 account = _create(signer);

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        assertEq(_transactionSigner(address(account), signer), bytes32(0));
        model.proofFrame(proofVerifier, abi.encode(thirdKey), 0, "");
        assertEq(_transactionSigner(address(account), signer), implementation.checkSigner(signer));

        // A 40-byte proof from the same verifier cannot substitute for its configured 32-byte claim.
        _begin(address(account));
        model.proofFrame40(proofVerifier, abi.encode(thirdKey), 0, 0, "");
        assertEq(_transactionSigner(address(account), signer), bytes32(0));
    }

    function test_erc1271RequiresTheAuthenticatorsMessageWidth() public {
        address verifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(model, verifier);
        bytes memory key = abi.encode(keccak256("a key"));
        IPortableAccountCore.Signer memory signer = _signer(third, key);
        LeanAccount4337 account = _create(signer);
        bytes32 hash = keccak256("order");
        bytes32 digest = account.messageHash(hash);
        _begin(address(account));
        model.proofFrame40(verifier, key, digest, 0, "");
        assertEq(account.isValidSignature(hash, _auth(signer)), bytes4(0xffffffff));
        model.proofFrame(verifier, key, digest, "");
        assertEq(account.isValidSignature(hash, _auth(signer)), bytes4(0x1626ba7e));
        // A key-only auth can also use this claim via ERC-4337. Missing auth is always invalid.
        assertEq(account.isValidSignature(hash, ""), bytes4(0xffffffff));
        assertEq(_validate(account, digest, hex"00"), SIG_VALIDATION_FAILED);
        assertEq(_validate(account, digest, _auth(signer)), SIG_VALIDATION_SUCCESS);
        _begin(address(account));
        assertEq(_validate(account, digest, _auth(signer)), SIG_VALIDATION_FAILED);
    }

    function test_authenticationMustReturnTheIdStoredAtEnrollment() public {
        IPortableAccountCore.Signer memory signer = _signer(frameEcdsa, aliceBytes);
        LeanAccount4337 account = _create(signer);
        _proveEcdsa(aliceKey, 0, _begin(address(account)));
        bytes32 hash = keccak256("order");
        bytes32 digest = account.messageHash(hash);
        _proveEcdsa(aliceKey, digest, digest);
        bytes memory proof = _ecdsa(aliceKey, digest);

        // A different nonzero ID is invalid even if the authenticator now reports it at registration.
        bytes memory other = abi.encode(keccak256("different ID"));
        vm.mockCall(address(frameEcdsa), abi.encodeCall(IKeyId.keyId, (aliceBytes)), other);
        vm.mockCall(address(frameEcdsa), abi.encodeCall(IAuthenticator.authenticateTransaction, (aliceBytes)), other);
        vm.mockCall(address(frameEcdsa), abi.encodeCall(IAuthenticator.authenticate, (digest, aliceBytes)), other);
        vm.mockCall(
            address(frameEcdsa),
            abi.encodeCall(IAuthenticator.authenticate, (digest, bytes.concat(aliceBytes, proof))),
            other
        );
        assertEq(_transactionSigner(address(account), signer), bytes32(0));
        assertEq(account.isValidSignature(hash, _auth(signer)), bytes4(0xffffffff));
        assertEq(account.isValidSignature(hash, _auth(signer, proof)), bytes4(0xffffffff));
        assertEq(_validate(account, digest, _auth(signer, proof)), SIG_VALIDATION_FAILED);

        vm.clearMockedCalls();
        assertEq(_transactionSigner(address(account), signer), implementation.checkSigner(signer));
        assertEq(account.isValidSignature(hash, _auth(signer)), bytes4(0x1626ba7e));
        assertEq(account.isValidSignature(hash, _auth(signer, proof)), bytes4(0x1626ba7e));
        assertEq(_validate(account, digest, _auth(signer, proof)), SIG_VALIDATION_SUCCESS);
    }

    /// Check instructions excluded from the entire account runtime. This cannot cover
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
        // Optional EIP-8141 instructions belong to the factory and authenticators.
        assertEq(count[0xaa] + count[0xb0] + count[0xb1] + count[0xb2] + count[0xb3] + count[0xb4], 0);
        assertEq(count[0xa7], 0, "SETSELFDELEGATE");
    }
}
