// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {EcdsaAuthenticator} from "../src/authenticators/EcdsaAuthenticator.sol";
import {HybridAuthenticator} from "../src/authenticators/HybridAuthenticator.sol";
import {LeanSphincsAuthenticator} from "../src/authenticators/LeanSphincsAuthenticator.sol";
import {LeanAccount4337} from "../src/LeanAccount4337.sol";
import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {FrameSetup} from "./frame/FrameSetup.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";

contract HybridTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    HybridAuthenticator private hybrid;

    function setUp() public override {
        super.setUp();
        hybrid = new HybridAuthenticator(frameEcdsa, framePq);
    }

    function test_requiresTwoDistinctDeployedAuthenticators() public {
        vm.expectRevert(HybridAuthenticator.InvalidAuthenticators.selector);
        new HybridAuthenticator(EcdsaAuthenticator(address(0)), leanSphincsAuthenticator);
        vm.expectRevert(HybridAuthenticator.InvalidAuthenticators.selector);
        new HybridAuthenticator(ecdsaAuthenticator, LeanSphincsAuthenticator(alice));
        vm.expectRevert(HybridAuthenticator.InvalidAuthenticators.selector);
        new HybridAuthenticator(ecdsaAuthenticator, LeanSphincsAuthenticator(address(ecdsaAuthenticator)));
    }

    function test_rejectsInvalidKeysAndMalformedData() public view {
        bytes memory publicKey = _publicKey(_key("hybrid"));
        bytes memory key = bytes.concat(aliceBytes, publicKey);
        assertEq(hybrid.keyId(key), keccak256(key));
        assertEq(hybrid.keyId(bytes.concat(new bytes(20), publicKey)), bytes32(0));
        assertEq(hybrid.keyId(bytes.concat(aliceBytes, new bytes(40))), bytes32(0));
        assertEq(hybrid.keyId(new bytes(59)), bytes32(0));
        assertEq(hybrid.keyId(bytes.concat(key, hex"00")), bytes32(0));
        assertEq(hybrid.authenticateTransaction(new bytes(59)), bytes32(0));
        assertEq(hybrid.authenticate(keccak256("short"), bytes.concat(key, DUMMY_ECDSA_SIG)), bytes32(0));
    }

    function test_dummySignaturesStillRunBothVerifiers() public {
        bytes32 hash = keccak256("estimate");
        bytes memory publicKey = _publicKey(_key("hybrid"));
        bytes memory proof = _dummyLeanSphincsSignature();
        vm.expectCall(address(1), abi.encode(hash), 1);
        vm.expectCall(
            address(leanSphincs),
            abi.encodeCall(leanSphincs.verify, (publicKey, abi.encodePacked(hash, bytes8(0)), proof)),
            1
        );
        assertEq(hybrid.authenticate(hash, bytes.concat(aliceBytes, publicKey, DUMMY_ECDSA_SIG, proof)), bytes32(0));
    }

    function test_bothFactorsAreRequiredInlineAndWithClaims() public {
        LeanSphincsSigner.Key memory pq = _key("hybrid");
        bytes memory key = bytes.concat(aliceBytes, _publicKey(pq));
        IPortableAccountCore.Signer memory initial = _signer(hybrid, key);
        LeanAccount4337 account = _create(initial);
        _assertSigner(account, initial);

        bytes32 hash = keccak256("user operation");
        bytes memory proof = bytes.concat(_ecdsa(aliceKey, hash), pq.sign(hash, 0));
        assertEq(hybrid.authenticate(hash, bytes.concat(_flipped(key, 0, 0), proof)), bytes32(0));
        assertEq(hybrid.authenticate(hash, bytes.concat(_flipped(key, 20, 0), proof)), bytes32(0));
        assertEq(_validate(account, hash, _auth(initial, _flipped(proof, 0, 0))), SIG_VALIDATION_FAILED);
        assertEq(_validate(account, hash, _auth(initial, _flipped(proof, proof.length - 1, 0))), SIG_VALIDATION_FAILED);
        assertEq(_validate(account, hash, _auth(initial, bytes.concat(proof, hex"00"))), SIG_VALIDATION_FAILED);
        assertEq(_validate(account, hash, _auth(initial, proof)), SIG_VALIDATION_SUCCESS);

        address sender = address(account);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        assertEq(_transactionSigner(sender, initial), bytes32(0));
        bytes32 digest = _begin(sender);
        _proveLeanSphincs(pq, 0, digest);
        assertEq(_transactionSigner(sender, initial), bytes32(0));
        _proveEcdsa(aliceKey, 0, digest);
        assertEq(hybrid.authenticate(0, key), bytes32(0), "zero cannot alias a transaction claim");
        vm.mockCall(
            address(frameEcdsa),
            abi.encodeCall(IAuthenticator.authenticateTransaction, (aliceBytes)),
            abi.encode(keccak256("another signer"))
        );
        assertEq(_transactionSigner(sender, initial), bytes32(0));
        vm.clearMockedCalls();
        assertEq(_transactionSigner(sender, initial), keccak256(key));

        digest = account.messageHash(hash);
        _begin(sender);
        bytes memory second = pq.sign(digest, 0);
        assertEq(
            account.isValidSignature(hash, _auth(initial, bytes.concat(_ecdsa(aliceKey, digest), second))),
            bytes4(0x1626ba7e)
        );
        _proveEcdsa(aliceKey, digest, digest);
        assertEq(account.isValidSignature(hash, _auth(initial)), bytes4(0xffffffff));
        model.proofFrame40(LEAN_SPHINCS_VERIFIER, _publicKey(pq), digest, 0, second);
        assertEq(account.isValidSignature(hash, _auth(initial)), bytes4(0x1626ba7e));
    }
}
