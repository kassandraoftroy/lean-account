// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanAccount4337} from "../src/LeanAccount4337.sol";
import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {EcdsaAuthenticator} from "../src/authenticators/EcdsaAuthenticator.sol";
import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {IKeyId} from "../src/interfaces/IKeyId.sol";
import {PaymentWallet} from "./utils/PaymentWallet.sol";
import {FrameSetup} from "./frame/FrameSetup.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";

/// A registration contract that cannot authenticate messages.
contract RegistrationOnly is IKeyId {
    function keyId(bytes calldata key) external pure returns (bytes32) {
        return keccak256(key);
    }
}

contract ERC1271Test is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    bytes4 constant VALID = IERC1271.isValidSignature.selector;
    bytes4 constant INVALID = 0xffffffff;
    bytes32 constant HASH = keccak256("application message");

    function _single() private view returns (IPortableAccountCore.Signer memory initial) {
        initial = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
    }

    function test_messageBindsAccountChainAndHashButAllowsAnyCaller() public {
        LeanAccount4337 account = _create(_single());
        LeanAccount4337 vault = _create(_single());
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
        bytes memory proof = _auth(_single(), _ecdsa(aliceKey, digest));
        assertEq(account.isValidSignature(HASH, proof), VALID);
        vm.prank(recipient);
        assertEq(account.isValidSignature(HASH, proof), VALID);
        assertEq(account.isValidSignature(bytes32(0), proof), INVALID);
        assertEq(account.isValidSignature(HASH, _auth(_single(), _ecdsa(aliceKey, HASH))), INVALID);
        assertEq(vault.isValidSignature(HASH, proof), INVALID);
        vm.chainId(block.chainid + 1);
        assertEq(account.isValidSignature(HASH, proof), INVALID);
    }

    function test_emptyPolicyMalformedProofsAndMissingAuthenticatorReturnFailure() public {
        assertEq(implementation.isValidSignature(HASH, ""), INVALID);
        assertEq(implementation.isValidSignature(HASH, hex"01"), INVALID);
        LeanAccount4337 account = _create(_single());
        assertEq(account.isValidSignature(HASH, ""), INVALID);
        assertEq(account.isValidSignature(HASH, hex"004100"), INVALID);

        IPortableAccountCore.Signer memory initial = _single();
        initial.authenticator = IAuthenticator(address(new RegistrationOnly()));
        LeanAccount4337 registrationOnly = _create(initial);
        bytes memory proof = _auth(initial, _ecdsa(aliceKey, registrationOnly.messageHash(HASH)));
        assertEq(registrationOnly.isValidSignature(HASH, proof), INVALID);
        assertEq(registrationOnly.isValidSignature(HASH, _auth(initial)), INVALID);
    }

    function test_claimModeOutsideFramesReturnsFailure() public {
        LeanAccount4337 account = _create(_single());
        // Run the deployed helper on an EVM where HASCLAIM halts exceptionally.
        bytes4 result = account.isValidSignature{gas: 200_000}(HASH, _auth(_single()));
        assertEq(result, INVALID);
        assertEq(account.isValidSignature(HASH, _auth(_single(), _ecdsa(aliceKey, account.messageHash(HASH)))), VALID);
    }

    function test_samePqSignatureWorksInlineAndAsTransactionLocalClaim() public {
        LeanSphincsSigner.Key memory key = _key("order");
        IPortableAccountCore.Signer memory initial = _signer(framePq, _publicKey(key));
        LeanAccount4337 account = _create(initial);
        LeanAccount4337 vault = _create(initial);
        bytes32 digest = account.messageHash(HASH);
        bytes memory pq = key.sign(digest, 0);
        vm.expectCall(
            address(initial.authenticator),
            abi.encodeCall(IAuthenticator.authenticate, (digest, bytes.concat(initial.key, pq)))
        );
        assertEq(account.isValidSignature(HASH, _auth(initial, pq)), VALID);

        _begin(bundler);
        assertEq(account.isValidSignature(HASH, _auth(initial)), INVALID);
        model.proofFrame40(LEAN_SPHINCS_VERIFIER, _publicKey(key), digest, 0, pq);
        // The claim still requires its authenticator and key, even with no inline signature.
        assertEq(account.isValidSignature(HASH, ""), INVALID);
        assertEq(account.isValidSignature(HASH, _auth(initial)), VALID);
        vm.prank(recipient);
        assertEq(account.isValidSignature(HASH, _auth(initial)), VALID);
        assertEq(account.isValidSignature(HASH, hex"01"), INVALID);
        assertEq(account.isValidSignature(HASH, _auth(initial, hex"00")), INVALID);
        assertEq(account.isValidSignature(HASH, hex"02"), INVALID);
        assertEq(account.isValidSignature(digest, _auth(initial)), INVALID);
        assertEq(vault.isValidSignature(HASH, _auth(initial)), INVALID);

        _begin(bundler);
        assertEq(account.isValidSignature(HASH, _auth(initial)), INVALID);
        assertEq(account.isValidSignature(HASH, _auth(initial, pq)), VALID);
    }

    function test_messageClaimIsIndependentOfTransactionClaim() public {
        IPortableAccountCore.Signer memory initial = _single();
        LeanAccount4337 account = _create(initial);
        bytes memory auth = _auth(initial);
        _proveEcdsa(aliceKey, 0, _begin(bundler));
        assertEq(_transactionSigner(address(account), initial), aliceKeyId);
        assertEq(account.isValidSignature(HASH, auth), INVALID);
        // Even a zero application hash must be wrapped before querying HASCLAIM.
        assertEq(account.isValidSignature(bytes32(0), auth), INVALID);

        bytes32 digest = account.messageHash(HASH);
        bytes32 wrappedZero = account.messageHash(bytes32(0));
        _begin(bundler);
        _proveEcdsa(aliceKey, digest, digest);
        _proveEcdsa(aliceKey, wrappedZero, wrappedZero);
        assertEq(account.isValidSignature(bytes32(0), auth), VALID);
        assertEq(account.isValidSignature(HASH, auth), VALID);
        assertEq(_transactionSigner(address(account), initial), bytes32(0));
    }

    function test_classicAuthenticatorOnlyAcceptsInlineProofs() public {
        IPortableAccountCore.Signer memory initial = _signer(new EcdsaAuthenticator(), aliceBytes);
        LeanAccount4337 account = _create(initial);
        bytes32 digest = account.messageHash(HASH);
        _begin(bundler);
        _proveEcdsa(aliceKey, digest, digest);
        assertEq(account.isValidSignature(HASH, _auth(initial)), INVALID);
        // The frame adapter proves the same id but is not the authenticator in the row.
        assertEq(account.isValidSignature(HASH, _auth(_single())), INVALID);
        assertEq(account.isValidSignature(HASH, _auth(initial, _ecdsa(aliceKey, digest))), VALID);
    }

    function test_claimModeRequiresExactlyTheEnrolledIdAndRejectsMalformedResults() public {
        IPortableAccountCore.Signer memory initial = _single();
        LeanAccount4337 account = _create(initial);
        bytes32 digest = account.messageHash(HASH);
        bytes memory query = abi.encodeCall(IAuthenticator.authenticate, (digest, initial.key));
        bytes32 wrongId = bytes32(uint256(uint160(address(recipient))));

        // Even if keyId changes after registration, a claim has to match the ID originally enrolled.
        vm.mockCall(address(frameEcdsa), abi.encodeCall(IKeyId.keyId, (initial.key)), abi.encode(wrongId));
        vm.mockCall(address(frameEcdsa), query, abi.encode(aliceKeyId));
        assertEq(account.isValidSignature(HASH, _auth(initial)), VALID);
        bytes[5] memory invalid = [
            bytes(""),
            abi.encode(bytes32(0)),
            abi.encode(wrongId),
            abi.encodePacked(alice),
            abi.encode(aliceKeyId, aliceKeyId)
        ];
        for (uint256 i; i < invalid.length; ++i) {
            vm.mockCall(address(frameEcdsa), query, invalid[i]);
            assertEq(account.isValidSignature(HASH, _auth(initial)), INVALID);
        }
        vm.mockCallRevert(address(frameEcdsa), query, abi.encode(aliceKeyId));
        assertEq(account.isValidSignature(HASH, _auth(initial)), INVALID);
        assertEq(account.isValidSignature(HASH, _auth(initial, _ecdsa(aliceKey, digest))), VALID);
    }

    function test_messageAndUserOpAreIndependentAndPaymentKeepsMessageValid() public {
        LeanAccount4337 account = _create(_single());
        PackedUserOperation memory op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes memory proof = _auth(_single(), _ecdsa(aliceKey, account.messageHash(hash)));
        op.signature = _auth(_single(), _ecdsa(aliceKey, hash));
        assertEq(account.isValidSignature(hash, op.signature), INVALID);
        assertEq(_validate(account, hash, proof), 1);
        assertEq(account.isValidSignature(hash, proof), VALID);
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(account.isValidSignature(hash, proof), VALID);
    }

    function test_restoringSignerRestoresSignatureValidity() public {
        LeanAccount4337 account = _create(_single());
        bytes memory proof = _auth(_single(), _ecdsa(aliceKey, account.messageHash(HASH)));
        assertEq(account.isValidSignature(HASH, proof), VALID);

        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccountCore.Signer memory next = _signer(ecdsaAuthenticator, abi.encodePacked(bob));
        bytes memory newProof = _ecdsa(bobKey, account.setSignerHash(next));
        vm.prank(address(account));
        account.setSigner4337(aliceKeyId, next, newProof);
        assertEq(account.isValidSignature(HASH, proof), INVALID);

        next = _single();
        newProof = _ecdsa(aliceKey, account.setSignerHash(next));
        vm.prank(address(account));
        account.setSigner4337(bytes32(uint256(uint160(bob))), next, newProof);
        assertEq(account.isValidSignature(HASH, proof), VALID);
    }

    function test_reservedKeystoreConfigDoesNotAuthorizeMessagesOrTransactions() public {
        LeanAccount4337 account = _create(_single());
        (address bob, uint256 bobKey) = makeAddrAndKey("reserved");
        IPortableAccountCore.Signer memory reserved = _signer(ecdsaAuthenticator, abi.encodePacked(bob));
        bytes32 id = bytes32(uint256(uint160(bob)));
        bytes12 config = bytes12(uint96(1));
        vm.prank(address(account));
        keystore.addSigner(id, config, address(ecdsaAuthenticator));

        bytes32 digest = account.messageHash(HASH);
        bytes memory auth = _auth(reserved, _ecdsa(bobKey, digest));
        (bytes32 authenticated, bytes12 flags) = keystore.authenticate(address(account), digest, auth);
        assertEq(authenticated, id);
        assertEq(flags, config);
        assertEq(account.isValidSignature(HASH, auth), INVALID);
        assertEq(_validate(account, digest, _auth(reserved, _ecdsa(bobKey, digest))), 1);

        assertEq(account.isValidSignature(HASH, _auth(_single(), _ecdsa(aliceKey, digest))), VALID);
    }

    function test_messageSurvivesFailedMigrationAndRoundTripBetweenImplementations() public {
        LeanAccount4337 account = _create(_single());
        LeanAccount4337 destination = new LeanAccount4337(entryPoint, keystore);
        PaymentWallet other = new PaymentWallet(entryPoint, keystore);
        bytes32 digest = account.messageHash(HASH);
        bytes memory proof = _auth(_single(), _ecdsa(aliceKey, digest));
        vm.startPrank(address(account));
        vm.expectRevert(LeanAccount4337.SignerChanged.selector);
        account.migrate(address(other), _migrationSetup(aliceKeyId, abi.encodeCall(other.addSignerDuringSetup, ())));
        assertEq(account.isValidSignature(HASH, proof), VALID);
        account.migrate(address(destination), "");
        assertEq(account.implementation(), address(destination));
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
