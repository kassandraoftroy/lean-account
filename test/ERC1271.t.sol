// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {IPortableAccount} from "../src/interfaces/IPortableAccount.sol";
import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {IKeyId} from "../src/interfaces/IKeyId.sol";
import {PaymentWallet} from "./utils/PaymentWallet.sol";
import {ModeledFrameHelper} from "./frame/FrameModel.sol";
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

    function _single() private view returns (IPortableAccount.Signer memory initial) {
        initial = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
    }

    function test_messageBindsAccountChainAndHashButAllowsAnyCaller() public {
        LeanAccount account = _create(_single());
        LeanAccount vault = _create(_single());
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
        bytes memory proof = _ecdsa(aliceKey, digest);
        assertEq(account.isValidSignature(HASH, proof), VALID);
        vm.prank(recipient);
        assertEq(account.isValidSignature(HASH, proof), VALID);
        assertEq(account.isValidSignature(bytes32(0), proof), INVALID);
        assertEq(account.isValidSignature(HASH, _ecdsa(aliceKey, HASH)), INVALID);
        assertEq(vault.isValidSignature(HASH, proof), INVALID);
        vm.chainId(block.chainid + 1);
        assertEq(account.isValidSignature(HASH, proof), INVALID);
    }

    function test_emptyPolicyMalformedProofsAndMissingAuthenticatorReturnFailure() public {
        assertEq(implementation.isValidSignature(HASH, ""), INVALID);
        assertEq(implementation.isValidSignature(HASH, hex"01"), INVALID);
        LeanAccount account = _create(_single());
        assertEq(account.isValidSignature(HASH, ""), INVALID);
        assertEq(account.isValidSignature(HASH, hex"004100"), INVALID);

        IPortableAccount.Signer memory initial = _single();
        initial.authenticator = IAuthenticator(address(new RegistrationOnly()));
        LeanAccount registrationOnly = _create(initial);
        bytes memory proof = _ecdsa(aliceKey, registrationOnly.messageHash(HASH));
        assertEq(registrationOnly.isValidSignature(HASH, proof), INVALID);
        assertEq(registrationOnly.isValidSignature(HASH, hex"01"), INVALID);
    }

    function test_claimModeOutsideFramesReturnsFailure() public {
        LeanAccount account = _create(_single());
        _restoreAuthenticatorHelper();
        // Run the deployed helper on an EVM where HASCLAIM halts exceptionally.
        bytes4 result = account.isValidSignature{gas: 200_000}(HASH, hex"01");
        assertEq(result, INVALID);
        assertEq(account.isValidSignature(HASH, _ecdsa(aliceKey, account.messageHash(HASH))), VALID);
    }

    function test_samePqSignatureWorksInlineAndAsTransactionLocalClaim() public {
        LeanSphincsSigner.Key memory key = _key("order");
        IPortableAccount.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        LeanAccount account = _create(initial);
        LeanAccount vault = _create(initial);
        bytes32 digest = account.messageHash(HASH);
        bytes memory pq = key.sign(digest, 0);
        vm.expectCall(
            address(initial.authenticator),
            abi.encodeCall(IAuthenticator.authenticate, (digest, bytes.concat(initial.key, pq)))
        );
        assertEq(account.isValidSignature(HASH, pq), VALID);

        _begin(bundler);
        assertEq(account.isValidSignature(HASH, hex"01"), INVALID);
        model.proofFrame40(leanSphincsProof, _publicKey(key), digest, 0, pq);
        // Only the explicit claim mode can use a key without an inline proof.
        assertEq(account.isValidSignature(HASH, ""), INVALID);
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
        assertEq(account.isValidSignature(HASH, pq), VALID);
    }

    function test_messageClaimIsIndependentOfSenderApprovalAndSurvivesMigration() public {
        LeanAccount account = _create(_single());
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
            address(account), APPROVE_EXECUTION_AND_PAYMENT, _missing(address(ecdsaAuthenticator), aliceKeyId)
        );

        // Switch to another implementation without changing the signer.
        _proveEcdsa(aliceKey, 0, _begin(address(account)));
        _proveEcdsa(aliceKey, digest, digest);
        _verify(address(account), APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(account.isValidSignature(HASH, hex"01"), VALID);
        assertTrue(
            _senderFrame(address(account), 0, abi.encodeCall(IPortableAccount.migrate, (address(frameCode), "")))
        );
        assertEq(account.implementation(), address(frameCode));
        assertEq(account.updateNonce(), 1);
        assertEq(account.messageHash(HASH), digest);
        assertEq(account.isValidSignature(HASH, hex"01"), VALID);
    }

    function test_claimModeChecksTheDelegatedAccount() public {
        _delegate(address(implementation));
        LeanAccount account = LeanAccount(payable(alice));
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        _proveEcdsa(aliceKey, 0, _begin(alice));
        vm.prank(alice);
        account.initialize(_single());

        bytes32 digest = account.messageHash(HASH);
        _begin(bundler);
        _proveEcdsa(aliceKey, digest, digest);
        assertEq(account.isValidSignature(HASH, hex"01"), VALID);
    }

    function test_claimModeRequiresExactlyTheEnrolledIdAndRejectsMalformedResults() public {
        IPortableAccount.Signer memory initial = _single();
        LeanAccount account = _create(initial);
        bytes32 digest = account.messageHash(HASH);
        bytes memory query = abi.encodeCall(IAuthenticator.authenticate, (digest, initial.key));
        bytes32 wrongId = bytes32(uint256(uint160(address(recipient))));

        // Even if keyId changes after registration, a claim has to match the ID originally enrolled.
        vm.mockCall(address(ecdsaAuthenticator), abi.encodeCall(IKeyId.keyId, (initial.key)), abi.encode(wrongId));
        vm.mockCall(address(ecdsaAuthenticator), query, abi.encode(aliceKeyId));
        assertEq(account.isValidSignature(HASH, hex"01"), VALID);
        bytes[5] memory invalid = [
            bytes(""),
            abi.encode(bytes32(0)),
            abi.encode(wrongId),
            abi.encodePacked(alice),
            abi.encode(aliceKeyId, aliceKeyId)
        ];
        for (uint256 i; i < invalid.length; ++i) {
            vm.mockCall(address(ecdsaAuthenticator), query, invalid[i]);
            assertEq(account.isValidSignature(HASH, hex"01"), INVALID);
        }
        vm.mockCallRevert(address(ecdsaAuthenticator), query, abi.encode(aliceKeyId));
        assertEq(account.isValidSignature(HASH, hex"01"), INVALID);
        assertEq(account.isValidSignature(HASH, _ecdsa(aliceKey, digest)), VALID);
    }

    function test_messageAndUserOpAreIndependentAndPaymentKeepsMessageValid() public {
        LeanAccount account = _create(_single());
        PackedUserOperation memory op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes memory proof = _ecdsa(aliceKey, account.messageHash(hash));
        op.signature = _pack(_ecdsa(aliceKey, hash));
        assertEq(account.isValidSignature(hash, op.signature), INVALID);
        assertEq(_validate(account, hash, proof), 1);
        assertEq(account.isValidSignature(hash, proof), VALID);
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(account.isValidSignature(hash, proof), VALID);
    }

    function test_restoringSignerRestoresSignatureValidity() public {
        LeanAccount account = _create(_single());
        bytes memory proof = _ecdsa(aliceKey, account.messageHash(HASH));
        assertEq(account.isValidSignature(HASH, proof), VALID);

        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccount.Signer memory next = _signer(ecdsaAuthenticator, abi.encodePacked(bob));
        bytes memory newProof = _ecdsa(bobKey, account.setSignerHash(next));
        vm.prank(address(account));
        account.setSigner4337(next, newProof);
        assertEq(account.isValidSignature(HASH, proof), INVALID);

        next = _single();
        newProof = _ecdsa(aliceKey, account.setSignerHash(next));
        vm.prank(address(account));
        account.setSigner4337(next, newProof);
        assertEq(account.isValidSignature(HASH, proof), VALID);
    }

    function test_messageSurvivesFailedMigrationAndRoundTripBetweenImplementations() public {
        LeanAccount account = _create(_single());
        PaymentWallet other = new PaymentWallet(entryPoint);
        bytes32 digest = account.messageHash(HASH);
        bytes memory proof = _ecdsa(aliceKey, digest);
        vm.startPrank(address(account));
        vm.expectRevert(LeanAccount.SignerChanged.selector);
        account.migrate(address(other), abi.encodeCall(other.clearSignerDuringSetup, ()));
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
