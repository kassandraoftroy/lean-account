// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Account as OZAccount} from "@openzeppelin/contracts/account/Account.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {IERC1967} from "@openzeppelin/contracts/interfaces/IERC1967.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";

import {IAuthenticator} from "../src/interfaces/IAuthenticator.sol";
import {IKeyId} from "../src/interfaces/IKeyId.sol";
import {IKeystore} from "../src/interfaces/IKeystore.sol";
import {Keystore} from "../src/Keystore.sol";
import {LeanAccount4337} from "../src/LeanAccount4337.sol";
import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IPortableAccountClassic} from "../src/interfaces/IPortableAccountClassic.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {PaymentWallet} from "./utils/PaymentWallet.sol";
import {Counter, Setup} from "./utils/Setup.sol";

/// Implements EIP-8571 but lacks the enrollment extension this account needs.
contract UnregistrableAuthenticator is IAuthenticator {
    function authenticate(bytes32, bytes calldata) external pure returns (bytes32) {
        revert("no message claim");
    }

    function authenticateTransaction(bytes calldata) external pure returns (bytes32) {
        revert("no transaction claim");
    }
}

/// LeanAccount4337 under the EntryPoint v0.9. The user operations are signed in the test: ECDSA by
/// the cheatcode, leanSphincs by test/utils/LeanSphincsSigner.sol.
contract LeanAccount4337Test is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    /// ERC-1967: where a proxy keeps the address of its implementation.
    bytes32 constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    function _pqSigner(LeanSphincsSigner.Key memory key) private view returns (IPortableAccountCore.Signer memory) {
        return _leanSphincsSigner(key.pkSeed, key.pkRoot);
    }

    function _refused(IPortableAccountCore.Signer memory signer, bytes memory err) internal {
        vm.expectRevert(err);
        implementation.checkSigner(signer);
    }

    function test_checkSignerRejectsInvalidEnrollment() public {
        bytes memory good = abi.encodePacked(bytes20(keccak256("seed")), bytes20(keccak256("root")));
        IPortableAccountCore.Signer memory empty;
        _refused(empty, abi.encodeWithSelector(LeanAccount4337.NotAnAuthenticator.selector, address(0)));

        IAuthenticator nothing = IAuthenticator(makeAddr("no verifier"));
        _refused(_signer(nothing, good), abi.encodeWithSelector(LeanAccount4337.NotAnAuthenticator.selector, nothing));

        bytes[4] memory bad = [
            abi.encodePacked(bytes20(keccak256("seed")), bytes19(keccak256("root"))),
            abi.encodePacked(good, hex"00"),
            abi.encodePacked(bytes20(keccak256("seed")), bytes20(0)),
            bytes("")
        ];
        for (uint256 i = 0; i < bad.length; i++) {
            _refused(
                _signer(leanSphincsAuthenticator, bad[i]),
                abi.encodeWithSelector(LeanAccount4337.InvalidKey.selector, leanSphincsAuthenticator, bad[i])
            );
        }

        bytes[4] memory badOwner =
            [abi.encodePacked(address(0)), abi.encode(alice), abi.encodePacked(bytes19(bytes20(alice))), good];
        for (uint256 i = 0; i < badOwner.length; i++) {
            _refused(
                _signer(ecdsaAuthenticator, badOwner[i]),
                abi.encodeWithSelector(LeanAccount4337.InvalidKey.selector, ecdsaAuthenticator, badOwner[i])
            );
        }
    }

    function test_checkSignerRequiresExactlyOneNonzeroKeyId() public {
        IPortableAccountCore.Signer memory initial = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        IPortableAccountCore.Signer memory missing = _signer(new UnregistrableAuthenticator(), initial.key);
        _refused(
            missing, abi.encodeWithSelector(LeanAccount4337.InvalidKey.selector, missing.authenticator, missing.key)
        );

        bytes memory reason =
            abi.encodeWithSelector(LeanAccount4337.InvalidKey.selector, initial.authenticator, initial.key);
        bytes memory query = abi.encodeCall(IKeyId.keyId, (initial.key));
        bytes32 id = bytes32(uint256(uint160(alice)));
        assertEq(implementation.checkSigner(initial), id);
        bytes[4] memory invalid = [bytes(""), abi.encode(bytes32(0)), abi.encodePacked(alice), abi.encode(id, id)];
        for (uint256 i; i < invalid.length; ++i) {
            vm.mockCall(address(ecdsaAuthenticator), query, invalid[i]);
            _refused(initial, reason);
        }
        vm.mockCallRevert(address(ecdsaAuthenticator), query, abi.encode(id));
        _refused(initial, reason);
    }

    function test_initialize_onlyOnceAndNotTheImplementation() public {
        IPortableAccountCore.Signer memory signer = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        IPortableAccountCore.Signer memory mallory =
            _leanSphincsSigner(bytes20(keccak256("m")), bytes20(keccak256("m")));
        LeanAccount4337 account = _create(signer);

        vm.expectRevert(LeanAccount4337.AlreadyInitialized.selector);
        account.initialize4337(mallory);
        vm.prank(address(factory));
        vm.expectRevert(LeanAccount4337.AlreadyInitialized.selector);
        account.initialize4337(mallory);
        _assertSigner(account, signer);

        vm.expectRevert(LeanAccount4337.AlreadyInitialized.selector);
        implementation.initialize4337(mallory);
        _assertNoSigner(address(implementation));

        LeanAccount4337 bare = LeanAccount4337(payable(address(new ERC1967Proxy(address(implementation), ""))));
        vm.expectRevert(LeanAccount4337.NotInitializer.selector);
        bare.initialize4337(mallory);
        vm.prank(address(factory));
        vm.expectRevert(LeanAccount4337.NotInitializer.selector);
        bare.initialize4337(mallory);
    }

    // ------------------------------------------------------------------ LeanAccount4337 through the EntryPoint

    function test_handleOps_erc7821SingleAndMultipleCalls() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);

        PackedUserOperation memory op =
            _op(address(account), "", _singleCall(address(counter), 0, abi.encodeCall(Counter.increment, ())));
        op.signature = _auth(_pqSigner(key), key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        _logGas("handleOps, one call from LeanAccount4337", op);
        assertEq(counter.count(), 1);

        Execution[] memory calls = new Execution[](3);
        calls[0] = Execution(address(counter), 0, abi.encodeCall(Counter.increment, ()));
        calls[1] = Execution(address(counter), 1 wei, abi.encodeCall(Counter.increment, ()));
        calls[2] = Execution(recipient, 2 ether, "");
        op = _op(address(account), "", _batch(calls));
        assertEq(op.nonce, 1);
        op.signature = _auth(_pqSigner(key), key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(counter.count(), 3);
        assertEq(address(counter).balance, 1 wei);
        assertEq(recipient.balance, 2 ether);
        assertEq(entryPoint.getNonce(address(account), 0), 2);
    }

    function test_entryPointNonceKeysAreIndependentOfEachOtherAndOfAccountUpdates() public {
        IPortableAccountCore.Signer memory initial = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        LeanAccount4337 account = _create(initial);
        (bool hasNonceGetter,) = address(account).staticcall(abi.encodeCall(BaseAccount.getNonce, ()));
        assertFalse(hasNonceGetter);

        uint192 nonceKey = 42;
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.nonce = entryPoint.getNonce(address(account), nonceKey);
        op.signature = _auth(initial, _ecdsa(aliceKey, entryPoint.getUserOpHash(op)));
        _handle(op);

        assertEq(recipient.balance, 1 ether);
        assertEq(entryPoint.getNonce(address(account), nonceKey), op.nonce + 1);
        assertEq(entryPoint.getNonce(address(account), 0), 0);
        assertEq(account.updateNonce(), 0);
    }

    function test_erc7821OnlySupportsAtomicBatchesWithoutOpData() public {
        bytes32 withOpData = hex"01000000000078210001";
        assertTrue(implementation.supportsExecutionMode(BATCH_MODE));
        assertFalse(implementation.supportsExecutionMode(withOpData));
        assertFalse(implementation.supportsExecutionMode(hex"01000000000078210002"));
        assertFalse(implementation.supportsExecutionMode(bytes32(0)));
        assertTrue(implementation.supportsExecution4337(address(entryPoint), IERC7821.execute.selector));
        assertFalse(implementation.supportsExecution4337(alice, IERC7821.execute.selector));

        vm.prank(address(entryPoint));
        vm.expectRevert(ERC7821.UnsupportedExecutionMode.selector);
        implementation.execute(withOpData, abi.encode(new Execution[](0), hex"1234"));
    }

    function test_legacyExecutionSelectorsRemoved() public {
        bytes[2] memory legacy = [
            abi.encodeCall(BaseAccount.execute, (recipient, 0, "")),
            abi.encodeCall(BaseAccount.executeBatch, (new BaseAccount.Call[](0)))
        ];
        for (uint256 i; i < legacy.length; ++i) {
            assertFalse(implementation.supportsExecution4337(address(entryPoint), bytes4(legacy[i])));
            vm.prank(address(entryPoint));
            (bool ok,) = address(implementation).call(legacy[i]);
            assertFalse(ok);
        }
    }

    function test_erc7821BubblesFailureAndRollsBackEarlierCalls() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(recipient, 1 ether, "");
        IPortableAccountCore.Signer memory empty;
        calls[1] = Execution(
            address(0), 0, abi.encodeCall(account.setSigner4337, (keccak256(_publicKey(key)), empty, hex"01"))
        );
        vm.prank(address(entryPoint));
        vm.expectRevert(abi.encodeWithSelector(LeanAccount4337.NotAnAuthenticator.selector, address(0)));
        account.execute(BATCH_MODE, abi.encode(calls));
        assertEq(recipient.balance, 0);
    }

    function test_handleOps_requiresKeystoreAuthFromTheCurrentKey() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        PackedUserOperation memory op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes memory pq = key.sign(hash, 0);
        IPortableAccountCore.Signer memory signer = _pqSigner(key);
        bytes[7] memory refused = [
            pq,
            bytes(hex"00"),
            _auth(_signer(ecdsaAuthenticator, abi.encodePacked(alice)), _ecdsa(aliceKey, hash)),
            _auth(signer, _key("mallory").sign(hash, 0)),
            bytes.concat(hex"00", _auth(signer, pq)),
            bytes.concat(_auth(signer, pq), pq),
            bytes.concat(hex"00", pq)
        ];
        for (uint256 i = 0; i < refused.length; i++) {
            op.signature = refused[i];
            _expectFailedOp("AA24 signature error");
            _handle(op);
        }
        assertEq(recipient.balance, 0);

        op.signature = _auth(signer, pq);
        assertEq(op.signature.length, 20 + signer.key.length + LEAN_SPHINCS_SIGNATURE);
        _handle(op);
        _logGas("handleOps, one payment from LeanAccount4337", op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_validateUserOp_dummyProofRunsTheVerifier() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        PackedUserOperation memory op = _pay(account, 1 ether);
        bytes memory pq = _dummyLeanSphincsSignature();
        op.signature = _auth(_pqSigner(key), pq);
        bytes32 hash = entryPoint.getUserOpHash(op);
        vm.expectCall(
            address(leanSphincs),
            abi.encodeCall(leanSphincs.verify, (_publicKey(key), abi.encodePacked(hash, bytes8(0)), pq)),
            1
        );
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, hash, 0), SIG_VALIDATION_FAILED);
    }

    function test_validateUserOpRequiresExactlyTheRegisteredKeyId() public {
        IPortableAccountCore.Signer memory initial = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        LeanAccount4337 account = _create(initial);
        bytes32 hash = keccak256("an operation");
        bytes memory proof = _ecdsa(aliceKey, hash);
        bytes memory signature = _auth(initial, proof);
        bytes memory query = abi.encodeCall(IAuthenticator.authenticate, (hash, bytes.concat(initial.key, proof)));
        // Validation compares to the enrolled ID, even if the registration method changes.
        vm.mockCall(address(ecdsaAuthenticator), abi.encodeCall(IKeyId.keyId, (initial.key)), abi.encode(recipient));
        vm.expectCall(address(ecdsaAuthenticator), query);
        assertEq(_validate(account, hash, signature), SIG_VALIDATION_SUCCESS);

        bytes32 id = bytes32(uint256(uint160(alice)));
        bytes[5] memory invalid =
            [bytes(""), abi.encode(bytes32(0)), abi.encode(recipient), abi.encodePacked(alice), abi.encode(id, id)];
        for (uint256 i; i < invalid.length; ++i) {
            vm.mockCall(address(ecdsaAuthenticator), query, invalid[i]);
            assertEq(_validate(account, hash, signature), SIG_VALIDATION_FAILED);
        }
        vm.mockCallRevert(address(ecdsaAuthenticator), query, abi.encode(id));
        assertEq(_validate(account, hash, signature), SIG_VALIDATION_FAILED);
    }

    function test_userOpsWithoutClaimsRequireInlineProofs() public {
        IPortableAccountCore.Signer memory owner = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        IPortableAccountCore.Signer memory pq = _pqSigner(_key("alice"));
        bytes32 hash = keccak256("an operation");
        LeanAccount4337 account = _create(owner);
        assertEq(_validate(account, hash, _auth(owner, "")), SIG_VALIDATION_FAILED);
        assertEq(_validate(account, hash, hex"00"), SIG_VALIDATION_FAILED);
        assertEq(_validate(_create(pq), hash, _auth(pq, "")), SIG_VALIDATION_FAILED);
    }

    function test_handleOps_refusesAChangedOperation() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _auth(_pqSigner(key), key.sign(entryPoint.getUserOpHash(op), 0));
        op.callData = _singleCall(recipient, 2 ether, "");
        _expectFailedOp("AA24 signature error");
        _handle(op);
    }

    function test_handleOps_refusesAReplay() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _auth(_pqSigner(key), key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        _expectFailedOp("AA25 invalid account nonce");
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    /// Signatures are of one account on one EntryPoint: the same operation has another hash under another.
    function test_handleOps_refusesSignaturesMadeForAnotherEntryPoint() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        EntryPoint other = new EntryPoint();
        PackedUserOperation memory op = _pay(account, 1 ether);
        assertNotEq(other.getUserOpHash(op), entryPoint.getUserOpHash(op));
        op.signature = _auth(_pqSigner(key), key.sign(other.getUserOpHash(op), 0));
        _expectFailedOp("AA24 signature error");
        _handle(op);
    }

    // ------------------------------------------------------------------ changing the signer

    function test_rotateEcdsaToLeanSphincs() public {
        IPortableAccountCore.Signer memory initial = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        LeanAccount4337 account = _create(initial);
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer memory next = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        bytes memory proof = key.sign(account.setSignerHash(next), 0);
        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(account.setSigner4337, (bytes32(uint256(uint160(alice))), next, proof)));
        op.signature = _auth(initial, _ecdsa(aliceKey, entryPoint.getUserOpHash(op)));
        assertLe(abi.encode(op).length, 8192);
        _handle(op);
        _assertSigner(account, next);

        op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = _auth(initial, _ecdsa(aliceKey, hash));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _auth(_pqSigner(key), key.sign(hash, 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_setSigner4337_rotatesTheLeanSphincsKey() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanSphincsSigner.Key memory next = _key("alice, second key");
        LeanAccount4337 account = _aliceAccount(key);
        IPortableAccountCore.Signer memory signer = _leanSphincsSigner(next.pkSeed, next.pkRoot);
        bytes memory proof = next.sign(account.setSignerHash(signer), 0);
        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(account.setSigner4337, (keccak256(_publicKey(key)), signer, proof)));
        op.signature = _auth(_pqSigner(key), key.sign(entryPoint.getUserOpHash(op), 0));
        // Direct EntryPoint submission works even above the ERC-7562 mempool size limit.
        assertGt(abi.encode(op).length, 8192);
        _handle(op);
        _assertSigner(account, signer);

        op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = _auth(_pqSigner(key), key.sign(hash, 0));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _auth(signer, next.sign(hash, 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_onlyTheAccountChangesItsSigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        IPortableAccountCore.Signer memory next = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        bytes memory proof = _ecdsa(aliceKey, account.setSignerHash(next));
        address[3] memory callers = [address(this), address(factory), alice];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanAccount4337.NotSelf.selector);
            account.setSigner4337(keccak256(_publicKey(key)), next, proof);
        }
        _assertSigner(account, _leanSphincsSigner(key.pkSeed, key.pkRoot));
    }

    function test_setSigner4337_requiresProofFromTheProposedKey() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        LeanAccount4337 other = _aliceAccount(_key("another account"));
        (address guardian, uint256 guardianKey) = makeAddrAndKey("guardian");
        IPortableAccountCore.Signer memory next = _signer(ecdsaAuthenticator, abi.encodePacked(guardian));
        bytes32 digest = account.setSignerHash(next);
        bytes memory wrongKey = _ecdsa(aliceKey, digest);
        bytes memory wrongAccount = _ecdsa(guardianKey, other.setSignerHash(next));
        vm.startPrank(address(account));
        vm.expectRevert(LeanAccount4337.InvalidProof.selector);
        account.setSigner4337(keccak256(_publicKey(key)), next, "");
        vm.expectRevert(LeanAccount4337.InvalidProof.selector);
        account.setSigner4337(keccak256(_publicKey(key)), next, wrongKey);
        vm.expectRevert(LeanAccount4337.InvalidProof.selector);
        account.setSigner4337(keccak256(_publicKey(key)), next, wrongAccount);
        vm.stopPrank();
        _assertSigner(account, _leanSphincsSigner(key.pkSeed, key.pkRoot));

        vm.prank(address(account));
        account.setSigner4337(keccak256(_publicKey(key)), next, _ecdsa(guardianKey, digest));
        _assertSigner(account, next);
    }

    function test_setSigner4337_refusesAnEmptySigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        IPortableAccountCore.Signer memory empty;
        vm.prank(address(account));
        vm.expectRevert(abi.encodeWithSelector(LeanAccount4337.NotAnAuthenticator.selector, address(0)));
        account.setSigner4337(keccak256(_publicKey(key)), empty, hex"01");
        _assertSigner(account, _leanSphincsSigner(key.pkSeed, key.pkRoot));
    }

    function test_setSignerHash_matchesWalletTypedData() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer memory signer = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        LeanAccount4337 account = _create(signer);
        string memory typedData = string.concat(
            '{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Signer":[{"name":"authenticator","type":"address"},{"name":"key","type":"bytes"}],',
            '"SetSigner":[{"name":"signer","type":"Signer"}]},"primaryType":"SetSigner",',
            '"domain":{"name":"LeanAccount","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(address(account)),
            '"},"message":{"signer":{"authenticator":"',
            vm.toString(address(signer.authenticator)),
            '","key":"',
            vm.toString(signer.key),
            '"}}}'
        );
        assertEq(account.setSignerHash(signer), vm.eip712HashTypedData(typedData));
    }

    function test_setSignerHash_bindsTheAccountChainAuthenticatorAndKey() public {
        LeanAccount4337 account = _aliceAccount(_key("alice"));
        LeanAccount4337 other = _aliceAccount(_key("another account"));
        IPortableAccountCore.Signer memory signer = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        bytes32 digest = account.setSignerHash(signer);
        assertNotEq(digest, other.setSignerHash(signer), "another account");
        assertNotEq(
            digest, account.setSignerHash(_signer(ecdsaAuthenticator, abi.encodePacked(recipient))), "another key"
        );
        assertNotEq(
            digest, account.setSignerHash(_signer(leanSphincsAuthenticator, signer.key)), "another authenticator"
        );
        vm.chainId(block.chainid + 1);
        assertNotEq(digest, account.setSignerHash(signer), "another chain");
    }

    // ------------------------------------------------------------------ the code of an account

    /// The proxy retains its signing key when it moves to an implementation with a different EntryPoint.
    function test_upgrade() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        IPortableAccountCore.Signer memory signer = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        // other code: LeanAccount4337 again, of another EntryPoint
        EntryPoint otherEntryPoint = new EntryPoint();
        LeanAccount4337 other = new LeanAccount4337(otherEntryPoint, keystore);

        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(IPortableAccountClassic.migrate, (address(other), "")));
        op.signature = _auth(_pqSigner(key), key.sign(entryPoint.getUserOpHash(op), 0));
        vm.expectEmit(address(account));
        emit IERC1967.Upgraded(address(other));
        _handle(op);

        assertEq(address(uint160(uint256(vm.load(address(account), IMPLEMENTATION_SLOT)))), address(other));
        assertEq(address(account.entryPoint()), address(otherEntryPoint), "the new code runs");
        _assertSigner(account, signer);
        // and it validates for the same signer
        bytes32 userOpHash = keccak256("an operation");
        PackedUserOperation memory next;
        next.sender = address(account);
        next.signature = _auth(_pqSigner(key), key.sign(userOpHash, 0));
        vm.prank(address(otherEntryPoint));
        assertEq(account.validateUserOp(next, userOpHash, 0), SIG_VALIDATION_SUCCESS);
    }

    /// Only an authorized call can migrate to a compatible implementation.
    function test_upgrade_refusesOthersAndWhatIsNotAnImplementation() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        LeanAccount4337 other = new LeanAccount4337(entryPoint, keystore);

        address[3] memory callers = [address(this), address(factory), alice];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanAccount4337.NotSelf.selector);
            account.migrate(address(other), "");
        }

        vm.startPrank(address(account));
        // a contract that is not an implementation; an address without code
        vm.expectRevert(abi.encodeWithSelector(LeanAccount4337.InvalidImplementation.selector, address(counter)));
        account.migrate(address(counter), "");
        vm.expectRevert();
        account.migrate(makeAddr("nothing"), "");
        vm.stopPrank();
        assertEq(address(uint160(uint256(vm.load(address(account), IMPLEMENTATION_SLOT)))), address(implementation));

        // the implementation is not a proxy: it has no code to change
        vm.prank(address(implementation));
        vm.expectRevert(LeanAccount4337.NotPortableAccount.selector);
        implementation.migrate(address(other), "");
    }

    function test_deploymentRequiresReferenceKeystoreCode() public {
        vm.expectRevert(LeanAccount4337.InvalidKeystore.selector);
        new LeanAccount4337(entryPoint, IKeystore(address(counter)));
    }

    function test_migrationRequiresTheSameKeystore() public {
        IPortableAccountCore.Signer memory initial = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        LeanAccount4337 account = _create(initial);
        LeanAccount4337 other = new LeanAccount4337(entryPoint, new Keystore());
        vm.prank(address(account));
        vm.expectRevert(abi.encodeWithSelector(LeanAccount4337.InvalidImplementation.selector, address(other)));
        account.migrate(address(other), "");
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);
        _assertSigner(account, initial);
    }

    function test_setupPreservesEveryRowAndRequiresAllIdsInOrder() public {
        LeanAccount4337 account = _create(_signer(ecdsaAuthenticator, abi.encodePacked(alice)));
        PaymentWallet wallet = new PaymentWallet(entryPoint, keystore);
        bytes32 first = bytes32(uint256(1));
        bytes32 second = bytes32(uint256(uint160(alice)));
        vm.prank(address(account));
        keystore.addSigner(first, bytes12(uint96(1)), address(ecdsaAuthenticator));

        bytes memory setup = abi.encodeCall(wallet.pay, (recipient, 1 wei));
        bytes32[] memory ids = new bytes32[](2);
        ids[0] = first;
        bytes[] memory invalid = new bytes[](4);
        invalid[0] = _migrationSetup(first, setup);
        ids[1] = first;
        invalid[1] = abi.encode(ids, setup);
        ids[0] = second;
        invalid[2] = abi.encode(ids, setup);
        ids[0] = first;
        ids[1] = bytes32(uint256(2));
        invalid[3] = abi.encode(ids, setup);
        for (uint256 i; i < invalid.length; ++i) {
            vm.prank(address(entryPoint));
            vm.expectRevert(LeanAccount4337.SignerChanged.selector);
            account.migrate(address(wallet), invalid[i]);
        }

        ids[1] = second;
        bytes memory swap = abi.encodeCall(wallet.replaceAuthenticatorDuringSetup, (first));
        vm.prank(address(account));
        vm.expectRevert(LeanAccount4337.SignerChanged.selector);
        account.migrate(address(wallet), abi.encode(ids, swap));
        (, address current) = keystore.signer(address(account), first);
        assertEq(current, address(ecdsaAuthenticator));
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 0);
        assertEq(recipient.balance, 0);

        vm.prank(address(entryPoint));
        account.migrate(address(wallet), abi.encode(ids, setup));
        assertEq(recipient.balance, 1 wei);
        assertEq(account.implementation(), address(wallet));
        assertEq(account.updateNonce(), 1);
    }

    // ------------------------------------------------------------------ the account alone

    function test_validateUserOp_rejectsAnUninitializedAccount() public {
        LeanAccount4337 bare = LeanAccount4337(payable(address(new ERC1967Proxy(address(implementation), ""))));
        bytes32 hash = keccak256("an operation");
        IPortableAccountCore.Signer memory signer = _signer(ecdsaAuthenticator, abi.encodePacked(alice));
        assertEq(_validate(bare, hash, ""), SIG_VALIDATION_FAILED);
        assertEq(_validate(bare, hash, _auth(signer, _ecdsa(aliceKey, hash))), SIG_VALIDATION_FAILED);
    }

    function test_onlyTheEntryPointValidatesAndExecutes() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        bytes32 userOpHash = keccak256("an operation");
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = _auth(_pqSigner(key), key.sign(userOpHash, 0));
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(recipient, 1 ether, "");

        address[4] memory callers = [address(this), address(account), address(factory), alice];
        for (uint256 i = 0; i < callers.length; i++) {
            bytes memory denied = abi.encodeWithSelector(
                LeanAccount4337.NotFromEntryPoint.selector, callers[i], address(account), address(entryPoint)
            );
            vm.expectRevert(denied);
            vm.prank(callers[i]);
            account.validateUserOp(op, userOpHash, 0);
            vm.expectRevert(abi.encodeWithSelector(OZAccount.AccountUnauthorized.selector, callers[i]));
            vm.prank(callers[i]);
            account.execute(BATCH_MODE, abi.encode(calls));
        }
        assertEq(recipient.balance, 0);

        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, userOpHash, 0), SIG_VALIDATION_SUCCESS);
        vm.prank(address(entryPoint));
        account.execute(BATCH_MODE, abi.encode(calls));
        assertEq(recipient.balance, 1 ether);
    }

    /// Corrupt the authenticator, key or signature, truncate, extend, or sign a different message.
    function test_validateUserOp_failsOnBadSignaturesWithoutReverting() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        bytes32 userOpHash = keccak256("an operation");
        bytes memory signatures = _auth(_pqSigner(key), key.sign(userOpHash, 0));
        uint256 length = signatures.length;
        assertEq(_validate(account, userOpHash, signatures), SIG_VALIDATION_SUCCESS);

        for (uint256 at = 0; at < length; at += 11) {
            assertEq(_validate(account, userOpHash, _flipped(signatures, at, at % 8)), SIG_VALIDATION_FAILED, "a bit");
        }
        for (uint256 bit = 0; bit < 8; bit++) {
            assertEq(_validate(account, userOpHash, _flipped(signatures, 0, bit)), SIG_VALIDATION_FAILED);
        }
        assertEq(
            _validate(account, userOpHash, _flipped(signatures, length - 1, 0)), SIG_VALIDATION_FAILED, "the last bit"
        );

        assertEq(_validate(account, userOpHash, ""), SIG_VALIDATION_FAILED, "nothing");
        assertEq(_validate(account, userOpHash, hex"00"), SIG_VALIDATION_FAILED, "empty proof");
        assertEq(_validate(account, userOpHash, hex"ff"), SIG_VALIDATION_FAILED, "truncated authenticator");
        assertEq(_validate(account, userOpHash, new bytes(length)), SIG_VALIDATION_FAILED, "zeros");
        assertEq(
            _validate(account, userOpHash, bytes.concat(signatures, hex"00")), SIG_VALIDATION_FAILED, "a byte more"
        );
        for (uint256 cut = 1; cut < length; cut += 397) {
            bytes memory shorter = bytes.concat(signatures);
            assembly ("memory-safe") {
                mstore(shorter, sub(mload(shorter), cut))
            }
            assertEq(_validate(account, userOpHash, shorter), SIG_VALIDATION_FAILED, "bytes less");
        }

        assertEq(_validate(account, keccak256("another operation"), signatures), SIG_VALIDATION_FAILED, "another hash");
        assertEq(
            _validate(account, userOpHash, _auth(_pqSigner(key), key.sign(userOpHash, 0x0000000000000001))),
            SIG_VALIDATION_FAILED,
            "a leanSphincs signature of another end of message"
        );
    }

    function testFuzz_validateUserOp_failsOnAnyBytes(
        bytes20 pkSeed,
        bytes20 pkRoot,
        bytes32 userOpHash,
        bytes memory junk
    ) public {
        vm.assume(pkRoot != 0);
        LeanAccount4337 account = _create(_leanSphincsSigner(pkSeed, pkRoot));
        assertEq(_validate(account, userOpHash, junk), SIG_VALIDATION_FAILED);
    }

    /// Exercise the verifier with correctly sized random proofs.
    function testFuzz_validateUserOp_failsOnAnyBytesOfTheRightShape(
        bytes20 pkSeed,
        bytes20 pkRoot,
        bytes32 userOpHash,
        uint256 salt
    ) public {
        vm.assume(pkRoot != 0);
        LeanAccount4337 account = _create(_leanSphincsSigner(pkSeed, pkRoot));
        bytes memory pq;
        for (uint256 i = 0; pq.length < LEAN_SPHINCS_SIGNATURE; i++) {
            pq = bytes.concat(pq, keccak256(abi.encode(salt, i)));
        }
        uint256 length = LEAN_SPHINCS_SIGNATURE;
        assembly ("memory-safe") {
            mstore(pq, length)
        }
        assertEq(_validate(account, userOpHash, _auth(_leanSphincsSigner(pkSeed, pkRoot), pq)), SIG_VALIDATION_FAILED);
    }

    function test_validateUserOp_paysTheEntryPointWhatIsMissing() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        bytes32 userOpHash = keccak256("an operation");
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = _auth(_pqSigner(key), key.sign(userOpHash, 0));

        uint256 before = address(entryPoint).balance;
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, userOpHash, 0.25 ether), SIG_VALIDATION_SUCCESS);
        assertEq(address(entryPoint).balance - before, 0.25 ether);
        assertEq(address(account).balance, 9.75 ether);
    }

    /// Plain signature validation with no update or application only reads the signer.
    function test_plainValidationReadsTheSignerAndWritesNothing() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        bytes32 userOpHash = keccak256("an operation");
        bytes memory signatures = _auth(_pqSigner(key), key.sign(userOpHash, 0));

        vm.record();
        assertEq(_validate(account, userOpHash, signatures), SIG_VALIDATION_SUCCESS);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(account));
        assertEq(reads.length, 1, "only the proxy implementation");
        assertEq(reads[0], IMPLEMENTATION_SLOT);
        assertEq(writes.length, 0, "account writes");

        // EIP-8571 keys the outer mapping by id and the inner mapping by account.
        bytes32 id = keccak256(_publicKey(key));
        bytes32 row = keccak256(abi.encode(address(account), keccak256(abi.encode(id, uint256(2)))));
        (reads, writes) = vm.accesses(address(keystore));
        // Both packed fields may be read independently, always from the same slot.
        assertGt(reads.length, 0);
        for (uint256 i; i < reads.length; ++i) {
            assertEq(reads[i], row, "only the signing row, never the counts");
        }
        assertEq(writes.length, 0, "keystore writes");
        address[5] memory others = [
            address(implementation),
            address(ecdsaAuthenticator),
            address(leanSphincsAuthenticator),
            address(leanSphincs),
            address(factory)
        ];
        for (uint256 i = 0; i < others.length; i++) {
            (reads, writes) = vm.accesses(others[i]);
            assertEq(reads.length + writes.length, 0, "storage of another contract");
        }
    }

    function test_receivesEtherAndTokens() public {
        LeanAccount4337 account = _aliceAccount(_key("alice"));
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(account).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(account).balance, 11 ether);

        assertTrue(account.supportsInterface(type(IERC165).interfaceId));
        assertTrue(account.supportsInterface(type(IERC721Receiver).interfaceId));
        assertTrue(account.supportsInterface(type(IERC1155Receiver).interfaceId));
        assertFalse(account.supportsInterface(0xffffffff));
        assertEq(account.onERC721Received(address(0), address(0), 0, ""), IERC721Receiver.onERC721Received.selector);
        assertEq(
            account.onERC1155Received(address(0), address(0), 0, 0, ""), IERC1155Receiver.onERC1155Received.selector
        );
    }

    /// The account can move its deposit at the EntryPoint like anything else it owns: by a user operation.
    function test_handleOps_withdrawsItsDeposit() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount4337 account = _aliceAccount(key);
        entryPoint.depositTo{value: 3 ether}(address(account));

        PackedUserOperation memory op = _op(
            address(account),
            "",
            _singleCall(address(entryPoint), 0, abi.encodeCall(entryPoint.withdrawTo, (recipient, 1 ether)))
        );
        op.signature = _auth(_pqSigner(key), key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(address(account).balance, 10 ether, "the fees came from the deposit");
        assertLt(entryPoint.balanceOf(address(account)), 2 ether);
    }

    // ------------------------------------------------------------------ the reference signer

    function _referenceVector(string memory json, uint256 index)
        private
        pure
        returns (bytes20 pkSeed, bytes20 pkRoot, bytes32 hash, bytes memory signature)
    {
        string memory at = string.concat(".vectors[", vm.toString(index), "].");
        pkSeed = bytes20(vm.parseJsonBytes(json, string.concat(at, "pkSeed")));
        pkRoot = bytes20(vm.parseJsonBytes(json, string.concat(at, "pkRoot")));
        hash = vm.parseJsonBytes32(json, string.concat(at, "userOpHash"));
        signature = vm.parseJsonBytes(json, string.concat(at, "signature"));
    }

    function test_validateUserOp_dummyProofTracksValidGasForReferenceVector() public {
        (bytes20 pkSeed, bytes20 pkRoot, bytes32 hash, bytes memory pq) = _referenceVector(vm.readFile(KAT), 0);
        IPortableAccountCore.Signer memory initial = _leanSphincsSigner(pkSeed, pkRoot);
        LeanAccount4337 account = _create(initial);
        bytes memory dummy = _auth(initial, _dummyLeanSphincsSignature());

        // Warm the verifier outside --isolate before measuring the two calls.
        assertEq(_validate(account, hash, dummy), SIG_VALIDATION_FAILED);
        assertEq(_validate(account, hash, dummy), SIG_VALIDATION_FAILED);
        uint256 dummyGas = vm.lastCallGas().gasTotalUsed;
        assertEq(_validate(account, hash, _auth(initial, pq)), SIG_VALIDATION_SUCCESS);
        uint256 validGas = vm.lastCallGas().gasTotalUsed;

        emit log_named_uint("validateUserOp, dummy proof", dummyGas);
        emit log_named_uint("validateUserOp, valid proof", validGas);
        // Both paths run the verifier. Only a nonzero result triggers the Keystore row lookup.
        // Allow one cold SLOAD in addition to the 1% verifier tolerance.
        assertApproxEqAbs(dummyGas, validGas, 2_100 + validGas / 100);
    }

    /// Check the upstream reference signatures over userOpHash || 0x0000000000000000.
    function test_kat_theAccountAcceptsTheReferenceSigner() public {
        string memory json = vm.readFile(KAT);
        assertEq(vm.parseJsonBytes(json, ".messageSuffix"), hex"0000000000000000");
        uint256 count;
        for (; vm.keyExistsJson(json, string.concat(".vectors[", vm.toString(count), "]")); count++) {
            (bytes20 pkSeed, bytes20 pkRoot, bytes32 userOpHash, bytes memory signature) = _referenceVector(json, count);
            assertEq(signature.length, LEAN_SPHINCS_SIGNATURE);

            IPortableAccountCore.Signer memory initial = _leanSphincsSigner(pkSeed, pkRoot);
            LeanAccount4337 account = _create(initial);
            assertEq(
                _validate(account, userOpHash, _auth(initial, signature)),
                SIG_VALIDATION_SUCCESS,
                "the reference signer"
            );
            emit log_named_uint("validateUserOp, leanSphincs alone: gas of the call", vm.lastCallGas().gasTotalUsed);
            assertEq(
                _validate(account, userOpHash, _auth(initial, _flipped(signature, 1000 * (count + 1), 0))),
                SIG_VALIDATION_FAILED
            );
            assertEq(
                _validate(account, bytes32(uint256(userOpHash) ^ (1 << 255)), _auth(initial, signature)),
                SIG_VALIDATION_FAILED
            );
        }
        assertEq(count, 3, "vectors");
    }
}
