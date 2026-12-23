// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "../../src/interfaces/IAuthenticator.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {LeanAccount} from "../../src/LeanAccount.sol";
import {IPortableAccount} from "../../src/interfaces/IPortableAccount.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {LeanAccountHarness} from "./FrameModel.sol";
import {AcceptsEverything, ThirdScheme} from "./Frames.t.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// A Prague 7702 designation models delegation to the programmable wallet. For a Frames handoff
/// the model records approvals and proposed 7851 redelegations. It omits ECDSA-disabled transaction validation.
contract DelegationTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    /// Alice's EOA.
    LeanAccount account;

    function setUp() public override {
        super.setUp();
        account = LeanAccount(payable(alice));
        vm.deal(alice, 10 ether);
    }

    // ------------------------------------------------------------------ helpers

    function _signerOf(LeanSphincsSigner.Key memory key) internal view returns (IPortableAccount.Signer memory) {
        return _leanSphincsSigner(key.pkSeed, key.pkRoot);
    }

    /// The EOA authorizes the initial PQ key in an ECDSA self-call.
    function _initialize(LeanSphincsSigner.Key memory key) internal {
        IPortableAccount.Signer memory initial = _signerOf(key);
        vm.prank(alice, alice);
        account.initialize4337(initial);
    }

    function _frameEoa(LeanSphincsSigner.Key memory key) internal {
        _delegate(address(frameCode));
        _initialize(key);
    }

    function _approved(LeanSphincsSigner.Key memory key) internal {
        _proved(false, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// A SENDER frame by which the account calls itself.
    function _self(bytes memory data) internal returns (bool ok) {
        return _senderFrame(alice, 0, data);
    }

    // ------------------------------------------------------------------ today: an EOA and user operations

    /// The delegated EOA now accepts UserOperations at the same address.
    function test_anEoaDelegatesAndInstallsAPqSigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccount.Signer memory signer = _signerOf(key);
        _delegate(address(implementation));
        assertEq(address(account.signer().authenticator), address(0));

        vm.expectEmit(alice);
        emit LeanAccount.SignerAdded(leanSphincsAuthenticator, _publicKey(key));
        vm.prank(alice, alice);
        account.initialize4337(signer);
        _assertSigner(account, signer);

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    /// The self-initialization path rejects other callers and cannot run twice.
    function test_initialize_ofAnEoaIsByTheEoaAlone() public {
        _delegate(address(implementation));
        IPortableAccount.Signer memory signer = _signerOf(_key("alice"));
        address[4] memory callers = [address(this), address(factory), address(entryPoint), FRAME_ENTRY_POINT];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanAccount.NotInitializer.selector);
            account.initialize4337(signer);
        }
        assertEq(address(account.signer().authenticator), address(0));

        _initialize(_key("alice"));
        vm.prank(alice, alice);
        vm.expectRevert(LeanAccount.AlreadyInitialized.selector);
        account.initialize4337(signer);
    }

    /// A proxy can only receive its first signer during creation.
    function test_initialize_ofAProxyIsWhenItIsMade() public {
        IPortableAccount.Signer memory signer = _signerOf(_key("alice"));
        LeanAccount proxy = LeanAccount(payable(address(new ERC1967Proxy(address(implementation), ""))));
        vm.expectRevert(LeanAccount.NotInitializer.selector);
        proxy.initialize4337(signer);
        vm.prank(address(factory));
        vm.expectRevert(LeanAccount.NotInitializer.selector);
        proxy.initialize4337(signer);
        assertEq(address(proxy.signer().authenticator), address(0));

        bytes memory init = abi.encodeCall(LeanAccount.initialize4337, (signer));
        proxy = LeanAccount(payable(address(new ERC1967Proxy(address(implementation), init))));
        _assertSigner(proxy, signer);
    }

    /// An EOA has no proxy to upgrade: it changes its code by delegating again.
    function test_anEoaCannotUseUUPS() public {
        _delegate(address(implementation));
        _initialize(_key("alice"));
        vm.prank(alice, alice);
        (bool ok,) = alice.call(abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (address(frameCode), "")));
        assertFalse(ok);
        assertEq(account.implementation(), address(implementation));
    }

    // ------------------------------------------------------------------ Frames delegation and initialization

    /// The EOA key authorizes delegation. The new signer proves the same Frame transaction.
    function _installDelegate(uint256 senderKey, IPortableAccount.Signer memory signer) internal {
        address sender = vm.addr(senderKey);
        assertTrue(model.hasClaim(SECP256K1_VERIFIER, abi.encode(sender), 0));
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(sender);
        model.approve(APPROVE_EXECUTION_AND_PAYMENT);
        vm.signAndAttachDelegation(address(frameCode), senderKey);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccount.initialize, (signer))));
    }

    function test_frameInitializationEmitsSignerAndRunsOnce() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccount.Signer memory signer = _signerOf(key);
        _proved(true, key);
        _delegate(address(frameCode));
        vm.expectEmit(alice);
        emit LeanAccount.SignerAdded(leanSphincsAuthenticator, _publicKey(key));
        vm.prank(alice);
        account.initialize(signer);
        _assertSigner(account, signer);

        _approved(key);
        vm.prank(alice);
        vm.expectRevert(LeanAccount.AlreadyInitialized.selector);
        account.initialize(signer);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    function test_delegatedEoaInitializesAndRotatesUsingFrames() public {
        (address bob, uint256 bobEcdsaKey) = makeAddrAndKey("bob");
        LeanAccount bobAccount = LeanAccount(payable(bob));
        LeanSphincsSigner.Key memory original = _key("bob original");
        LeanSphincsSigner.Key memory replacement = _key("bob replacement");
        IPortableAccount.Signer memory initial = _leanSphincsSigner(original.pkSeed, original.pkRoot);
        IPortableAccount.Signer memory updated = _leanSphincsSigner(replacement.pkSeed, replacement.pkRoot);
        assertEq(bob.code.length, 0);
        vm.deal(bob, 10 ether);

        bytes32 digest = _begin(bob);
        _proveEcdsa(bobEcdsaKey, 0, digest);
        _proveLeanSphincs(original, 0, digest);
        _installDelegate(bobEcdsaKey, initial);

        bytes memory rotate = abi.encodeCall(LeanAccount.setSigner, (updated));
        digest = _begin(bob);
        _proveLeanSphincs(original, 0, digest);
        _verify(bob, APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(bob, 0, rotate), "the new signer must prove possession");
        _assertSigner(bobAccount, initial);

        digest = _begin(bob);
        _proveLeanSphincs(original, 0, digest);
        _proveLeanSphincs(replacement, 0, digest);
        _verify(bob, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(bob, 0, rotate));
        _assertSigner(bobAccount, updated);

        digest = _begin(bob);
        _proveLeanSphincs(original, 0, digest);
        _verifyReverts(
            bob, APPROVE_EXECUTION_AND_PAYMENT, _missing(address(leanSphincsAuthenticator), keccak256(updated.key))
        );

        digest = _begin(bob);
        _proveLeanSphincs(replacement, 0, digest);
        _verify(bob, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    function test_delegatedEoaInitializesUsingFramesAndSpendsThroughBothTransports() public {
        (address carter, uint256 carterEcdsaKey) = makeAddrAndKey("carter");
        LeanAccount carterAccount = LeanAccount(payable(carter));
        LeanSphincsSigner.Key memory key = _key("carter");
        IPortableAccount.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        assertEq(carter.code.length, 0);
        vm.deal(carter, 10 ether);

        bytes32 digest = _begin(carter);
        _proveEcdsa(carterEcdsaKey, 0, digest);
        _proveLeanSphincs(key, 0, digest);
        _installDelegate(carterEcdsaKey, initial);
        _assertSigner(carterAccount, initial);

        PackedUserOperation memory op = _pay(carterAccount, 1 ether);
        assertEq(op.sender, carter);
        assertEq(op.initCode.length, 0);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        _proveLeanSphincs(key, 0, _begin(carter));
        _verify(carter, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 2 ether);
        _assertSigner(carterAccount, initial);
    }

    /// A third authenticator checks its own PROOF claim and returns the registered key ID.
    function test_anAccountWithASignerOfAThirdScheme() public {
        address proofVerifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(model, proofVerifier);
        bytes32 thirdKey = keccak256("a key");
        IPortableAccount.Signer memory signer = _signer(third, abi.encodePacked(thirdKey));
        _delegate(address(frameCode));

        // The original EOA proof cannot substitute for the incoming key.
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(address(third), keccak256(abi.encode(thirdKey))));
        account.initialize(signer);

        model.proofFrame(proofVerifier, abi.encode(thirdKey), 0, "");
        vm.prank(alice);
        account.initialize(signer);
        _assertSigner(account, signer);

        sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(address(third), keccak256(abi.encode(thirdKey))));
        model.proofFrame(proofVerifier, abi.encode(thirdKey), 0, "");
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    // ------------------------------------------------------------------ what initialize refuses

    function test_frameInitializationIsByTheAccountAlone() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccount.Signer memory signer = _signerOf(key);
        _proved(true, key);
        _delegate(address(frameCode));
        address[3] memory callers = [address(this), address(entryPoint), FRAME_ENTRY_POINT];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanAccount.NotSelf.selector);
            account.initialize(signer);
        }
        assertEq(address(account.signer().authenticator), address(0));
    }

    /// A key that has not signed the transaction is not made a signer: the account would be lost with it.
    function test_frameInitializationNeedsTheIncomingKeyClaim() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory publicKey = _publicKey(key);
        IPortableAccount.Signer memory signer = _signerOf(key);
        _delegate(address(frameCode));

        // the ECDSA claim alone
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(address(leanSphincsAuthenticator), keccak256(publicKey)));
        account.initialize(signer);

        // the claim of another leanSphincs key
        _proved(true, _key("bob"));
        vm.prank(alice);
        vm.expectRevert(_missing(address(leanSphincsAuthenticator), keccak256(publicKey)));
        account.initialize(signer);

        assertEq(address(account.signer().authenticator), address(0));
    }

    function test_frameInitializationRefusesInvalidSigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _proved(true, key);
        _delegate(address(frameCode));

        IPortableAccount.Signer memory signer = _signer(IAuthenticator(recipient), aliceBytes);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(LeanAccount.NotAnAuthenticator.selector, recipient));
        account.initialize(signer);

        signer = _signer(ecdsaAuthenticator, abi.encodePacked(alice, uint8(0)));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(LeanAccount.InvalidKey.selector, ecdsaAuthenticator, signer.key));
        account.initialize(signer);

        signer = _signer(IAuthenticator(address(counter)), _publicKey(key));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(LeanAccount.InvalidKey.selector, signer.authenticator, signer.key));
        account.initialize(signer);

        ThirdScheme third = new ThirdScheme(model, address(new AcceptsEverything()));
        signer = _signer(third, abi.encode(bytes32(0)));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(LeanAccount.InvalidKey.selector, third, signer.key));
        account.initialize(signer);

        assertEq(address(account.signer().authenticator), address(0));
    }

    function test_theAccountReceives() public {
        _frameEoa(_key("alice"));
        uint256 before = alice.balance;
        (bool ok,) = alice.call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(alice.balance, before + 1 ether);

        (, bytes memory answer) = alice.call(
            abi.encodeWithSignature("onERC721Received(address,address,uint256,bytes)", address(0), address(0), 0, "")
        );
        assertEq(bytes4(answer), bytes4(0x150b7a02));
    }

    // ------------------------------------------------------------------ later: the same EOA and frame transactions

    /// Redelegation to another implementation preserves the active PQ credential.
    function test_theEoaDelegatesAgainAndKeepsItsSigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _delegate(address(implementation));
        _initialize(key);

        _delegate(address(frameCode));
        _assertSigner(account, _signerOf(key));

        _proveEcdsa(aliceKey, 0, _begin(alice));
        _verifyReverts(
            alice,
            APPROVE_EXECUTION_AND_PAYMENT,
            _missing(address(leanSphincsAuthenticator), keccak256(_publicKey(key)))
        );
        _approved(key);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);

        // and it still takes user operations
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 2 ether);
    }

    /// A delegated EOA cannot approve a Frame until initialization.
    function test_anUninitializedEoaCannotVerifyFrames() public {
        _delegate(address(frameCode));
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, LeanAccount.NoSigner.selector);
    }

    // ------------------------------------------------------------------ giving up ECDSA

    /// Request ECDSA retirement under the PQ credential, then hand the account to a different wallet.
    function test_migrateRetainsThePqSignerAcrossDelegations() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _frameEoa(key);
        assertEq(account.implementation(), address(frameCode));

        _approved(key);
        vm.expectEmit(alice);
        emit LeanAccount.Migrated(address(frameCode));
        assertTrue(_self(abi.encodeCall(IPortableAccount.migrate, (address(frameCode), ""))));
        assertEq(model.pendingDelegate(alice), address(frameCode), "SETSELFDELEGATE");
        _assertSigner(account, _signerOf(key));
        assertEq(account.updateNonce(), 1);

        _approved(key);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
        _proveEcdsa(aliceKey, 0, _begin(alice));
        _verifyReverts(
            alice,
            APPROVE_EXECUTION_AND_PAYMENT,
            _missing(address(leanSphincsAuthenticator), keccak256(_publicKey(key)))
        );

        LeanAccountHarness other = new LeanAccountHarness(entryPoint, frameHelper, model);
        _approved(key);
        vm.expectEmit(alice);
        emit LeanAccount.Migrated(address(other));
        assertTrue(_self(abi.encodeCall(IPortableAccount.migrate, (address(other), ""))));
        assertEq(model.pendingDelegate(alice), address(other));

        _delegate(address(other));
        _assertSigner(account, _signerOf(key));
        assertEq(account.updateNonce(), 2);
        _approved(key);
    }

    function test_migrate_refusesWhatWouldLoseTheAccount() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes32 leanSphincsKey = keccak256(_publicKey(key));
        _delegate(address(frameCode));

        // No signer
        _begin(alice);
        vm.prank(alice);
        vm.expectRevert(LeanAccount.NoSigner.selector);
        account.migrate(address(frameCode), "");

        _initialize(key);
        // a transaction the leanSphincs key has not signed: one of the ECDSA key, which `verifyFrame` would not
        // approve, but which that key can still send as an ordinary transaction while it has its authority
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(address(leanSphincsAuthenticator), leanSphincsKey));
        account.migrate(address(frameCode), "");

        _approved(key);
        // someone else
        address[2] memory callers = [address(this), FRAME_ENTRY_POINT];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanAccount.NotSelf.selector);
            account.migrate(address(frameCode), "");
        }
        // no delegate; an address without code; an EOA that is itself delegated
        address[3] memory bad = [address(0), makeAddr("nothing"), makeAddr("delegated")];
        vm.etch(bad[2], abi.encodePacked(hex"ef0100", address(frameCode)));
        for (uint256 i = 0; i < bad.length; i++) {
            vm.prank(alice);
            vm.expectRevert(abi.encodeWithSelector(LeanAccount.InvalidImplementation.selector, bad[i]));
            account.migrate(bad[i], "");
        }
        // the instruction halts and no change is recorded
        model.setRefuseDelegation(true);
        vm.prank(alice);
        vm.expectRevert(LeanAccount.FrameInstructionFailed.selector);
        account.migrate(address(frameCode), "");
        model.setRefuseDelegation(false);

        assertEq(model.pendingDelegate(alice), address(0));
    }

    /// On an EVM without Frames, self-initialization succeeds and retirement fails.
    function test_anOrdinaryTransactionCannotDisableEcdsa() public {
        _restoreAuthenticatorHelper();
        LeanSphincsSigner.Key memory key = _key("alice");
        _delegate(address(implementation));
        _initialize(key);
        bytes memory missing = _missing(address(leanSphincsAuthenticator), keccak256(_publicKey(key)));

        vm.prank(alice, alice);
        vm.expectRevert(missing);
        account.migrate{gas: 500_000}(address(implementation), "");
        _assertSigner(account, _signerOf(key));

        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(missing);
        account.verifyFrame{gas: 500_000}();
    }

    /// An implementation cannot be initialized directly.
    function test_theCodeItselfIsNotAnAccount() public {
        IPortableAccount.Signer memory signer = _signerOf(_key("alice"));
        vm.expectRevert(LeanAccount.AlreadyInitialized.selector);
        frameCode.initialize4337(signer);
        vm.prank(address(frameCode));
        vm.expectRevert(LeanAccount.AlreadyInitialized.selector);
        frameCode.initialize(signer);
        _begin(address(frameCode));
        _verifyReverts(address(frameCode), APPROVE_EXECUTION_AND_PAYMENT, LeanAccount.NoSigner.selector);
    }
}
