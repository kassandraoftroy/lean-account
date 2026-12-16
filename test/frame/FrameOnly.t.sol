// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {IVerifier} from "../../src/interfaces/IVerifier.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {IPortableAccountCore, SIGNER_STORAGE} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {LeanAccountHarness} from "./FrameModel.sol";
import {AcceptsEverything, ThirdScheme} from "./Frames.t.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// Test Frames-only accounts and same-address handoff to the ERC-4337 extension. Prague's 7702
/// designation stands in for the ECDSA-disabled delegation that a Frames client would install.
contract FrameOnlyTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    LeanAccountHarness onlyCode;
    LeanAccount account;

    function setUp() public override {
        super.setUp();
        onlyCode = new LeanAccountHarness(new IPortableAccountCore.Signer[](0), frameHelper, model);
        account = LeanAccount(payable(alice));
        vm.deal(alice, 10 ether);
    }

    // ------------------------------------------------------------------ helpers

    /// Model default-code approval and delegation, then run the real initializer as the sender.
    function _installDelegate(uint256 senderKey, address delegate, IPortableAccountCore.Signer[] memory signers)
        internal
    {
        address sender = vm.addr(senderKey);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(sender);
        model.approve(APPROVE_EXECUTION_AND_PAYMENT);
        vm.signAndAttachDelegation(delegate, senderKey);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccountBase.initialize, (signers, _each(signers)))));
    }

    /// The transaction by which an EOA becomes this account: both claims, the approval of the default code, the
    /// set-delegate operation, then `initialize` in a SENDER frame with the members of its signer.
    function _migrate(LeanSphincsSigner.Key memory key)
        internal
        returns (IPortableAccountCore.Signer[] memory signers)
    {
        signers = _hybridSigners(alice, key);
        _proved(true, key);
        _installDelegate(aliceKey, address(onlyCode), signers);
    }

    // ------------------------------------------------------------------ an EOA becomes the account

    function test_anEoaBecomesTheAccountInOneTransaction() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _migrate(key);
        _assertSigners(account, signers);

        // a transaction afterwards: both claims, the VERIFY frame, a payment
        _proved(true, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    function test_initialize_emitsTheSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _hybridSigners(alice, key);
        _proved(true, key);
        _delegate(address(onlyCode));
        vm.expectEmit(alice);
        emit IPortableAccountCore.SignerAdded(signers[0].id, address(allOf), 0);
        vm.prank(alice);
        account.initialize(signers, _each(signers));
    }

    /// An account without ECDSA from the start: one leanSphincs signer.
    function test_anAccountOfOneLeanSphincsSigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        _proved(true, key);
        _installDelegate(aliceKey, address(onlyCode), signers);

        _proved(false, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    function test_bobBootstrapsAndRotatesUsingFrames() public {
        (address bob, uint256 bobEcdsaKey) = makeAddrAndKey("bob");
        LeanAccount bobAccount = LeanAccount(payable(bob));
        LeanSphincsSigner.Key memory original = _key("bob original");
        LeanSphincsSigner.Key memory replacement = _key("bob replacement");
        IPortableAccountCore.Signer[] memory initial = _leanSphincsSigners(original.pkSeed, original.pkRoot);
        IPortableAccountCore.Signer[] memory updated = _leanSphincsSigners(replacement.pkSeed, replacement.pkRoot);
        assertEq(bob.code.length, 0);
        vm.deal(bob, 10 ether);

        bytes32 digest = _begin(bob);
        _proveEcdsa(bobEcdsaKey, 0, digest);
        _proveLeanSphincs(original, 0, digest);
        _installDelegate(bobEcdsaKey, address(onlyCode), initial);

        bytes memory rotate = abi.encodeCall(LeanAccountBase.setSigners, (updated, _each(updated)));
        digest = _begin(bob);
        _proveLeanSphincs(original, 0, digest);
        _verify(bob, APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(bob, 0, rotate), "the new signer must prove possession");
        _assertSigners(bobAccount, initial);

        digest = _begin(bob);
        _proveLeanSphincs(original, 0, digest);
        _proveLeanSphincs(replacement, 0, digest);
        _verify(bob, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(bob, 0, rotate));
        _assertSigners(bobAccount, updated);

        digest = _begin(bob);
        _proveLeanSphincs(original, 0, digest);
        _verifyReverts(bob, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, leanSphincsProof, updated[0].id));

        digest = _begin(bob);
        _proveLeanSphincs(replacement, 0, digest);
        _verify(bob, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    function test_danDeploysAStandaloneFramesAccountAndSpends() public {
        LeanSphincsSigner.Key memory key = _key("dan");
        IPortableAccountCore.Signer[] memory initial = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes32 salt = keccak256("dan");
        bytes32 initCodeHash =
            keccak256(abi.encodePacked(type(LeanAccountHarness).creationCode, abi.encode(initial, frameHelper, model)));
        address dan = vm.computeCreate2Address(salt, initCodeHash, address(this));
        assertEq(dan.code.length, 0);
        vm.deal(dan, 10 ether);

        _proveLeanSphincs(key, 0, _begin(dan));
        // Model the DEFAULT deploy frame with a CREATE2 by this test contract acting as the deployer.
        LeanAccount danAccount = new LeanAccountHarness{salt: salt}(initial, frameHelper, model);
        assertEq(address(danAccount), dan);
        _assertSigners(danAccount, initial);
        _verify(dan, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(dan.balance, 9 ether);
        assertEq(recipient.balance, 1 ether);
    }

    function test_danRotatesSignersWithoutRedelegating() public {
        LeanSphincsSigner.Key memory original = _key("dan");
        LeanSphincsSigner.Key memory replacement = _key("dan replacement");
        IPortableAccountCore.Signer[] memory initial = _leanSphincsSigners(original.pkSeed, original.pkRoot);
        IPortableAccountCore.Signer[] memory next = _leanSphincsSigners(replacement.pkSeed, replacement.pkRoot);
        LeanAccount danAccount = new LeanAccountHarness(initial, frameHelper, model);
        address dan = address(danAccount);
        bytes32 codeHash = dan.codehash;
        model.setRefuseDelegation(true); // A deployed contract cannot use SETSELFDELEGATE.

        bytes32 digest = _begin(dan);
        _proveLeanSphincs(original, 0, digest);
        _proveLeanSphincs(replacement, 0, digest);
        _verify(dan, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(dan, 0, abi.encodeCall(LeanAccountBase.setSigners, (next, _each(next)))));
        assertEq(dan.codehash, codeHash);
        _assertSigners(danAccount, next);

        _proveLeanSphincs(original, 0, _begin(dan));
        _verifyReverts(dan, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, leanSphincsProof, next[0].id));
        _proveLeanSphincs(replacement, 0, _begin(dan));
        _verify(dan, APPROVE_EXECUTION_AND_PAYMENT);
        // A direct deployment can rotate signers but cannot replace its own code.
        vm.prank(dan);
        vm.expectRevert(IPortableAccountCore.NotPortableAccount.selector);
        danAccount.migrate(address(frameCode), "");
        assertEq(model.pendingDelegate(dan), address(0));
        _assertSigners(danAccount, next);
    }

    function test_constructorRequiresThePinnedFrameHelper() public {
        IPortableAccountCore.Signer[] memory noSigners = new IPortableAccountCore.Signer[](0);
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        new LeanAccount(noSigners, recipient);
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        new LeanAccount(noSigners, address(counter));
    }

    function test_carterBootstrapsTheDualAccountAndSpendsThroughBothTransports() public {
        (address carter, uint256 carterEcdsaKey) = makeAddrAndKey("carter");
        LeanAccountWith4337 carterAccount = LeanAccountWith4337(payable(carter));
        LeanSphincsSigner.Key memory key = _key("carter");
        IPortableAccountCore.Signer[] memory initial = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        assertEq(carter.code.length, 0);
        vm.deal(carter, 10 ether);

        bytes32 digest = _begin(carter);
        _proveEcdsa(carterEcdsaKey, 0, digest);
        _proveLeanSphincs(key, 0, digest);
        _installDelegate(carterEcdsaKey, address(frameCode), initial);
        _assertSigners(carterAccount, initial);

        PackedUserOperation memory op = _pay(carterAccount, 1 ether);
        assertEq(op.sender, carter);
        assertEq(op.initCode.length, 0);
        op.signature = _by(0, _sphincs(key, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        _proveLeanSphincs(key, 0, _begin(carter));
        _verify(carter, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 2 ether);
        _assertSigners(carterAccount, initial);
    }

    /// A signer of a third scheme: it joins the list with the claim that scheme's verifier names, and signs alone
    /// with that claim.
    function test_anAccountWithASignerOfAThirdScheme() public {
        address proofVerifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(proofVerifier);
        bytes32 thirdKey = keccak256("a key");
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](2);
        signers[0] = _signer(ecdsaVerifier, aliceBytes);
        signers[1] = _signer(third, abi.encodePacked(thirdKey));
        _delegate(address(onlyCode));

        // without the claim of the third scheme, the signers are not taken
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(0, proofVerifier, thirdKey));
        account.initialize(signers, new bytes[](2));

        model.proofFrame(proofVerifier, thirdKey, 0, "");
        vm.prank(alice);
        account.initialize(signers, new bytes[](2));
        _assertSigners(account, signers);

        sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, 1, "", _missing(0, proofVerifier, thirdKey));
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);

        _begin(alice);
        model.proofFrame(proofVerifier, thirdKey, 0, "");
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceWord));
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT, 1, "");
    }

    // ------------------------------------------------------------------ what initialize refuses

    function test_initialize_isByTheAccountAlone() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _hybridSigners(alice, key);
        _proved(true, key);
        _delegate(address(onlyCode));
        address[3] memory callers = [address(this), address(entryPoint), FRAME_ENTRY_POINT];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(IPortableAccountCore.NotSelf.selector);
            account.initialize(signers, _each(signers));
        }
        assertEq(account.signers().length, 0);
    }

    function test_initialize_isOnce() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _migrate(key);
        vm.prank(alice);
        vm.expectRevert(IPortableAccountCore.AlreadyInitialized.selector);
        account.initialize(signers, _each(signers));
    }

    /// A key that has not signed the transaction is not made a signer: the account would be lost with it. The
    /// default signer joins with the claims of both its members.
    function test_initialize_needsEveryClaimOfASignerThatJoins() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory publicKey = _publicKey(key);
        IPortableAccountCore.Signer[] memory signers = _hybridSigners(alice, key);
        bytes[] memory data = new bytes[](1);
        data[0] = _members(alice, key);
        _delegate(address(onlyCode));

        // the ECDSA claim alone
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(publicKey)));
        account.initialize(signers, data);

        // the leanSphincs claim alone
        _proved(false, key);
        vm.prank(alice);
        vm.expectRevert(_missing(0, SECP256K1_VERIFIER, aliceWord));
        account.initialize(signers, data);

        // the claim of another leanSphincs key
        _proved(true, _key("bob"));
        vm.prank(alice);
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(publicKey)));
        account.initialize(signers, data);

        // both claims, without the members that name them
        _proved(true, key);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, address(allOf), signers[0].id));
        account.initialize(signers, new bytes[](1));

        assertEq(account.signers().length, 0);
    }

    function test_initialize_refusesListsNoAccountCanHave() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _proved(true, key);
        _delegate(address(onlyCode));
        bytes4 invalidKey = IPortableAccountCore.InvalidKey.selector;

        // none
        vm.prank(alice);
        vm.expectRevert(IPortableAccountCore.NoSigners.selector);
        account.initialize(new IPortableAccountCore.Signer[](0), new bytes[](0));

        // an ECDSA id that is not an address in a word
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](2);
        signers[0] = _signer(ecdsaVerifier, aliceBytes);
        signers[1] = _signer(leanSphincsVerifier, _publicKey(key));
        signers[0].id = bytes32(bytes20(alice));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(invalidKey, ecdsaVerifier, signers[0].id));
        account.initialize(signers, new bytes[](2));

        // a config, which this account does not define
        signers[0] = _signer(ecdsaVerifier, aliceBytes);
        signers[0].config = bytes12(uint96(1));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(invalidKey, ecdsaVerifier, aliceWord));
        account.initialize(signers, new bytes[](2));

        // the same signer twice
        signers[0] = _signer(ecdsaVerifier, aliceBytes);
        signers[1] = signers[0];
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.DuplicateSigner.selector, ecdsaVerifier, aliceWord));
        account.initialize(signers, new bytes[](2));

        // a scheme without a verifier for frame transactions
        signers[1] = _signer(leanSphincsVerifier, _publicKey(key));
        signers[1].authenticator = address(counter);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(invalidKey, counter, signers[1].id));
        account.initialize(signers, new bytes[](2));

        // A scheme with a proof verifier but a zero id.
        ThirdScheme third = new ThirdScheme(address(new AcceptsEverything()));
        signers[1] = _signer(third, abi.encode(bytes32(0)));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(invalidKey, third, bytes32(0)));
        account.initialize(signers, new bytes[](2));

        // data for another number of signers
        signers[1] = _signer(leanSphincsVerifier, _publicKey(key));
        vm.prank(alice);
        vm.expectRevert(LeanAccountBase.InvalidData.selector);
        account.initialize(signers, new bytes[](1));

        // data for a key that takes none
        bytes[] memory data = new bytes[](2);
        data[0] = hex"00";
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(invalidKey, ecdsaVerifier, aliceWord));
        account.initialize(signers, data);

        assertEq(account.signers().length, 0);
    }

    /// What the code accepts when an account migrates to it: keys their authenticators answer for. It refuses
    /// an id its authenticator does not take. It cannot look inside a key of several members, whose members
    /// travel with each use.
    function test_checkSigners() public {
        assertEq(onlyCode.checkSigners(_hybridSigners(alice, _key("alice"))), SIGNER_STORAGE);
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, aliceBytes);
        assertEq(onlyCode.checkSigners(signers), SIGNER_STORAGE);
        signers[0].id = bytes32(bytes20(alice));
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, ecdsaVerifier, signers[0].id));
        onlyCode.checkSigners(signers);
    }

    // ------------------------------------------------------------------ the VERIFY frame

    function test_verifyFrame_needsEveryMemberOfTheSigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _migrate(key);

        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, leanSphincsProof, keccak256(_publicKey(key))));

        _proved(false, key);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceWord));
    }

    function test_verifyFrame_isForTheFrameEntryPoint() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _migrate(key);
        _proved(true, key);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        bytes memory members = _members(alice, key);
        vm.expectRevert(LeanAccountBase.NotFrameEntryPoint.selector);
        account.verifyFrame(0, members);
        vm.prank(alice);
        vm.expectRevert(LeanAccountBase.NotFrameEntryPoint.selector);
        account.verifyFrame(0, members);
    }

    function test_verifyFrame_withoutSignersOrFlags() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _delegate(address(onlyCode));
        _proved(true, key);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, IPortableAccountCore.NoSigners.selector);

        _migrate(key);
        _proved(true, key);
        _verifyReverts(alice, 0, LeanAccountBase.NothingToApprove.selector);
    }

    // ------------------------------------------------------------------ shared signer storage

    /// Either implementation reads the same signers after a change of delegation.
    function test_theSignersOfLeanAccountWith4337AreFoundHere() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _hybridSigners(alice, key);
        _delegate(address(frameCode));
        vm.prank(alice, alice);
        LeanAccountWith4337(payable(alice)).initialize4337(signers);

        _delegate(address(onlyCode));
        _assertSigners(account, signers);
        _proved(true, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// The account preserves its signers and Frame validation after switching to the combined implementation.
    function test_theAccountLeavesForLeanAccountWith4337() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _migrate(key);

        _proved(true, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        vm.expectEmit(alice);
        emit IPortableAccountCore.Migrated(address(frameCode));
        assertTrue(_senderFrame(alice, 0, abi.encodeCall(IPortableAccountCore.migrate, (address(frameCode), ""))));
        assertEq(model.pendingDelegate(alice), address(frameCode));

        // what the protocol does when the frame ends
        _delegate(address(frameCode));
        _assertSigners(account, signers);
        _proved(true, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    // ------------------------------------------------------------------ what migrate refuses

    function test_migrate_refuses() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _migrate(key);
        _proved(true, key);

        // anyone but the account
        vm.expectRevert(IPortableAccountCore.NotSelf.selector);
        account.migrate(address(frameCode), "");

        // an address without code
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidImplementation.selector, recipient));
        account.migrate(recipient, "");

        // a delegation
        address delegated = makeAddr("delegated");
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(frameCode)));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidImplementation.selector, delegated));
        account.migrate(delegated, "");

        // a transaction that does not prove every claim of the signer: the account does not approve it
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, leanSphincsProof, keccak256(_publicKey(key))));

        // a call outside a frame transaction: the frame instruction halts
        model.end();
        vm.prank(alice);
        vm.expectRevert(_noTransaction());
        account.migrate(address(frameCode), "");

        assertEq(model.pendingDelegate(alice), address(0));
    }

    // ------------------------------------------------------------------ what is not there, and what is

    /// Frames-only accounts do not expose the ERC-4337 or UUPS entry points.
    function test_noUserOperationsOrUups() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _migrate(key);
        bytes4[5] memory selectors = [
            BaseAccount.validateUserOp.selector,
            BaseAccount.execute.selector,
            LeanAccountWith4337.initialize4337.selector,
            LeanAccountWith4337.setSigners4337.selector,
            UUPSUpgradeable.upgradeToAndCall.selector
        ];
        for (uint256 i = 0; i < selectors.length; i++) {
            vm.prank(alice);
            (bool ok,) = alice.call(abi.encodePacked(selectors[i], new bytes(320)));
            assertFalse(ok);
        }
    }

    function test_theAccountReceives() public {
        _migrate(_key("alice"));
        uint256 before = alice.balance;
        (bool ok,) = alice.call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(alice.balance, before + 1 ether);

        (, bytes memory answer) = alice.call(
            abi.encodeWithSignature("onERC721Received(address,address,uint256,bytes)", address(0), address(0), 0, "")
        );
        assertEq(bytes4(answer), bytes4(0x150b7a02));
    }
}
