// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "../../src/interfaces/IVerifier.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {IPortableAccountCore} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {LeanAccountWith4337Harness} from "./FrameModel.sol";
import {AcceptsEverything, ThirdScheme} from "./Frames.t.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// A Prague 7702 designation models delegation to the programmable wallet. For a Frames handoff
/// the model records approvals and proposed 7851 redelegations. It omits ECDSA-disabled transaction validation.
contract DelegationTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    /// keccak256(abi.encode(uint256(keccak256("leanaccount.storage.LeanAccount")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 constant LAYOUT_SLOT = 0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00;

    /// Alice's EOA.
    LeanAccountWith4337 account;

    function setUp() public override {
        super.setUp();
        account = LeanAccountWith4337(payable(alice));
        vm.deal(alice, 10 ether);
    }

    // ------------------------------------------------------------------ helpers

    /// The signers an EOA gives itself by default: its own ECDSA key, then a leanSphincs key.
    function _signersOf(LeanSphincsSigner.Key memory key) internal view returns (IPortableAccountCore.Signer[] memory) {
        return _hybridSigners(alice, key);
    }

    /// The EOA gives itself its signers: a transaction of its ECDSA key, to itself.
    function _initialize(LeanSphincsSigner.Key memory key) internal {
        IPortableAccountCore.Signer[] memory signers = _signersOf(key);
        vm.prank(alice, alice);
        account.initialize4337(signers);
    }

    /// The EOA with its signers, delegated to LeanAccountWith4337 (with the model's answers).
    function _frameEoa(LeanSphincsSigner.Key memory key) internal {
        _delegate(address(frameCode));
        _initialize(key);
    }

    /// A frame transaction of the account, proved by its ECDSA key (when `ecdsa`) and by `key`, with its VERIFY
    /// frame run. Returns its signature hash.
    function _approved(bool ecdsa, LeanSphincsSigner.Key memory key) internal returns (bytes32 sigHash) {
        sigHash = _proved(ecdsa, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// A SENDER frame by which the account calls itself.
    function _self(bytes memory data) internal returns (bool ok) {
        return _senderFrame(alice, 0, data);
    }

    // ------------------------------------------------------------------ today: an EOA and user operations

    /// The EOA delegates to LeanAccountWith4337 and gives itself its signers. It is from then on the account at its own
    /// address, and takes user operations.
    function test_anEoaDelegatesAndGivesItselfItsSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _signersOf(key);
        _delegate(address(implementation));
        assertEq(account.signers().length, 0);

        vm.expectEmit(alice);
        emit IPortableAccountCore.SignerAdded(ecdsaVerifier, aliceBytes);
        vm.expectEmit(alice);
        emit IPortableAccountCore.SignerAdded(leanSphincsVerifier, _publicKey(key));
        vm.prank(alice, alice);
        account.initialize4337(signers);
        _assertSigners(account, signers);

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    /// The self-initialization path rejects other callers and cannot run twice.
    function test_initialize_ofAnEoaIsByTheEoaAlone() public {
        _delegate(address(implementation));
        IPortableAccountCore.Signer[] memory signers = _signersOf(_key("alice"));
        address[4] memory callers = [address(this), address(factory), address(entryPoint), FRAME_ENTRY_POINT];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanAccountWith4337.NotInitializer.selector);
            account.initialize4337(signers);
        }
        assertEq(account.signers().length, 0);

        _initialize(_key("alice"));
        vm.prank(alice, alice);
        vm.expectRevert(IPortableAccountCore.AlreadyInitialized.selector);
        account.initialize4337(signers);
    }

    /// A proxy takes its signers as it is made, and never after: one made without them stays without.
    function test_initialize_ofAProxyIsWhenItIsMade() public {
        IPortableAccountCore.Signer[] memory signers = _signersOf(_key("alice"));
        LeanAccountWith4337 proxy = LeanAccountWith4337(payable(address(new ERC1967Proxy(address(implementation), ""))));
        vm.expectRevert(LeanAccountWith4337.NotInitializer.selector);
        proxy.initialize4337(signers);
        vm.prank(address(factory));
        vm.expectRevert(LeanAccountWith4337.NotInitializer.selector);
        proxy.initialize4337(signers);
        assertEq(proxy.signers().length, 0);

        bytes memory init = abi.encodeCall(LeanAccountWith4337.initialize4337, (signers));
        proxy = LeanAccountWith4337(payable(address(new ERC1967Proxy(address(implementation), init))));
        _assertSigners(proxy, signers);
    }

    /// The signers are at a location of their own in the EOA's storage (ERC-7201), away from what other code the
    /// EOA delegates to may keep.
    function test_theSignersAreAtTheirOwnLocation() public {
        assertEq(
            LAYOUT_SLOT,
            keccak256(abi.encode(uint256(keccak256("leanaccount.storage.LeanAccount")) - 1)) & ~bytes32(uint256(0xff))
        );
        _delegate(address(implementation));
        LeanSphincsSigner.Key memory key = _key("alice");
        vm.record();
        _initialize(key);
        (, bytes32[] memory writes) = vm.accesses(alice);
        uint256 first = uint256(keccak256(abi.encode(LAYOUT_SLOT)));
        uint256 longKey = uint256(keccak256(abi.encode(first + 3)));
        for (uint256 i = 0; i < writes.length; i++) {
            uint256 slot = uint256(writes[i]);
            // the length of the list; the two slots of each signer; the two words of the 40-byte key
            assertTrue(
                writes[i] == LAYOUT_SLOT || (slot >= first && slot < first + 4) || slot == longKey
                    || slot == longKey + 1,
                "a write elsewhere"
            );
        }
        assertEq(uint256(vm.load(alice, LAYOUT_SLOT)), 2, "two signers");
        assertEq(vm.load(alice, 0), 0);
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

    /// A PROOF under the EOA key authorizes default-code approval and delegation. Every incoming
    /// signer separately needs a claim for the same transaction when the wallet initializes.
    function _installDelegate(uint256 senderKey, IPortableAccountCore.Signer[] memory signers) internal {
        address sender = vm.addr(senderKey);
        assertTrue(model.hasClaim(SECP256K1_VERIFIER, abi.encode(sender), 0));
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(sender);
        model.approve(APPROVE_EXECUTION_AND_PAYMENT);
        vm.signAndAttachDelegation(address(frameCode), senderKey);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccountBase.initialize, (signers))));
    }

    function test_frameInitializationEmitsSignersAndRunsOnce() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _signersOf(key);
        _proved(true, key);
        _delegate(address(frameCode));
        vm.expectEmit(alice);
        emit IPortableAccountCore.SignerAdded(ecdsaVerifier, aliceBytes);
        vm.expectEmit(alice);
        emit IPortableAccountCore.SignerAdded(leanSphincsVerifier, _publicKey(key));
        vm.prank(alice);
        account.initialize(signers);
        _assertSigners(account, signers);

        _approved(true, key);
        vm.prank(alice);
        vm.expectRevert(IPortableAccountCore.AlreadyInitialized.selector);
        account.initialize(signers);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    function test_bobBootstrapsAndRotatesUsingFrames() public {
        (address bob, uint256 bobEcdsaKey) = makeAddrAndKey("bob");
        LeanAccountWith4337 bobAccount = LeanAccountWith4337(payable(bob));
        LeanSphincsSigner.Key memory original = _key("bob original");
        LeanSphincsSigner.Key memory replacement = _key("bob replacement");
        IPortableAccountCore.Signer[] memory initial = _leanSphincsSigners(original.pkSeed, original.pkRoot);
        IPortableAccountCore.Signer[] memory updated = _leanSphincsSigners(replacement.pkSeed, replacement.pkRoot);
        assertEq(bob.code.length, 0);
        vm.deal(bob, 10 ether);

        bytes32 digest = _begin(bob);
        _proveEcdsa(bobEcdsaKey, 0, digest);
        _proveLeanSphincs(original, 0, digest);
        _installDelegate(bobEcdsaKey, initial);

        bytes memory rotate = abi.encodeCall(LeanAccountBase.setSigners, (updated));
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
        _verifyReverts(bob, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, leanSphincsProof, keccak256(updated[0].key)));

        digest = _begin(bob);
        _proveLeanSphincs(replacement, 0, digest);
        _verify(bob, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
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
        _installDelegate(carterEcdsaKey, initial);
        _assertSigners(carterAccount, initial);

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
        _assertSigners(carterAccount, initial);
    }

    /// A signer of a third scheme: the account needs the claim that scheme's verifier names.
    function test_anAccountWithASignerOfAThirdScheme() public {
        address proofVerifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(proofVerifier);
        bytes32 thirdKey = keccak256("a key");
        IPortableAccountCore.Signer[] memory signers = new IPortableAccountCore.Signer[](2);
        signers[0] = _signer(ecdsaVerifier, aliceBytes);
        signers[1] = _signer(third, abi.encodePacked(thirdKey));
        _delegate(address(frameCode));

        // without the claim of the third scheme, the signers are not taken
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(1, proofVerifier, keccak256(abi.encode(thirdKey))));
        account.initialize(signers);

        model.proofFrame(proofVerifier, abi.encode(thirdKey), 0, "");
        vm.prank(alice);
        account.initialize(signers);
        _assertSigners(account, signers);

        sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(
            alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, proofVerifier, keccak256(abi.encode(thirdKey)))
        );
        model.proofFrame(proofVerifier, abi.encode(thirdKey), 0, "");
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    // ------------------------------------------------------------------ what initialize refuses

    function test_frameInitializationIsByTheAccountAlone() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory signers = _signersOf(key);
        _proved(true, key);
        _delegate(address(frameCode));
        address[3] memory callers = [address(this), address(entryPoint), FRAME_ENTRY_POINT];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(IPortableAccountCore.NotSelf.selector);
            account.initialize(signers);
        }
        assertEq(account.signers().length, 0);
    }

    /// A key that has not signed the transaction is not made a signer: the account would be lost with it.
    function test_frameInitializationNeedsTheClaimOfEverySigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory publicKey = _publicKey(key);
        IPortableAccountCore.Signer[] memory signers = _signersOf(key);
        _delegate(address(frameCode));

        // the ECDSA claim alone
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(publicKey)));
        account.initialize(signers);

        // the leanSphincs claim alone
        _proved(false, key);
        vm.prank(alice);
        vm.expectRevert(_missing(0, SECP256K1_VERIFIER, aliceFrameKeyHash));
        account.initialize(signers);

        // the claim of another leanSphincs key
        _proved(true, _key("bob"));
        vm.prank(alice);
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(publicKey)));
        account.initialize(signers);

        assertEq(account.signers().length, 0);
    }

    function test_frameInitializationRefusesInvalidSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _proved(true, key);
        _delegate(address(frameCode));

        // none
        vm.prank(alice);
        vm.expectRevert(IPortableAccountCore.NoSigners.selector);
        account.initialize(new IPortableAccountCore.Signer[](0));

        // an ECDSA key that is not 20 bytes
        IPortableAccountCore.Signer[] memory signers = _signersOf(key);
        signers[0].key = abi.encodePacked(alice, uint8(0));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, ecdsaVerifier, signers[0].key));
        account.initialize(signers);

        // the same signer twice
        signers = _signersOf(key);
        signers[1] = signers[0];
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IPortableAccountCore.DuplicateSigner.selector, ecdsaVerifier, aliceBytes)
        );
        account.initialize(signers);

        // a scheme without a verifier for frame transactions
        signers = _signersOf(key);
        signers[1].verifier = IVerifier(address(counter));
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, signers[1].verifier, signers[1].key)
        );
        account.initialize(signers);

        // A scheme with a proof verifier but a zero claim key.
        ThirdScheme third = new ThirdScheme(address(new AcceptsEverything()));
        signers[1] = _signer(third, abi.encode(bytes32(0)));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidKey.selector, third, signers[1].key));
        account.initialize(signers);

        assertEq(account.signers().length, 0);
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

    /// The EOA delegates again, to LeanAccountWith4337: its signers are where they were, and its frame transactions
    /// need the signature of each.
    function test_theEoaDelegatesAgainAndKeepsItsSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _delegate(address(implementation));
        _initialize(key);

        _delegate(address(frameCode));
        _assertSigners(account, _signersOf(key));

        // ECDSA alone; leanSphincs alone; both
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, leanSphincsProof, keccak256(_publicKey(key))));
        sigHash = _begin(alice);
        _proveLeanSphincs(key, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceFrameKeyHash));
        _approved(true, key);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);

        // and it still takes user operations
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 2 ether);
    }

    /// Without signers the code approves nothing: the EOA is still only what its ECDSA key makes it.
    function test_anEoaWithoutSignersHasNoFrameTransaction() public {
        _delegate(address(frameCode));
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, IPortableAccountCore.NoSigners.selector);
    }

    // ------------------------------------------------------------------ giving up ECDSA

    /// EIP-7851: the account asks the protocol to delegate it to its own code with ECDSA disabled, in a frame
    /// transaction every signer has signed. Then it removes its ECDSA signer, and is a post-quantum account.
    function test_migrate_thenTheEcdsaSignerIsRemoved() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _frameEoa(key);
        assertEq(account.implementation(), address(frameCode));

        _approved(true, key);
        vm.expectEmit(alice);
        emit IPortableAccountCore.Migrated(address(frameCode));
        assertTrue(_self(abi.encodeCall(IPortableAccountCore.migrate, (address(frameCode), ""))));
        assertEq(model.pendingDelegate(alice), address(frameCode), "SETSELFDELEGATE");

        // the signers are what they were: both sign, until the account removes one
        bytes32 sigHash = _begin(alice);
        _proveLeanSphincs(key, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceFrameKeyHash));
        _approved(true, key);
        assertTrue(_self(abi.encodeCall(LeanAccountBase.setSigners, (_leanSphincsSigners(key.pkSeed, key.pkRoot)))));
        _assertSigners(account, _leanSphincsSigners(key.pkSeed, key.pkRoot));

        _approved(false, key);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
        sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, leanSphincsProof, keccak256(_publicKey(key))));

        // later, other code for the account
        LeanAccountWith4337Harness other = new LeanAccountWith4337Harness(entryPoint, frameHelper, model);
        _approved(false, key);
        vm.expectEmit(alice);
        emit IPortableAccountCore.Migrated(address(other));
        assertTrue(_self(abi.encodeCall(IPortableAccountCore.migrate, (address(other), ""))));
        assertEq(model.pendingDelegate(alice), address(other));

        // Apply the modeled handoff and verify that the new wallet reads the rotated policy.
        _delegate(address(other));
        _assertSigners(account, _leanSphincsSigners(key.pkSeed, key.pkRoot));
        _approved(false, key);
    }

    /// ECDSA is disabled for ever: not by anyone but the account, not in a transaction its signers have not all
    /// signed, and not for a delegate the account could not run.
    function test_migrate_refusesWhatWouldLoseTheAccount() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes32 leanSphincsKey = keccak256(_publicKey(key));
        _delegate(address(frameCode));

        // no signers
        _begin(alice);
        vm.prank(alice);
        vm.expectRevert(IPortableAccountCore.NoSigners.selector);
        account.migrate(address(frameCode), "");

        _initialize(key);
        // a transaction the leanSphincs key has not signed: one of the ECDSA key, which `verifyFrame` would not
        // approve, but which that key can still send as an ordinary transaction while it has its authority
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(1, leanSphincsProof, leanSphincsKey));
        account.migrate(address(frameCode), "");
        // and one the ECDSA key has not signed
        sigHash = _begin(alice);
        _proveLeanSphincs(key, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(0, SECP256K1_VERIFIER, aliceFrameKeyHash));
        account.migrate(address(frameCode), "");

        _approved(true, key);
        // someone else
        address[2] memory callers = [address(this), FRAME_ENTRY_POINT];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(IPortableAccountCore.NotSelf.selector);
            account.migrate(address(frameCode), "");
        }
        // no delegate; an address without code; an EOA that is itself delegated
        address[3] memory bad = [address(0), makeAddr("nothing"), makeAddr("delegated")];
        vm.etch(bad[2], abi.encodePacked(hex"ef0100", address(frameCode)));
        for (uint256 i = 0; i < bad.length; i++) {
            vm.prank(alice);
            vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidImplementation.selector, bad[i]));
            account.migrate(bad[i], "");
        }
        // the instruction halts and no change is recorded
        model.setRefuseDelegation(true);
        vm.prank(alice);
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        account.migrate(address(frameCode), "");
        model.setRefuseDelegation(false);

        assertEq(model.pendingDelegate(alice), address(0));
    }

    /// On the code itself and not the model's, where there are no frame transactions: the EOA's ECDSA key gives
    /// the account its signers by an ordinary transaction, and cannot disable itself by one.
    function test_anOrdinaryTransactionCannotDisableEcdsa() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _delegate(address(implementation));
        _initialize(key);

        vm.prank(alice, alice);
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        account.migrate{gas: 500_000}(address(implementation), "");
        assertEq(account.signers().length, 2);

        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        account.verifyFrame{gas: 500_000}();
    }

    /// The code is not an account: it has no signers, and takes none.
    function test_theCodeItselfIsNotAnAccount() public {
        IPortableAccountCore.Signer[] memory signers = _signersOf(_key("alice"));
        vm.expectRevert(IPortableAccountCore.AlreadyInitialized.selector);
        frameCode.initialize4337(signers);
        vm.prank(address(frameCode));
        vm.expectRevert(IPortableAccountCore.AlreadyInitialized.selector);
        frameCode.initialize4337(signers);
        _begin(address(frameCode));
        _verifyReverts(address(frameCode), APPROVE_EXECUTION_AND_PAYMENT, IPortableAccountCore.NoSigners.selector);
    }
}
