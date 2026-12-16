// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {IPortableAccountCore} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {LeanAccountWith4337Harness} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// Alice delegates to the dual account through a Prague 7702 authorization. The Frames model records
/// proposed 7851 redelegations. It does not implement ECDSA-disabled transaction validation.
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

    /// The signer an EOA gives itself by default: AllOf over its own ECDSA key, then a leanSphincs key.
    function _signersOf(LeanSphincsSigner.Key memory key) internal returns (IPortableAccountCore.Signer[] memory) {
        _remember(_members(alice, key));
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
        emit IPortableAccountCore.SignerAdded(signers[0].id, address(allOf), 0);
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
        for (uint256 i = 0; i < writes.length; i++) {
            // the length of the list; the two slots of the one signer
            assertTrue(
                writes[i] == LAYOUT_SLOT || uint256(writes[i]) == first || uint256(writes[i]) == first + 1,
                "a write elsewhere"
            );
        }
        assertEq(uint256(vm.load(alice, LAYOUT_SLOT)), 1, "one signer");
        // The id fills the first slot. In the second, the config is the low 12 bytes and the authenticator the
        // 20 bytes above them.
        assertEq(vm.load(alice, bytes32(first)), _signersOf(key)[0].id);
        assertEq(vm.load(alice, bytes32(first + 1)), bytes32(uint256(uint160(address(allOf))) << 96));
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

    // ------------------------------------------------------------------ later: the same EOA and frame transactions

    /// The EOA delegates again, to LeanAccountWith4337: its signer is where it was, and its frame transactions
    /// need the claim of each member of that signer.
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
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceWord));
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
    /// transaction its signer has approved. Then it replaces that signer with the leanSphincs key alone, and is
    /// a post-quantum account.
    function test_migrate_thenTheEcdsaSignerIsRemoved() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _frameEoa(key);
        assertEq(account.implementation(), address(frameCode));

        _approved(true, key);
        vm.expectEmit(alice);
        emit IPortableAccountCore.Migrated(address(frameCode));
        assertTrue(_self(abi.encodeCall(IPortableAccountCore.migrate, (address(frameCode), ""))));
        assertEq(model.pendingDelegate(alice), address(frameCode), "SETSELFDELEGATE");

        // the signer is what it was: both keys sign, until the account replaces it
        bytes32 sigHash = _begin(alice);
        _proveLeanSphincs(key, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceWord));
        _approved(true, key);
        IPortableAccountCore.Signer[] memory next = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        assertTrue(_self(abi.encodeCall(LeanAccountBase.setSigners, (next, _each(next)))));
        _assertSigners(account, next);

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
    }

    /// ECDSA is disabled for ever: not by anyone but the account, not in a transaction its signer has not
    /// approved, and not for a delegate the account could not run.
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
        // a transaction the leanSphincs key has not signed, and one the ECDSA key has not signed: the account
        // approves neither, so neither reaches a SENDER frame
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, leanSphincsProof, leanSphincsKey));
        sigHash = _begin(alice);
        _proveLeanSphincs(key, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceWord));
        // an ordinary transaction, which the ECDSA key can still send while it has its authority: the frame
        // instruction halts
        model.end();
        vm.prank(alice);
        vm.expectRevert(_noTransaction());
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
        assertEq(account.signers().length, 1);
        bytes memory members = _members(alice, key);

        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        account.verifyFrame{gas: 500_000}(0, members);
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
