// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore as Core} from "../../src/interfaces/IPortableAccountCore.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {EcdsaVerifier} from "../../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {FrameModel, LeanAccountHarness} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// Keep the factory, proxy and LeanAccount unchanged. Only the Frame instructions are modeled.
contract ModeledFrameHelper {
    FrameModel immutable MODEL;

    constructor(FrameModel model) {
        MODEL = model;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        if (uint8(input[0]) == 4) {
            MODEL.approve(uint256(bytes32(input[1:33])));
            return "";
        }
        if (uint8(input[0]) == 5) {
            MODEL.setSelfDelegate(address(uint160(uint256(bytes32(input[1:33])))));
            return "";
        }
        return abi.encode(MODEL.instruction(input));
    }
}

contract FrameBootloaderTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    LeanAccount frames;
    uint256 deadline;
    address relay;
    uint256 relayKey;

    function setUp() public override {
        super.setUp();
        frames = new LeanAccountHarness(new Core.Signer[](0), frameHelper, model);
        deadline = block.timestamp + 1 hours;

        address owner;
        (owner, relayKey) = makeAddrAndKey("independent relay");
        Core.Signer[] memory list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(owner));
        relay = address(new LeanAccountHarness(list, frameHelper, model));
        vm.deal(relay, 1 ether);

        // Constructors check the deployed helper's runtime before we substitute the instruction model.
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
    }

    function _beginRelay() private {
        _proveEcdsa(relayKey, 0, _begin(relay));
        _verify(relay, APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(model.payer(), relay);
    }

    function _proveHybrid(address sender, LeanSphincsSigner.Key memory key) private returns (bytes32 hash) {
        hash = _begin(sender);
        _proveEcdsa(aliceKey, 0, hash);
        _proveLeanSphincs(key, 0, hash);
    }

    function test_prefundedAccountApprovesPaymentBeforeStoringItsSigners() public {
        LeanSphincsSigner.Key memory key = _key("self-funded");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        address sender = factory.getAddress(initial);
        LeanAccount account = LeanAccount(payable(sender));
        vm.deal(sender, 1 ether);
        assertEq(sender.code.length, 0);

        // PROOF, DEFAULT deployment and VERIFY precede the SENDER call that writes the list.
        _proveHybrid(sender, key);
        vm.prank(FRAME_ENTRY_POINT);
        factory.deploy(keccak256(abi.encode(initial)));
        assertEq(account.implementation(), address(initialImplementation));
        assertEq(account.signers().length, 0);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.record();
        vm.prank(FRAME_ENTRY_POINT);
        account.verifyInitialFrame(initial, 0, _first(initial));
        (, bytes32[] memory writes) = vm.accesses(sender);
        assertEq(writes.length, 0);
        assertTrue(model.senderApproved());
        assertEq(model.payer(), sender);
        assertEq(account.signers().length, 0);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(account.initializeProxy, (initial))));
        _assertSigners(account, initial);
        assertEq(account.updateNonce(), 0);

        // Subsequent transactions can use the stored signer list directly.
        _proveHybrid(sender, key);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 wei, ""));
        assertEq(recipient.balance, 1 wei);
        assertEq(account.implementation(), address(initialImplementation));
    }

    function test_initialApprovalNeedsTheCommittedListAndEveryClaim() public {
        LeanSphincsSigner.Key memory key = _key("required");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        bytes memory members = _remember(_members(alice, key));
        address sender = factory.getAddress(initial);
        LeanAccount account = LeanAccount(payable(sender));
        vm.prank(FRAME_ENTRY_POINT);
        factory.deploy(keccak256(abi.encode(initial)));
        _proveEcdsa(aliceKey, 0, _begin(sender));
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.expectRevert(LeanAccountBase.NotFrameEntryPoint.selector);
        account.verifyInitialFrame(initial, 0, members);

        // This list of one member has a valid proof but commits to a different address.
        Core.Signer[] memory partialList = new Core.Signer[](1);
        partialList[0] = _signer(ecdsaVerifier, aliceBytes);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        account.verifyInitialFrame(partialList, 0, "");
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        account.initializeProxy(partialList);

        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(_publicKey(key))));
        account.verifyInitialFrame(initial, 0, members);
        // Without the members the signer names no claim, and the list has one signer only.
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidKey.selector, address(allOf), initial[0].id));
        account.verifyInitialFrame(initial, 0, "");
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Core.NoSigners.selector);
        account.verifyInitialFrame(initial, 1, members);
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, Core.NoSigners.selector);
        assertFalse(model.senderApproved());
        assertEq(model.payer(), address(0));
        assertEq(account.signers().length, 0);
    }

    function test_sponsoredInitialFrameAcceptsPreviouslyStoredKeys() public {
        Core.Signer[] memory initial = new Core.Signer[](1);
        initial[0] = _signer(ecdsaVerifier, aliceBytes);
        address sender = factory.create(initial);
        LeanAccount account = LeanAccount(payable(sender));
        _assertSigners(account, initial);

        bytes32 digest = _begin(sender);
        _proveEcdsa(aliceKey, 0, digest);
        _proveEcdsa(relayKey, 0, digest);
        model.verifyFrame(APPROVE_EXECUTION);
        vm.prank(FRAME_ENTRY_POINT);
        account.verifyInitialFrame(initial, 0, _first(initial));
        assertTrue(model.senderApproved());
        assertEq(model.payer(), address(0));
        _verify(relay, APPROVE_PAYMENT);
        assertEq(model.payer(), relay);
        // Delivery of the planned initialization call is idempotent.
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(account.initializeProxy, (initial))));
        _assertSigners(account, initial);
        assertEq(sender.balance, 0);
        assertEq(account.updateNonce(), 0);
    }

    function test_delegatedEoaUsesSelfInitializationAndMigrationWithClaimsOnly() public {
        _delegate(address(initialImplementation));
        LeanAccount account = LeanAccount(payable(alice));
        LeanSphincsSigner.Key memory key = _key("delegated");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        _remember(_members(alice, key));
        bytes memory missing = _missing(1, leanSphincsProof, keccak256(_publicKey(key)));
        _proveEcdsa(aliceKey, 0, _begin(alice));
        vm.prank(alice);
        vm.expectRevert(missing);
        account.initialize(initial, _each(initial));
        _proveHybrid(alice, key);
        vm.expectRevert(Core.NotSelf.selector);
        account.initialize(initial, _each(initial));
        vm.prank(alice);
        account.initialize(initial, _each(initial));
        _assertSigners(account, initial);

        // A delegated EOA never derives its authority from a CREATE2 address.
        vm.expectRevert(Core.NotPortableAccount.selector);
        account.initializeProxy(initial);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Core.NotPortableAccount.selector);
        account.verifyInitialFrame(initial, 0, _first(initial));
        bytes32 digest = initialImplementation.migrationHash(alice, address(frames), "", deadline);
        bytes memory proofs = _hybrid(aliceKey, key, digest);
        vm.expectRevert(Core.NotPortableAccount.selector);
        account.migrateSigned(address(frames), "", deadline, proofs);

        // Outside a frame transaction the EOA's own call halts. Inside one, the account approves first.
        model.end();
        vm.prank(alice, alice);
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        account.migrate(address(frames), "");
        _proveEcdsa(aliceKey, 0, _begin(alice));
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, missing);
        assertEq(model.pendingDelegate(alice), address(0));
        _proveHybrid(alice, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(alice, 0, abi.encodeCall(Core.migrate, (address(frames), ""))));
        assertEq(model.pendingDelegate(alice), address(frames));
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, initial);
    }

    function test_existingFrameSenderInstallsTheSignedWalletForAnUnfundedAccount() public {
        LeanSphincsSigner.Key memory key = _key("fresh");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        address sender = factory.getAddress(initial);
        bytes32 digest = initialImplementation.migrationHash(sender, address(frames), "", deadline);
        bytes memory signatures = _hybrid(aliceKey, key, digest);
        _remember(_members(alice, key));

        _beginRelay();
        bytes memory install =
            abi.encodeCall(factory.createAndMigrate, (initial, address(frames), "", deadline, signatures));
        assertTrue(_senderFrame(address(factory), 0, install));
        LeanAccount account = LeanAccount(payable(sender));
        assertEq(account.implementation(), address(frames));
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, initial);
        assertEq(sender.balance, 0);

        // A new transaction needs the installed account's own claims, including its PQ proof.
        vm.deal(sender, 1 ether);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, leanSphincsProof, keccak256(_publicKey(key))));
        _proveHybrid(sender, key);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(model.payer(), sender);
        assertTrue(_senderFrame(recipient, 1 wei, ""));
        assertEq(recipient.balance, 1 wei);
    }

    function test_relayCannotChooseTheWalletOfAPredeployedAccount() public {
        LeanSphincsSigner.Key memory key = _key("predeploy");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        address sender = factory.create(initial);
        LeanAccount account = LeanAccount(payable(sender));
        bytes32 digest = initialImplementation.migrationHash(sender, address(frames), "", deadline);
        bytes memory signatures = _hybrid(aliceKey, key, digest);
        _beginRelay();
        assertFalse(_senderFrame(sender, 0, abi.encodeCall(account.migrate, (address(frameCode), ""))));
        bytes memory changed =
            abi.encodeCall(initialImplementation.migrateSigned, (address(frameCode), "", deadline, signatures));
        assertFalse(_senderFrame(sender, 0, changed));
        assertEq(account.implementation(), address(initialImplementation));
        assertEq(account.updateNonce(), 0);

        bytes memory install =
            abi.encodeCall(initialImplementation.migrateSigned, (address(frames), "", deadline, signatures));
        assertTrue(_senderFrame(sender, 0, install));
        assertEq(account.implementation(), address(frames));
        _assertSigners(account, initial);
    }

    /// Two verifiers for one native claim are no two members of an AllOf signer: such a signer never signs.
    function test_allOfSignerOfTwoVerifiersForOneNativeClaimNeverSigns() public {
        bytes memory members =
            bytes.concat(_member(ecdsaVerifier, aliceBytes), _member(new EcdsaVerifier(), aliceBytes));
        Core.Signer[] memory initial = new Core.Signer[](1);
        initial[0] = _allOfSigner(members);
        address sender = factory.create(initial);
        bytes32 digest = initialImplementation.migrationHash(sender, address(frames), "", deadline);
        bytes memory signature = _ecdsa(aliceKey, digest);
        bytes memory invalid = abi.encodeWithSelector(Core.InvalidKey.selector, address(allOf), initial[0].id);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(invalid);
        LeanAccount(payable(sender)).verifyInitialFrame(initial, 0, members);
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, 0, members, invalid);
        assertFalse(model.senderApproved());
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        LeanAccount(payable(sender))
            .migrateSigned(address(frames), "", deadline, _by(0, _allOf(members, _pack(signature, signature))));
        assertEq(LeanAccount(payable(sender)).implementation(), address(initialImplementation));
    }

    /// Even the claims of the original signer and an unexpired installation signature lose their
    /// special authority after the first update, including when both keys and code are restored.
    function _assertActivationClosed(
        LeanAccount account,
        Core.Signer[] memory initial,
        bytes memory unusedAuthorization
    ) private {
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(Core.AlreadyInitialized.selector);
        account.verifyInitialFrame(initial, 0, _first(initial));
        assertFalse(model.senderApproved());
        vm.expectRevert(Core.AlreadyInitialized.selector);
        account.initializeProxy(initial);
        vm.expectRevert(Core.AlreadyInitialized.selector);
        account.migrateSigned(address(frames), "", deadline, unusedAuthorization);
        assertEq(account.implementation(), address(initialImplementation));
    }

    function test_initialAccountRotatesDirectlyAndRestoringTheKeysCannotReopenActivation() public {
        LeanSphincsSigner.Key memory key = _key("shared PQ key");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        (address bob, uint256 bobKey) = makeAddrAndKey("replacement ECDSA key");
        Core.Signer[] memory next = _hybridSigners(bob, key);
        address sender = factory.create(initial);
        LeanAccount account = LeanAccount(payable(sender));
        vm.deal(sender, 1 ether);
        bytes32 digest = initialImplementation.migrationHash(sender, address(frames), "", deadline);
        bytes memory unusedAuthorization = _hybrid(aliceKey, key, digest);

        // The new signer cannot replace the old one without Alice's claim: the account does not approve the
        // transaction. Outside a frame transaction its own call halts.
        _remember(_members(bob, key));
        bytes32 hash = _begin(sender);
        _proveEcdsa(bobKey, 0, hash);
        _proveLeanSphincs(key, 0, hash);
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceWord));
        model.end();
        vm.prank(sender);
        vm.expectRevert(LeanAccountBase.FrameInstructionFailed.selector);
        account.setSigners(next, _each(next));
        _assertSigners(account, initial);
        assertEq(account.updateNonce(), 0);

        // Alice's approval alone cannot install a key whose possession has not been proved.
        bytes memory rotate = abi.encodeCall(account.setSigners, (next, _each(next)));
        _proveHybrid(sender, key);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(sender, 0, rotate));
        _assertSigners(account, initial);
        assertEq(account.updateNonce(), 0);

        _proveEcdsa(bobKey, 0, _proveHybrid(sender, key));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, rotate));
        _assertSigners(account, next);
        assertEq(account.implementation(), address(initialImplementation));
        assertEq(account.updateNonce(), 1);
        assertEq(factory.getAddress(initial), sender);
        _proveHybrid(sender, key);
        _assertActivationClosed(account, initial, unusedAuthorization);
        _verifyReverts(
            sender, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, bytes32(uint256(uint160(bob))))
        );

        _proveEcdsa(bobKey, 0, _proveHybrid(sender, key));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(account.setSigners, (initial, _each(initial)))));
        _assertSigners(account, initial);
        assertEq(account.updateNonce(), 2);
        _proveHybrid(sender, key);
        _assertActivationClosed(account, initial, unusedAuthorization);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
    }

    function test_initialAccountCanRetryAnAtomicRotationAndMigrationAfterRejection() public {
        LeanSphincsSigner.Key memory key = _key("retain PQ");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        Core.Signer[] memory next = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        address sender = factory.create(initial);
        LeanAccount account = LeanAccount(payable(sender));
        vm.deal(sender, 1 ether);

        _proveHybrid(sender, key);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        bytes memory rejected = abi.encodeCall(account.setSignersAndMigrate, (next, _each(next), address(counter), ""));
        assertFalse(_senderFrame(sender, 0, rejected));
        assertEq(account.implementation(), address(initialImplementation));
        assertEq(account.updateNonce(), 0);
        _assertSigners(account, initial);

        // A failed batch has not consumed the original authority. The retained PQ claim serves both lists.
        _proveHybrid(sender, key);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(FRAME_ENTRY_POINT);
        account.verifyInitialFrame(initial, 0, _first(initial));
        bytes memory retry = abi.encodeCall(account.setSignersAndMigrate, (next, _each(next), address(frameCode), ""));
        assertTrue(_senderFrame(sender, 0, retry));
        assertEq(account.implementation(), address(frameCode));
        assertEq(account.updateNonce(), 2);
        _assertSigners(account, next);
    }

    function test_framesOnlyRotationThenMigrationTo4337AndBackKeepsTheLivePolicy() public {
        LeanSphincsSigner.Key memory key = _key("rotation");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        address sender = factory.create(initial);
        LeanAccountWith4337 account = LeanAccountWith4337(payable(sender));
        vm.deal(sender, 10 ether);
        bytes32 digest = initialImplementation.migrationHash(sender, address(frames), "", deadline);
        bytes memory unusedAuthorization = _hybrid(aliceKey, key, digest);

        Core.Signer[] memory current = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        _proveHybrid(sender, key);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(account.setSigners, (current, _each(current)))));
        assertEq(account.implementation(), address(initialImplementation));
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, current);
        assertEq(factory.getAddress(initial), sender);

        // Only the current authority is needed to move again and submit an operation through the EntryPoint.
        _proveLeanSphincs(key, 0, _begin(sender));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(Core.migrate, (address(frameCode), ""))));
        assertEq(account.updateNonce(), 2);
        _assertSigners(account, current);
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _by(0, _sphincs(key, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        // Returning to the initial implementation must not revive the initial signer policy.
        op = _op(sender, "", abi.encodeCall(Core.migrate, (address(initialImplementation), "")));
        op.signature = _by(0, _sphincs(key, entryPoint.getUserOpHash(op)));
        _handle(op);
        assertEq(account.implementation(), address(initialImplementation));
        assertEq(account.updateNonce(), 3);
        _proveHybrid(sender, key);
        _assertActivationClosed(LeanAccount(payable(sender)), initial, unusedAuthorization);
        _assertSigners(account, current);
        _proveLeanSphincs(key, 0, _begin(sender));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
    }
}
