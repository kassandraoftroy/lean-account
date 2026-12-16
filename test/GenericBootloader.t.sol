// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {ERC7913P256Verifier} from "@openzeppelin/contracts/utils/cryptography/verifiers/ERC7913P256Verifier.sol";
import {UniversalAccountFactory} from "../src/UniversalAccountFactory.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {IPortableAccountCore as Core, SIGNER_STORAGE} from "../src/interfaces/IPortableAccountCore.sol";
import {IPortableImplementation} from "../src/interfaces/IPortableImplementation.sol";
import {IVerifier} from "../src/interfaces/IVerifier.sol";
import {PortableAccountCore} from "../src/PortableAccountCore.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

/// A verifier with ERC-7913 alone: P-256, with the public key the id commits to at the start of the signature.
contract P256ByHash is IERC7913SignatureVerifier {
    ERC7913P256Verifier private immutable P256_VERIFIER = new ERC7913P256Verifier();

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (key.length != 32 || signature.length < 64 || keccak256(signature[:64]) != bytes32(key)) return 0xffffffff;
        return P256_VERIFIER.verify(signature[:64], hash, signature[64:]);
    }
}

/// Test destination with no native transport requirements.
contract SetupWallet is PortableAccountCore, IPortableImplementation {
    uint256 public setting;

    function checkSigners(Signer[] calldata) external pure returns (bytes32) {
        return SIGNER_STORAGE;
    }

    function setup(uint256 value) external onlySelf {
        require(updateNonce() == 1);
        setting = value;
    }

    function changePolicy() external onlySelf {
        _replaceSigners(new Signer[](0));
    }

    function nestedMigration(address destination) external onlySelf {
        this.migrate(destination, "");
    }

    function _authorizeMigration() internal view override onlySelf {}
}

contract DifferentLayout is IPortableImplementation {
    function checkSigners(Core.Signer[] calldata) external pure returns (bytes32) {
        return keccak256("different.layout");
    }
}

contract GenericBootloaderTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function _single() private view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
    }

    function test_addressCommitsToBootstrapCodeAndOrderedVerifierKeyPairs() public {
        Core.Signer[] memory initial = new Core.Signer[](2);
        initial[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        initial[1] = _signer(leanSphincsVerifier, _publicKey(_key("generic")));
        bytes32 salt = keccak256(abi.encode(initial));
        bytes memory creation =
            abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(initialImplementation), ""));
        bytes32 hash = keccak256(abi.encodePacked(hex"ff", address(factory), salt, keccak256(creation)));
        address predicted = factory.getAddress(initial);
        assertEq(predicted, address(uint160(uint256(hash))));
        assertEq(predicted.code.length, 0);
        (initial[0], initial[1]) = (initial[1], initial[0]);
        assertNotEq(factory.getAddress(initial), predicted);
        (initial[0], initial[1]) = (initial[1], initial[0]);
        initial[0] = _signer(ecdsaVerifier, abi.encodePacked(recipient));
        assertNotEq(factory.getAddress(initial), predicted);
        initial[0] = _signer(new EcdsaVerifier(), abi.encodePacked(alice));
        assertNotEq(factory.getAddress(initial), predicted);
        initial[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        assertEq(factory.getAddress(initial), predicted);
        initial[0].config = bytes12(uint96(1));
        assertNotEq(factory.getAddress(initial), predicted);
    }

    function test_sameRecipeOnAnotherChainWithoutEntryPointOrFrameOpcodes() public {
        Core.Signer[] memory initial = _hybridSigners(alice, _key("same"));
        uint256 before = vm.snapshotState();
        UniversalAccountFactory first = new UniversalAccountFactory{salt: 0}(frameHelper);
        address predicted = first.getAddress(initial);
        address original = address(first.initialImplementation());
        bytes32 codeHash = original.codehash;
        assertEq(first.create(initial), predicted);
        assertTrue(vm.revertToState(before));

        vm.chainId(block.chainid + 1);
        vm.etch(address(entryPoint), "");
        UniversalAccountFactory second = new UniversalAccountFactory{salt: 0}(frameHelper);
        assertEq(address(first), address(second));
        assertEq(original, address(second.initialImplementation()));
        assertEq(original.codehash, codeHash);
        assertEq(second.getAddress(initial), predicted);
        assertEq(second.create(initial), predicted);
    }

    function test_anyoneCanStoreOnlyTheCommittedListAtItsExactProxy() public {
        Core.Signer[] memory initial = _single();
        vm.expectRevert(Core.NotPortableAccount.selector);
        initialImplementation.initializeProxy(initial);
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        new ERC1967Proxy(
            address(initialImplementation), abi.encodeCall(initialImplementation.initializeProxy, (initial))
        );
        vm.prank(recipient);
        LeanAccount boot = LeanAccount(payable(factory.deploy(keccak256(abi.encode(initial)))));
        assertEq(boot.implementation(), address(initialImplementation));
        assertEq(initialImplementation.signers().length, 0);
        assertEq(boot.signers().length, 0);
        Core.Signer[] memory other = _single();
        other[0] = _signer(ecdsaVerifier, abi.encodePacked(recipient));
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        boot.initializeProxy(other);
        vm.prank(address(boot));
        vm.expectRevert(Core.NotPortableAccount.selector);
        boot.initialize(other, new bytes[](1));
        vm.prank(recipient);
        boot.initializeProxy(initial);
        boot.initializeProxy(initial);
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        boot.initializeProxy(other);
        _assertSigners(boot, initial);
        assertEq(boot.updateNonce(), 0);
        vm.expectRevert(Core.NotSelf.selector);
        boot.migrate(address(implementation), "");
        assertEq(factory.create(initial), address(boot));
    }

    function test_prefundedHybridDeploymentKeepsBalanceAndReportsStateFootprint() public {
        Core.Signer[] memory initial = _hybridSigners(alice, _key("prefunded"));
        address account = factory.getAddress(initial);
        vm.deal(account, 1 ether);
        vm.record();
        assertEq(factory.deploy(keccak256(abi.encode(initial))), account);
        (, bytes32[] memory writes) = vm.accesses(account);
        uint256 slots;
        for (uint256 i; i < writes.length; ++i) {
            if (vm.load(account, writes[i]) == 0) continue;
            uint256 j;
            while (j < i && writes[j] != writes[i]) ++j;
            if (j == i) ++slots;
        }
        assertEq(slots, 1);
        assertEq(Core(account).signers().length, 0);
        emit log_named_uint("hybrid proxy nonzero slots before initialization", slots);
        emit log_named_uint("hybrid proxy runtime bytes", account.code.length);
        assertEq(account.balance, 1 ether);
        LeanAccount(payable(account)).initializeProxy(initial);
        _assertSigners(Core(account), initial);
    }

    /// Three signers in the list: the signature names one of them, and that one alone signs.
    function test_anyOneOfThreeCustomSignersAuthorizes() public {
        vm.etch(address(ecdsaVerifier), "");
        vm.etch(address(leanSphincsVerifier), "");
        EcdsaVerifier custom = new EcdsaVerifier();
        (address bob,) = makeAddrAndKey("bob");
        (address carter, uint256 carterKey) = makeAddrAndKey("carter");
        Core.Signer[] memory list = new Core.Signer[](3);
        list[0] = _signer(custom, abi.encodePacked(alice));
        list[1] = _signer(custom, abi.encodePacked(bob));
        list[2] = _signer(custom, abi.encodePacked(carter));
        address account = factory.getAddress(list);
        address target = address(implementation);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = initialImplementation.migrationHash(account, target, "", deadline);
        bytes memory c = _ecdsa(carterKey, digest);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline, _by(1, c));
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline, _by(3, c));
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline, c);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline, "");
        assertEq(factory.createAndMigrate(list, target, "", deadline, _by(2, c)), account);
        _assertSigners(Core(account), list);
    }

    /// The same three keys as one AllOf signer: every one of them signs, in the order of the members.
    function test_allOfThreeCustomKeysRequiresEveryProofInOrder() public {
        vm.etch(address(ecdsaVerifier), "");
        vm.etch(address(leanSphincsVerifier), "");
        EcdsaVerifier custom = new EcdsaVerifier();
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        (address carter, uint256 carterKey) = makeAddrAndKey("carter");
        bytes memory members = bytes.concat(
            _member(custom, abi.encodePacked(alice)),
            _member(custom, abi.encodePacked(bob)),
            _member(custom, abi.encodePacked(carter))
        );
        Core.Signer[] memory list = new Core.Signer[](1);
        list[0] = _allOfSigner(members);
        address account = factory.getAddress(list);
        address target = address(implementation);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = initialImplementation.migrationHash(account, target, "", deadline);
        bytes memory a = _ecdsa(aliceKey, digest);
        bytes memory b = _ecdsa(bobKey, digest);
        bytes memory c = _ecdsa(carterKey, digest);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline, _by(0, _allOf(members, _pack(a, b))));
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline, _by(0, _allOf(members, _pack(a, c, b))));
        assertEq(factory.createAndMigrate(list, target, "", deadline, _by(0, _allOf(members, _pack(a, b, c)))), account);
        _assertSigners(Core(account), list);
    }

    function test_pqOnlyCreationWithoutEcdsa() public {
        vm.etch(address(ecdsaVerifier), "");
        LeanSphincsSigner.Key memory key = _key("pq-only");
        Core.Signer[] memory list = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        address predicted = factory.getAddress(list);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 hash = initialImplementation.migrationHash(predicted, address(implementation), "", deadline);
        factory.createAndMigrate(list, address(implementation), "", deadline, _by(0, _sphincs(key, hash)));
        assertEq(LeanAccount(payable(predicted)).implementation(), address(implementation));
        _assertSigners(Core(predicted), list);
    }

    function test_genericRegistrationRejectsEmptyInvalidAndDuplicateRecords() public {
        vm.expectRevert(Core.NoSigners.selector);
        factory.getAddress(new Core.Signer[](0));
        Core.Signer[] memory list = _single();
        list[0].authenticator = recipient;
        vm.expectRevert(abi.encodeWithSelector(Core.NotAVerifier.selector, recipient));
        factory.getAddress(list);
        list[0] = _signer(new EcdsaVerifier(), "");
        vm.expectPartialRevert(Core.InvalidKey.selector);
        factory.getAddress(list);
        list = new Core.Signer[](2);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        list[1] = list[0];
        vm.expectPartialRevert(Core.DuplicateSigner.selector);
        factory.getAddress(list);
        vm.expectPartialRevert(Core.DuplicateSigner.selector);
        factory.create(list);
    }

    function test_plainERC7913WorksWithCompatibleWalletOnly() public {
        vm.etch(address(ecdsaVerifier), "");
        vm.etch(address(leanSphincsVerifier), "");
        (uint256 x, uint256 y) = vm.publicKeyP256(aliceKey);
        bytes memory publicKey = abi.encode(x, y);
        Core.Signer[] memory list = new Core.Signer[](1);
        list[0] = Core.Signer({id: keccak256(publicKey), config: 0, authenticator: address(new P256ByHash())});
        address predicted = factory.getAddress(list);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = initialImplementation.migrationHash(predicted, address(implementation), "", deadline);
        (bytes32 r, bytes32 s) = vm.signP256(aliceKey, digest);
        if (uint256(s) > P256.N / 2) s = bytes32(P256.N - uint256(s));
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(
            list, address(implementation), "", deadline, _by(0, bytes.concat(publicKey, abi.encode(r, bytes32(0))))
        );
        // The proof succeeds. Only the destination's native-claim check rejects this key.
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidImplementation.selector, address(implementation)));
        factory.createAndMigrate(
            list, address(implementation), "", deadline, _by(0, bytes.concat(publicKey, abi.encode(r, s)))
        );
        assertEq(predicted.code.length, 0);

        address target = address(new SetupWallet());
        digest = initialImplementation.migrationHash(predicted, target, "", deadline);
        (r, s) = vm.signP256(aliceKey, digest);
        if (uint256(s) > P256.N / 2) s = bytes32(P256.N - uint256(s));
        assertEq(
            factory.createAndMigrate(list, target, "", deadline, _by(0, bytes.concat(publicKey, abi.encode(r, s)))),
            predicted
        );
        assertEq(LeanAccount(payable(predicted)).implementation(), target);
        _assertSigners(Core(predicted), list);
    }

    function test_relayHashMatchesWalletTypedData() public view {
        address proxy = factory.getAddress(_single());
        bytes memory data = hex"01020304";
        string memory typedData = string.concat(
            '{"primaryType":"Migrate","types":{"EIP712Domain":[',
            '{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Migrate":[{"name":"bootloader","type":"address"},',
            '{"name":"implementation","type":"address"},{"name":"initData","type":"bytes"},{"name":"deadline","type":"uint256"}]},',
            '"domain":{"name":"Bootloader","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(proxy),
            '"},"message":{"bootloader":"',
            vm.toString(address(initialImplementation)),
            '","implementation":"',
            vm.toString(address(implementation)),
            '","initData":"',
            vm.toString(data),
            '","deadline":123456789}}'
        );
        assertEq(
            initialImplementation.migrationHash(proxy, address(implementation), data, 123456789),
            vm.eip712HashTypedData(typedData)
        );
    }

    function test_directHybridBootWithoutEntryPointOrFrames() public {
        vm.etch(address(entryPoint), "");
        LeanSphincsSigner.Key memory key = _key("relayed");
        Core.Signer[] memory list = _hybridSigners(alice, key);
        address account = factory.getAddress(list);
        uint256 deadline = block.timestamp + 1 days;
        address target = address(implementation);
        bytes32 hash = initialImplementation.migrationHash(account, target, "", deadline);
        bytes memory signatures = _hybrid(aliceKey, key, hash);
        bytes memory oneOfTwo = _by(0, _allOf(_members(alice, key), _pack(_ecdsa(aliceKey, hash))));

        vm.startPrank(bundler);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline, oneOfTwo);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline, _flipped(signatures, signatures.length - 1, 0));
        assertEq(account.code.length, 0);
        assertEq(factory.createAndMigrate(list, target, "", deadline, signatures), account);
        assertEq(LeanAccount(payable(account)).implementation(), address(implementation));
        _assertSigners(Core(account), list);
        assertEq(Core(account).updateNonce(), 1);
        vm.expectRevert(Core.AlreadyInitialized.selector);
        factory.createAndMigrate(list, target, "", deadline, signatures);
        vm.stopPrank();
    }

    function test_authorizationBindsDomainListDeadlineDestinationAndSetup() public {
        Core.Signer[] memory list = _single();
        address account = factory.getAddress(list);
        uint256 deadline = block.timestamp + 1 days;
        address target = address(implementation);
        bytes32 hash = initialImplementation.migrationHash(account, target, "", deadline);
        bytes memory signatures = _by(0, _ecdsa(aliceKey, hash));

        uint256 chainId = block.chainid;
        vm.chainId(chainId + 1);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline, signatures);
        vm.chainId(chainId);

        list[0].authenticator = address(new EcdsaVerifier());
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline, signatures);
        list[0].authenticator = address(ecdsaVerifier);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline + 1, signatures);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, recipient, "", deadline, signatures);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, hex"deadbeef", deadline, signatures);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline, bytes.concat(signatures, hex"00"));

        vm.warp(deadline + 1);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrate(list, target, "", deadline, signatures);
        assertEq(account.code.length, 0);
    }

    function test_canFinishPredeploymentWithSameRelaySignature() public {
        Core.Signer[] memory list = _single();
        uint256 deadline = block.timestamp + 1 hours;
        address target = address(implementation);
        address account = factory.getAddress(list);
        bytes memory signatures =
            _by(0, _ecdsa(aliceKey, initialImplementation.migrationHash(account, target, "", deadline)));
        vm.prank(recipient);
        factory.create(list);
        LeanAccount boot = LeanAccount(payable(account));
        vm.expectRevert(Core.AlreadyInitialized.selector);
        factory.createAndMigrate(list, target, "", deadline, signatures);
        vm.prank(bundler);
        boot.migrateSigned(target, "", deadline, signatures);
        assertEq(boot.implementation(), target);
        assertEq(boot.updateNonce(), 1);
        _assertSigners(boot, list);
    }

    function test_incompatibleDestinationsRollBackCreation() public {
        Core.Signer[] memory list = _single();
        address account = factory.getAddress(list);
        address[3] memory targets = [address(counter), address(_create(list)), address(new DifferentLayout())];
        uint256 deadline = block.timestamp + 1 hours;
        for (uint256 i; i < targets.length; ++i) {
            address target = targets[i];
            bytes32 hash = initialImplementation.migrationHash(account, target, "", deadline);
            bytes memory proofs = _by(0, _ecdsa(aliceKey, hash));
            vm.expectRevert(abi.encodeWithSelector(Core.InvalidImplementation.selector, target));
            factory.createAndMigrate(list, target, "", deadline, proofs);
            assertEq(account.code.length, 0);
        }
    }

    function test_signedSetupCannotRotateOrNestAMigrationAndCanRetry() public {
        Core.Signer[] memory list = _single();
        address account = factory.create(list);
        SetupWallet wallet = new SetupWallet();
        address target = address(wallet);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory setup = abi.encodeCall(wallet.changePolicy, ());
        bytes32 hash = initialImplementation.migrationHash(account, target, setup, deadline);
        LeanAccount boot = LeanAccount(payable(account));
        bytes memory proofs = _by(0, _ecdsa(aliceKey, hash));
        vm.expectRevert(Core.SignersChanged.selector);
        boot.migrateSigned(target, setup, deadline, proofs);
        setup = abi.encodeCall(wallet.nestedMigration, (address(implementation)));
        hash = initialImplementation.migrationHash(account, target, setup, deadline);
        proofs = _by(0, _ecdsa(aliceKey, hash));
        vm.expectRevert(Core.UpdateNonceChanged.selector);
        boot.migrateSigned(target, setup, deadline, proofs);
        assertEq(boot.implementation(), address(initialImplementation));
        assertEq(boot.updateNonce(), 0);
        _assertSigners(boot, list);

        setup = abi.encodeCall(wallet.setup, (42));
        hash = initialImplementation.migrationHash(account, target, setup, deadline);
        proofs = _by(0, _ecdsa(aliceKey, hash));
        vm.prank(recipient);
        boot.migrateSigned(target, setup, deadline, proofs);
        assertEq(boot.implementation(), target);
        assertEq(boot.updateNonce(), 1);
        assertEq(SetupWallet(payable(account)).setting(), 42);
        _assertSigners(boot, list);
    }
}
