// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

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

contract OptionalKeyCheckResponse {
    uint256 private immutable MODE;

    constructor(uint256 mode) {
        MODE = mode;
    }

    fallback(bytes calldata) external returns (bytes memory output) {
        if (MODE == 0) revert();
        if (MODE == 1) return hex"00";
        if (MODE == 2) return abi.encode(uint256(2));
        if (MODE == 3) {
            uint256 stop = gasleft() - 40_000;
            while (gasleft() > stop) {}
            return abi.encode(true);
        }
        assembly ("memory-safe") {
            for {} 1 {} {}
        }
    }
}

contract GenericBootloaderTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function _single() private view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
    }

    function _expectedAddress(Core.Signer[] memory initial, uint256 deploymentNonce) private view returns (address) {
        bytes32 salt = keccak256(abi.encode(initial, deploymentNonce));
        bytes memory creation =
            abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(initialImplementation), ""));
        bytes32 hash = keccak256(abi.encodePacked(hex"ff", address(factory), salt, keccak256(creation)));
        return address(uint160(uint256(hash)));
    }

    function test_addressCommitsToBootstrapCodeAndOrderedVerifierKeyPairs() public {
        Core.Signer[] memory initial = _hybridSigners(alice, _key("generic"));
        address predicted = factory.getAddress(initial, 0);
        assertEq(predicted, _expectedAddress(initial, 0));
        assertNotEq(factory.getAddress(initial, 1), predicted);
        assertEq(predicted.code.length, 0);
        (initial[0], initial[1]) = (initial[1], initial[0]);
        assertNotEq(factory.getAddress(initial, 0), predicted);
        (initial[0], initial[1]) = (initial[1], initial[0]);
        initial[0].key = abi.encodePacked(recipient);
        assertNotEq(factory.getAddress(initial, 0), predicted);
        initial[0] = _signer(new EcdsaVerifier(), abi.encodePacked(alice));
        assertNotEq(factory.getAddress(initial, 0), predicted);
    }

    function testFuzz_deploymentNonceMatchesCreate2(uint256 deploymentNonce) public {
        Core.Signer[] memory initial = _single();
        address predicted = factory.getAddress(initial, deploymentNonce);
        assertEq(predicted, _expectedAddress(initial, deploymentNonce));
        assertNotEq(predicted, factory.getAddress(initial, deploymentNonce ^ 1));
        assertEq(factory.create(initial, deploymentNonce), predicted);
        assertEq(factory.getAddress(initial, deploymentNonce), predicted);
        assertEq(factory.create(initial, deploymentNonce), predicted);
        _assertSigners(Core(predicted), initial);
        assertEq(Core(predicted).updateNonce(), 0);
    }

    function test_sameAddressesAcrossChainsInDifferentDeploymentOrders() public {
        Core.Signer[] memory initial = _hybridSigners(alice, _key("same"));
        uint256[5] memory indices = [uint256(42), 7, 0, 1, type(uint256).max];
        address[5] memory predicted;
        uint256 before = vm.snapshotState();
        UniversalAccountFactory first = new UniversalAccountFactory{salt: 0}(frameHelper);
        address original = address(first.initialImplementation());
        bytes32 codeHash = original.codehash;
        for (uint256 i; i < indices.length; ++i) {
            predicted[i] = first.getAddress(initial, indices[i]);
        }
        for (uint256 i; i < indices.length; ++i) {
            assertEq(predicted[i].code.length, 0);
            assertEq(first.create(initial, indices[i]), predicted[i]);
            assertEq(Core(predicted[i]).updateNonce(), 0);
        }
        assertTrue(vm.revertToState(before));

        vm.chainId(block.chainid + 1);
        vm.etch(address(entryPoint), "");
        UniversalAccountFactory second = new UniversalAccountFactory{salt: 0}(frameHelper);
        assertEq(address(first), address(second));
        assertEq(original, address(second.initialImplementation()));
        assertEq(original.codehash, codeHash);
        for (uint256 i = indices.length; i > 0;) {
            --i;
            assertEq(second.getAddress(initial, indices[i]), predicted[i]);
            assertEq(second.create(initial, indices[i]), predicted[i]);
        }
    }

    function test_anyoneCanStoreOnlyTheCommittedListAtItsExactProxy() public {
        Core.Signer[] memory initial = _single();
        vm.expectRevert(Core.NotPortableAccount.selector);
        initialImplementation.initializeProxy(initial, 0);
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        new ERC1967Proxy(
            address(initialImplementation), abi.encodeCall(initialImplementation.initializeProxy, (initial, 0))
        );
        vm.prank(recipient);
        LeanAccount boot = LeanAccount(payable(factory.deploy(keccak256(abi.encode(initial, uint256(0))))));
        assertEq(boot.implementation(), address(initialImplementation));
        assertEq(initialImplementation.signers().length, 0);
        assertEq(factory.create(initial, 0), address(boot));
        assertEq(boot.signers().length, 0);
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        boot.initializeProxy(initial, 1);
        Core.Signer[] memory other = _single();
        other[0].key = abi.encodePacked(recipient);
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        boot.initializeProxy(other, 0);
        vm.prank(address(boot));
        vm.expectRevert(Core.NotPortableAccount.selector);
        boot.initialize(other);
        vm.prank(recipient);
        boot.initializeProxy(initial, 0);
        boot.initializeProxy(initial, 0);
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        boot.initializeProxy(initial, 1);
        vm.expectRevert(LeanAccount.WrongInitialSigners.selector);
        boot.initializeProxy(other, 0);
        _assertSigners(boot, initial);
        assertEq(boot.updateNonce(), 0);
        vm.expectRevert(Core.NotSelf.selector);
        boot.migrate(address(implementation), "");
        assertEq(factory.create(initial, 0), address(boot));
    }

    function test_prefundedHybridDeploymentKeepsBalanceAndReportsStateFootprint() public {
        Core.Signer[] memory initial = _hybridSigners(alice, _key("prefunded"));
        address account = factory.getAddress(initial, 0);
        vm.deal(account, 1 ether);
        vm.record();
        assertEq(factory.deploy(keccak256(abi.encode(initial, uint256(0)))), account);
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
        LeanAccount(payable(account)).initializeProxy(initial, 0);
        _assertSigners(Core(account), initial);
    }

    function test_threeCustomSignersRequireEveryProofInOrder() public {
        vm.etch(address(ecdsaVerifier), "");
        vm.etch(address(leanSphincsVerifier), "");
        EcdsaVerifier custom = new EcdsaVerifier();
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        (address carter, uint256 carterKey) = makeAddrAndKey("carter");
        Core.Signer[] memory list = new Core.Signer[](3);
        list[0] = _signer(custom, abi.encodePacked(alice));
        list[1] = _signer(custom, abi.encodePacked(bob));
        list[2] = _signer(custom, abi.encodePacked(carter));
        address account = factory.getAddress(list, 0);
        address target = address(implementation);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = initialImplementation.migrationHash(account, target, "", deadline);
        bytes memory a = _ecdsa(aliceKey, digest);
        bytes memory b = _ecdsa(bobKey, digest);
        bytes memory c = _ecdsa(carterKey, digest);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(list, 0, target, "", deadline, _pack(a, b));
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(list, 0, target, "", deadline, _pack(a, c, b));
        assertEq(factory.createAndMigrateWithSig(list, 0, target, "", deadline, _pack(a, b, c)), account);
        _assertSigners(Core(account), list);
    }

    function test_pqOnlyCreationWithoutEcdsa() public {
        vm.etch(address(ecdsaVerifier), "");
        LeanSphincsSigner.Key memory key = _key("pq-only");
        Core.Signer[] memory list = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        address predicted = factory.getAddress(list, 0);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 hash = initialImplementation.migrationHash(predicted, address(implementation), "", deadline);
        factory.createAndMigrateWithSig(list, 0, address(implementation), "", deadline, _pack(key.sign(hash, 0)));
        assertEq(LeanAccount(payable(predicted)).implementation(), address(implementation));
        _assertSigners(Core(predicted), list);
    }

    function test_genericRegistrationRejectsEmptyInvalidAndDuplicateRecords() public {
        vm.expectRevert(Core.NoSigners.selector);
        factory.getAddress(new Core.Signer[](0), 0);
        Core.Signer[] memory list = _single();
        list[0].verifier = IVerifier(recipient);
        vm.expectRevert(abi.encodeWithSelector(Core.NotAVerifier.selector, recipient));
        factory.getAddress(list, 0);
        list[0] = _signer(new EcdsaVerifier(), "");
        vm.expectPartialRevert(Core.InvalidKey.selector);
        factory.getAddress(list, 0);
        list = new Core.Signer[](2);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        list[1] = list[0];
        vm.expectPartialRevert(Core.DuplicateSigner.selector);
        factory.getAddress(list, 0);
        vm.expectPartialRevert(Core.DuplicateSigner.selector);
        factory.create(list, 0);
    }

    function test_getAddressRejectsKeysExplicitlyRejectedByDefaultVerifiers() public {
        Core.Signer[] memory list = _single();
        list[0].key = abi.encode(alice);
        vm.expectPartialRevert(Core.InvalidKey.selector);
        factory.getAddress(list, 0);

        list[0].key = abi.encodePacked(alice);
        assertEq(factory.getAddress(list, 0), _expectedAddress(list, 0));

        list[0] = _signer(leanSphincsVerifier, abi.encodePacked(bytes18(keccak256("seed")), bytes18(0)));
        vm.expectPartialRevert(Core.InvalidKey.selector);
        factory.getAddress(list, 0);

        LeanSphincsSigner.Key memory key = _key("valid optional key check");
        list[0] = _signer(leanSphincsVerifier, _publicKey(key));
        assertEq(factory.getAddress(list, 0), _expectedAddress(list, 0));
    }

    function test_optionalKeyCheckIgnoresRevertsAndMalformedResponsesWithoutFixedGasCap() public {
        Core.Signer[] memory list = new Core.Signer[](1);
        for (uint256 mode; mode < 4; ++mode) {
            list[0] = _signer(IVerifier(address(new OptionalKeyCheckResponse(mode))), "a key");
            assertEq(factory.getAddress(list, mode), _expectedAddress(list, mode));
        }
    }

    function test_plainERC7913WorksWithCompatibleWalletOnly() public {
        vm.etch(address(ecdsaVerifier), "");
        vm.etch(address(leanSphincsVerifier), "");
        (uint256 x, uint256 y) = vm.publicKeyP256(aliceKey);
        Core.Signer[] memory list = new Core.Signer[](1);
        list[0] = _signer(IVerifier(address(new ERC7913P256Verifier())), abi.encode(x, y));
        address predicted = factory.getAddress(list, 0);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = initialImplementation.migrationHash(predicted, address(implementation), "", deadline);
        (bytes32 r, bytes32 s) = vm.signP256(aliceKey, digest);
        if (uint256(s) > P256.N / 2) s = bytes32(P256.N - uint256(s));
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(
            list, 0, address(implementation), "", deadline, _pack(abi.encode(r, bytes32(0)))
        );
        // The proof succeeds. Only the destination's native-claim check rejects this key.
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidImplementation.selector, address(implementation)));
        factory.createAndMigrateWithSig(list, 0, address(implementation), "", deadline, _pack(abi.encode(r, s)));
        assertEq(predicted.code.length, 0);

        address target = address(new SetupWallet());
        // A compatible wallet does not make a plain ERC-7913 verifier a Frames adapter.
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidKey.selector, list[0].verifier, list[0].key));
        factory.createAndMigrateWithClaim(list, 0, target, "", deadline);
        assertEq(predicted.code.length, 0);
        digest = initialImplementation.migrationHash(predicted, target, "", deadline);
        (r, s) = vm.signP256(aliceKey, digest);
        if (uint256(s) > P256.N / 2) s = bytes32(P256.N - uint256(s));
        assertEq(factory.createAndMigrateWithSig(list, 0, target, "", deadline, _pack(abi.encode(r, s))), predicted);
        assertEq(LeanAccount(payable(predicted)).implementation(), target);
        _assertSigners(Core(predicted), list);
    }

    function test_relayHashMatchesWalletTypedData() public view {
        address proxy = factory.getAddress(_single(), 0);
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
        uint256 deploymentNonce = 42;
        address account = factory.getAddress(list, deploymentNonce);
        uint256 deadline = block.timestamp + 1 days;
        address target = address(implementation);
        bytes32 hash = initialImplementation.migrationHash(account, target, "", deadline);
        bytes memory signatures = _hybrid(aliceKey, key, hash);

        vm.startPrank(bundler);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(list, deploymentNonce, target, "", deadline, _pack(_ecdsa(aliceKey, hash)));
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(
            list, deploymentNonce, target, "", deadline, _flipped(signatures, signatures.length - 1, 0)
        );
        assertEq(account.code.length, 0);
        assertEq(factory.createAndMigrateWithSig(list, deploymentNonce, target, "", deadline, signatures), account);
        assertEq(factory.create(list, deploymentNonce), account);
        assertEq(LeanAccount(payable(account)).implementation(), address(implementation));
        _assertSigners(Core(account), list);
        assertEq(Core(account).updateNonce(), 1);
        vm.expectRevert(Core.AlreadyInitialized.selector);
        factory.createAndMigrateWithSig(list, deploymentNonce, target, "", deadline, signatures);
        vm.stopPrank();
    }

    function test_signedInstallationIsBoundToTheSelectedIndex() public {
        Core.Signer[] memory list = _single();
        uint256 deploymentNonce = 7;
        address account = factory.getAddress(list, deploymentNonce);
        address other = factory.getAddress(list, 0);
        address target = address(implementation);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory signatures =
            _pack(_ecdsa(aliceKey, initialImplementation.migrationHash(account, target, "", deadline)));

        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(list, 0, target, "", deadline, signatures);
        assertEq(other.code.length, 0);
        assertEq(factory.create(list, 0), other);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        LeanAccount(payable(other)).migrateSigned(target, "", deadline, signatures);

        assertEq(factory.deploy(keccak256(abi.encode(list, deploymentNonce))), account);
        LeanAccount boot = LeanAccount(payable(account));
        vm.expectRevert(Core.AlreadyInitialized.selector);
        factory.createAndMigrateWithSig(list, deploymentNonce, target, "", deadline, signatures);
        vm.expectRevert(Core.NoSigners.selector);
        boot.migrateSigned(target, "", deadline, signatures);
        boot.initializeProxy(list, deploymentNonce);
        boot.migrateSigned(target, "", deadline, signatures);
        assertEq(boot.implementation(), target);
        assertEq(boot.updateNonce(), 1);
        assertEq(Core(other).updateNonce(), 0);
        assertEq(LeanAccount(payable(other)).implementation(), address(initialImplementation));
    }

    function test_authorizationBindsDomainListDeadlineDestinationAndSetup() public {
        Core.Signer[] memory list = _single();
        address account = factory.getAddress(list, 0);
        uint256 deadline = block.timestamp + 1 days;
        address target = address(implementation);
        bytes32 hash = initialImplementation.migrationHash(account, target, "", deadline);
        bytes memory signatures = _pack(_ecdsa(aliceKey, hash));

        uint256 chainId = block.chainid;
        vm.chainId(chainId + 1);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(list, 0, target, "", deadline, signatures);
        vm.chainId(chainId);

        list[0].verifier = new EcdsaVerifier();
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(list, 0, target, "", deadline, signatures);
        list[0].verifier = ecdsaVerifier;
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(list, 0, target, "", deadline + 1, signatures);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(list, 0, recipient, "", deadline, signatures);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(list, 0, target, hex"deadbeef", deadline, signatures);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(list, 0, target, "", deadline, bytes.concat(signatures, hex"00"));

        vm.warp(deadline + 1);
        vm.expectRevert(LeanAccount.InvalidAuthorization.selector);
        factory.createAndMigrateWithSig(list, 0, target, "", deadline, signatures);
        assertEq(account.code.length, 0);
    }

    function test_canFinishPredeploymentWithSameRelaySignature() public {
        Core.Signer[] memory list = _single();
        uint256 deadline = block.timestamp + 1 hours;
        address target = address(implementation);
        address account = factory.getAddress(list, 0);
        bytes memory signatures =
            _pack(_ecdsa(aliceKey, initialImplementation.migrationHash(account, target, "", deadline)));
        vm.prank(recipient);
        factory.create(list, 0);
        LeanAccount boot = LeanAccount(payable(account));
        vm.expectRevert(Core.AlreadyInitialized.selector);
        factory.createAndMigrateWithSig(list, 0, target, "", deadline, signatures);
        vm.prank(bundler);
        boot.migrateSigned(target, "", deadline, signatures);
        assertEq(boot.implementation(), target);
        assertEq(boot.updateNonce(), 1);
        _assertSigners(boot, list);
    }

    function test_incompatibleDestinationsRollBackCreation() public {
        Core.Signer[] memory list = _single();
        address account = factory.getAddress(list, 0);
        address[3] memory targets = [address(counter), address(_create(list)), address(new DifferentLayout())];
        uint256 deadline = block.timestamp + 1 hours;
        for (uint256 i; i < targets.length; ++i) {
            address target = targets[i];
            bytes32 hash = initialImplementation.migrationHash(account, target, "", deadline);
            bytes memory proofs = _pack(_ecdsa(aliceKey, hash));
            vm.expectRevert(abi.encodeWithSelector(Core.InvalidImplementation.selector, target));
            factory.createAndMigrateWithSig(list, 0, target, "", deadline, proofs);
            assertEq(account.code.length, 0);
        }
    }

    function test_signedSetupCannotRotateOrNestAMigrationAndCanRetry() public {
        Core.Signer[] memory list = _single();
        address account = factory.create(list, 0);
        SetupWallet wallet = new SetupWallet();
        address target = address(wallet);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory setup = abi.encodeCall(wallet.changePolicy, ());
        bytes32 hash = initialImplementation.migrationHash(account, target, setup, deadline);
        LeanAccount boot = LeanAccount(payable(account));
        bytes memory proofs = _pack(_ecdsa(aliceKey, hash));
        vm.expectRevert(Core.SignersChanged.selector);
        boot.migrateSigned(target, setup, deadline, proofs);
        setup = abi.encodeCall(wallet.nestedMigration, (address(implementation)));
        hash = initialImplementation.migrationHash(account, target, setup, deadline);
        proofs = _pack(_ecdsa(aliceKey, hash));
        vm.expectRevert(Core.UpdateNonceChanged.selector);
        boot.migrateSigned(target, setup, deadline, proofs);
        assertEq(boot.implementation(), address(initialImplementation));
        assertEq(boot.updateNonce(), 0);
        _assertSigners(boot, list);

        setup = abi.encodeCall(wallet.setup, (42));
        hash = initialImplementation.migrationHash(account, target, setup, deadline);
        proofs = _pack(_ecdsa(aliceKey, hash));
        vm.prank(recipient);
        boot.migrateSigned(target, setup, deadline, proofs);
        assertEq(boot.implementation(), target);
        assertEq(boot.updateNonce(), 1);
        assertEq(SetupWallet(payable(account)).setting(), 42);
        _assertSigners(boot, list);
    }
}
