// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {ERC7913P256Verifier} from "@openzeppelin/contracts/utils/cryptography/verifiers/ERC7913P256Verifier.sol";
import {UniversalAccountFactory} from "../src/UniversalAccountFactory.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {IPortableAccountCore as Core, SIGNER_STORAGE} from "../src/interfaces/IPortableAccountCore.sol";
import {IPortableImplementation} from "../src/interfaces/IPortableImplementation.sol";
import {IVerifier} from "../src/interfaces/IVerifier.sol";
import {KEY_SLOT} from "../src/libraries/AccountKey.sol";
import {PortableAccountCore} from "../src/PortableAccountCore.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

/// Test destination with no native transport requirements.
contract SetupWallet is PortableAccountCore, IPortableImplementation {
    uint256 public setting;

    function checkSigner(Signer calldata) external pure returns (bytes32) {
        return SIGNER_STORAGE;
    }

    function setup(uint256 value) external onlySelf {
        require(updateNonce() == 1);
        setting = value;
    }

    function changePolicy() external onlySelf {
        delete _layout().adapter;
    }

    function changeFrameVerifier() external onlySelf {
        // Change just the last bit of the 20-byte verifier, preserving the length and key.
        assembly ("memory-safe") {
            sstore(KEY_SLOT, xor(sload(KEY_SLOT), shl(96, 1)))
        }
    }

    function nestedMigration(address destination) external onlySelf {
        this.migrate(destination, "");
    }

    function _authorizeMigration() internal view override onlySelf {}
}

contract DifferentLayout is IPortableImplementation {
    function checkSigner(Core.Signer calldata) external pure returns (bytes32) {
        return keccak256("old layout");
    }
}

contract GenericBootloaderTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function _single() private view returns (Core.Signer memory list) {
        list = _signer(ecdsaVerifier, abi.encodePacked(alice));
    }

    function _expectedAddress(Core.Signer memory initial, uint256 deploymentNonce) private view returns (address) {
        bytes32 salt = bytes32(deploymentNonce);
        bytes memory creation = abi.encodePacked(type(Bootloader).creationCode, abi.encode(initial));
        bytes32 hash = keccak256(abi.encodePacked(hex"ff", address(factory), salt, keccak256(creation)));
        return address(uint160(uint256(hash)));
    }

    function test_addressCommitsToBootstrapCodeAndVerifierKeyPair() public {
        Core.Signer memory initial = _single();
        address predicted = factory.getAddress(initial, 0);
        assertEq(predicted, _expectedAddress(initial, 0));
        assertNotEq(factory.getAddress(initial, 1), predicted);
        assertEq(predicted.code.length, 0);
        initial.key = abi.encodePacked(recipient);
        assertNotEq(factory.getAddress(initial, 0), predicted);
        initial = _signer(new EcdsaVerifier(), abi.encodePacked(alice));
        assertNotEq(factory.getAddress(initial, 0), predicted);
    }

    function testFuzz_deploymentNonceMatchesCreate2(uint256 deploymentNonce) public {
        Core.Signer memory initial = _single();
        address predicted = factory.getAddress(initial, deploymentNonce);
        assertEq(predicted, _expectedAddress(initial, deploymentNonce));
        assertNotEq(predicted, factory.getAddress(initial, deploymentNonce ^ 1));
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory proof = _ecdsa(aliceKey, factory.deploymentHash(predicted, deadline));
        assertEq(factory.createWithSig(initial, deploymentNonce, deadline, proof), predicted);
        assertEq(factory.createWithSig(initial, deploymentNonce, deadline, proof), predicted);
        _assertSigner(Core(predicted), initial);
        assertEq(predicted.codehash, keccak256(type(ERC1967Proxy).runtimeCode));
        assertEq(Core(predicted).updateNonce(), 0);
    }

    function test_predictionIndependentOfChainAndEntryPointAvailability() public {
        LeanSphincsSigner.Key memory key = _key("same");
        Core.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        address predicted = factory.getAddress(initial, 0);
        vm.chainId(block.chainid + 1);
        vm.etch(address(entryPoint), "");
        vm.etch(address(implementation), "");
        assertEq(factory.getAddress(initial, 0), predicted);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory proof = key.sign(factory.deploymentHash(predicted, deadline), 0);
        vm.expectRevert();
        factory.createWithSig(initial, 0, deadline, proof);
        assertEq(predicted.code.length, 0);
    }

    function test_untrustedDeployersCannotSelectEitherRoute() public {
        Core.Signer memory initial = _single();
        address predicted = factory.getAddress(initial, 0);
        vm.expectRevert(UniversalAccountFactory.InvalidAuthorization.selector);
        factory.createWithSig(initial, 0, block.timestamp, "");
        vm.expectRevert(UniversalAccountFactory.NotFrameEntryPoint.selector);
        factory.createNative(initial, 0);
        assertEq(predicted.code.length, 0);
    }

    function test_proxyRouteRejectsAnExistingDelegation() public {
        Core.Signer memory initial = _single();
        address predicted = factory.getAddress(initial, 0);
        vm.etch(predicted, abi.encodePacked(hex"ef0100", address(implementation)));
        vm.expectRevert(UniversalAccountFactory.UnexpectedAccountCode.selector);
        factory.createWithSig(initial, 0, block.timestamp, "");
    }

    function test_relayAuthorizationBindsChainCredentialsIndexAndExpiry() public {
        Core.Signer memory initial = _single();
        address predicted = factory.getAddress(initial, 0);
        uint256 chain = vm.getChainId();
        uint256 deadline = vm.getBlockTimestamp() + 1 hours;
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("UniversalAccountFactory"),
                keccak256("1"),
                chain,
                address(factory)
            )
        );
        bytes32 message = keccak256(
            abi.encode(
                keccak256("Deploy4337(address account,address implementation,uint256 deadline)"),
                predicted,
                address(implementation),
                deadline
            )
        );
        bytes32 digest = keccak256(abi.encodePacked(hex"1901", domain, message));
        assertEq(factory.deploymentHash(predicted, deadline), digest);
        bytes memory proof = _ecdsa(aliceKey, digest);
        vm.expectRevert(UniversalAccountFactory.InvalidAuthorization.selector);
        factory.createWithSig(initial, 1, deadline, proof);
        initial.key = abi.encodePacked(recipient);
        vm.expectRevert(UniversalAccountFactory.InvalidAuthorization.selector);
        factory.createWithSig(initial, 0, deadline, proof);
        initial = _single();
        vm.expectRevert(UniversalAccountFactory.InvalidAuthorization.selector);
        factory.createWithSig(initial, 0, deadline + 1, proof);
        vm.chainId(chain + 1);
        vm.expectRevert(UniversalAccountFactory.InvalidAuthorization.selector);
        factory.createWithSig(initial, 0, deadline, proof);
        vm.chainId(chain);
        vm.warp(deadline + 1);
        vm.expectRevert(UniversalAccountFactory.InvalidAuthorization.selector);
        factory.createWithSig(initial, 0, deadline, proof);
        assertEq(predicted.code.length, 0);
        vm.warp(deadline);
        vm.prank(recipient);
        assertEq(factory.createWithSig(initial, 0, deadline, proof), predicted);
        _assertSigner(Core(predicted), initial);
    }

    function test_deployedProxyCanRetryMigrationAfterIncompatibleOrNestedSetup() public {
        Core.Signer memory initial = _single();
        address predicted = factory.getAddress(initial, 0);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory proof = _ecdsa(aliceKey, factory.deploymentHash(predicted, deadline));
        Core account = Core(factory.createWithSig(initial, 0, deadline, proof));
        SetupWallet wallet = new SetupWallet();
        address wrong = address(new DifferentLayout());
        bytes32 header = vm.load(predicted, KEY_SLOT);
        assertEq(address(bytes20(header)), SECP256K1_VERIFIER);
        vm.startPrank(predicted);
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidImplementation.selector, wrong));
        account.migrate(wrong, "");
        vm.expectRevert(Core.SignerChanged.selector);
        account.migrate(address(wallet), abi.encodeCall(wallet.changePolicy, ()));
        vm.expectRevert(Core.SignerChanged.selector);
        account.migrate(address(wallet), abi.encodeCall(wallet.changeFrameVerifier, ()));
        assertEq(vm.load(predicted, KEY_SLOT), header);
        vm.expectRevert(Core.UpdateNonceChanged.selector);
        account.migrate(address(wallet), abi.encodeCall(wallet.nestedMigration, (address(implementation))));
        assertEq(account.updateNonce(), 0);
        account.migrate(address(wallet), abi.encodeCall(wallet.setup, (42)));
        vm.stopPrank();
        assertEq(account.updateNonce(), 1);
        assertEq(SetupWallet(payable(predicted)).setting(), 42);
        _assertSigner(account, initial);
    }

    function test_genericRegistrationRejectsInvalidRecords() public {
        Core.Signer memory list = _single();
        list.verifier = IVerifier(recipient);
        vm.expectRevert(abi.encodeWithSelector(Core.NotAVerifier.selector, recipient));
        factory.getAddress(list, 0);
        list = _signer(new EcdsaVerifier(), "");
        vm.expectPartialRevert(Core.InvalidKey.selector);
        factory.getAddress(list, 0);
    }

    function test_plainERC7913WithoutFrameMappingCannotInitializeDualAccount() public {
        (uint256 x, uint256 y) = vm.publicKeyP256(aliceKey);
        Core.Signer memory list = _signer(IVerifier(address(new ERC7913P256Verifier())), abi.encode(x, y));
        address predicted = factory.getAddress(list, 0);
        uint256 deadline = block.timestamp + 1 hours;
        (bytes32 r, bytes32 s) = vm.signP256(aliceKey, factory.deploymentHash(predicted, deadline));
        if (uint256(s) > P256.N / 2) s = bytes32(P256.N - uint256(s));
        vm.expectPartialRevert(Core.InvalidKey.selector);
        factory.createWithSig(list, 0, deadline, abi.encode(r, s));
        assertEq(predicted.code.length, 0);
    }
}
