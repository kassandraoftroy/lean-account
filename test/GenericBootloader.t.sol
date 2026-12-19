// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC7913P256Verifier} from "@openzeppelin/contracts/utils/cryptography/verifiers/ERC7913P256Verifier.sol";
import {UniversalAccountFactory} from "../src/UniversalAccountFactory.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {IPortableImplementation} from "../src/interfaces/IPortableImplementation.sol";
import {IVerifier} from "../src/interfaces/IVerifier.sol";
import {IPACEKeystore} from "../src/interfaces/IPACEKeystore.sol";
import {PACE_KEYSTORE, PACE_ID} from "../src/libraries/AccountKey.sol";
import {PortableAccountCore} from "../src/PortableAccountCore.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

/// Test destination with no native transport requirements.
contract SetupWallet is PortableAccountCore, IPortableImplementation {
    uint256 public setting;

    function checkSigner(Signer calldata) external pure returns (bytes32) {
        return PACE_ID;
    }

    function setup(uint256 value) external onlySelf {
        require(updateNonce() == 1);
        setting = value;
    }

    function changePolicy() external onlySelf {
        delete _layout().initialized;
    }

    function changeFrameVerifier() external onlySelf {
        // A delegatecall can change even the write guard. The post-setup comparison must catch this.
        IPACEKeystore.Key memory row = PACE_KEYSTORE.readKey(address(this));
        row.proofVerifier = address(0xdead);
        bytes32 slot = keccak256("leanaccount.transient.WritingKey");
        assembly ("memory-safe") {
            tstore(slot, 1)
        }
        PACE_KEYSTORE.setKey(row);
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
        vm.startPrank(address(entryPoint.senderCreator()));
        assertEq(factory.create4337(initial, deploymentNonce), predicted);
        assertEq(factory.create4337(initial, deploymentNonce), predicted);
        vm.stopPrank();
        _assertSigner(Core(predicted), initial);
        assertEq(predicted.codehash, keccak256(type(ERC1967Proxy).runtimeCode));
        assertEq(Core(predicted).updateNonce(), 0);
    }

    function test_predictionIndependentOfChainAndEntryPointAvailability() public {
        LeanSphincsSigner.Key memory key = _key("same");
        Core.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        address predicted = factory.getAddress(initial, 0);
        address senderCreator = address(entryPoint.senderCreator());
        vm.chainId(block.chainid + 1);
        vm.etch(address(entryPoint), "");
        vm.etch(address(implementation), "");
        assertEq(factory.getAddress(initial, 0), predicted);
        vm.prank(senderCreator);
        vm.expectRevert();
        factory.create4337(initial, 0);
        assertEq(predicted.code.length, 0);
    }

    function test_untrustedDeployersCannotSelectEitherRoute() public {
        Core.Signer memory initial = _single();
        address predicted = factory.getAddress(initial, 0);
        vm.expectRevert(UniversalAccountFactory.NotSenderCreator.selector);
        factory.create4337(initial, 0);
        vm.expectRevert(UniversalAccountFactory.NotFrameEntryPoint.selector);
        factory.createNative(initial, 0);
        vm.expectRevert(UniversalAccountFactory.NotFrameEntryPoint.selector);
        factory.createProxyWithFrame(initial, 0);
        assertEq(predicted.code.length, 0);
    }

    function test_proxyRouteRejectsAnExistingDelegation() public {
        Core.Signer memory initial = _single();
        address predicted = factory.getAddress(initial, 0);
        vm.etch(predicted, abi.encodePacked(hex"ef0100", address(implementation)));
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(UniversalAccountFactory.UnexpectedAccountCode.selector);
        factory.create4337(initial, 0);
    }

    function test_deployedProxyCanRetryMigrationAfterIncompatibleOrNestedSetup() public {
        Core.Signer memory initial = _single();
        address predicted = factory.getAddress(initial, 0);
        vm.prank(address(entryPoint.senderCreator()));
        Core account = Core(factory.create4337(initial, 0));
        SetupWallet wallet = new SetupWallet();
        address wrong = address(new DifferentLayout());
        assertEq(PACE_KEYSTORE.readKey(predicted).proofVerifier, SECP256K1_VERIFIER);
        vm.startPrank(predicted);
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidImplementation.selector, wrong));
        account.migrate(wrong, "");
        vm.expectRevert(Core.SignerChanged.selector);
        account.migrate(address(wallet), abi.encodeCall(wallet.changePolicy, ()));
        vm.expectRevert(Core.SignerChanged.selector);
        account.migrate(address(wallet), abi.encodeCall(wallet.changeFrameVerifier, ()));
        assertEq(PACE_KEYSTORE.readKey(predicted).proofVerifier, SECP256K1_VERIFIER);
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
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectPartialRevert(Core.InvalidKey.selector);
        factory.create4337(list, 0);
        assertEq(predicted.code.length, 0);
    }
}
