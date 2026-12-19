// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC7913P256Verifier} from "@openzeppelin/contracts/utils/cryptography/verifiers/ERC7913P256Verifier.sol";
import {UniversalAccountFactory} from "../src/UniversalAccountFactory.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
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

contract GenericBootloaderTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function _single() private view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
    }

    function _expectedAddress(Core.Signer[] memory initial, uint256 deploymentNonce) private view returns (address) {
        bytes32 salt = bytes32(deploymentNonce);
        bytes memory creation = abi.encodePacked(type(Bootloader).creationCode, abi.encode(initial));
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
        vm.startPrank(address(entryPoint.senderCreator()));
        assertEq(factory.create4337(initial, deploymentNonce), predicted);
        assertEq(factory.create4337(initial, deploymentNonce), predicted);
        vm.stopPrank();
        _assertSigners(Core(predicted), initial);
        assertEq(predicted.codehash, keccak256(type(ERC1967Proxy).runtimeCode));
        assertEq(Core(predicted).updateNonce(), 0);
    }

    function test_predictionIndependentOfChainAndEntryPointAvailability() public {
        Core.Signer[] memory initial = _hybridSigners(alice, _key("same"));
        address predicted = factory.getAddress(initial, 0);
        vm.chainId(block.chainid + 1);
        vm.etch(address(entryPoint), "");
        vm.etch(address(implementation), "");
        assertEq(factory.getAddress(initial, 0), predicted);
        vm.expectRevert();
        factory.create4337(initial, 0);
        assertEq(predicted.code.length, 0);
    }

    function test_untrustedDeployersCannotSelectEitherRoute() public {
        Core.Signer[] memory initial = _single();
        address predicted = factory.getAddress(initial, 0);
        vm.expectRevert(UniversalAccountFactory.NotSenderCreator.selector);
        factory.create4337(initial, 0);
        vm.expectRevert(UniversalAccountFactory.NotFrameEntryPoint.selector);
        factory.createNative(initial, 0);
        assertEq(predicted.code.length, 0);
    }

    function test_proxyRouteRejectsAnExistingDelegation() public {
        Core.Signer[] memory initial = _single();
        address predicted = factory.getAddress(initial, 0);
        vm.etch(predicted, abi.encodePacked(hex"ef0100", address(implementation)));
        vm.expectRevert(UniversalAccountFactory.UnexpectedAccountCode.selector);
        factory.createWithSig(initial, 0, block.timestamp, "");
    }

    function test_relayAuthorizationBindsChainCredentialsIndexAndExpiry() public {
        Core.Signer[] memory initial = _single();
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
        bytes memory proof = _pack(_ecdsa(aliceKey, digest));
        vm.expectRevert(UniversalAccountFactory.InvalidAuthorization.selector);
        factory.createWithSig(initial, 1, deadline, proof);
        initial[0].key = abi.encodePacked(recipient);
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
        _assertSigners(Core(predicted), initial);
    }

    function test_deployedProxyCanRetryMigrationAfterIncompatibleOrNestedSetup() public {
        Core.Signer[] memory initial = _single();
        PackedUserOperation memory op = _deployOp(initial, 0, "");
        vm.deal(op.sender, 1 ether);
        op.signature = _pack(_ecdsa(aliceKey, entryPoint.getUserOpHash(op)));
        _handle(op);
        Core account = Core(op.sender);
        SetupWallet wallet = new SetupWallet();
        address wrong = address(new DifferentLayout());
        vm.startPrank(op.sender);
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidImplementation.selector, wrong));
        account.migrate(wrong, "");
        vm.expectRevert(Core.SignersChanged.selector);
        account.migrate(address(wallet), abi.encodeCall(wallet.changePolicy, ()));
        vm.expectRevert(Core.UpdateNonceChanged.selector);
        account.migrate(address(wallet), abi.encodeCall(wallet.nestedMigration, (address(implementation))));
        assertEq(account.updateNonce(), 0);
        account.migrate(address(wallet), abi.encodeCall(wallet.setup, (42)));
        vm.stopPrank();
        assertEq(account.updateNonce(), 1);
        assertEq(SetupWallet(payable(op.sender)).setting(), 42);
        _assertSigners(account, initial);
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
        PackedUserOperation memory op = _deployOp(list, 0, "");
        vm.deal(op.sender, 1 ether);
        bytes32 digest = entryPoint.getUserOpHash(op);
        bytes memory a = _ecdsa(aliceKey, digest);
        bytes memory b = _ecdsa(bobKey, digest);
        bytes memory c = _ecdsa(carterKey, digest);
        op.signature = _pack(a, b);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _pack(a, c, b);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(op.sender.code.length, 0);
        op.signature = _pack(a, b, c);
        _handle(op);
        _assertSigners(Core(op.sender), list);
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
    }

    function test_plainERC7913WithoutFrameMappingCannotInitializeDualAccount() public {
        (uint256 x, uint256 y) = vm.publicKeyP256(aliceKey);
        Core.Signer[] memory list = new Core.Signer[](1);
        list[0] = _signer(IVerifier(address(new ERC7913P256Verifier())), abi.encode(x, y));
        address predicted = factory.getAddress(list, 0);
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectPartialRevert(Core.InvalidKey.selector);
        factory.create4337(list, 0);
        assertEq(predicted.code.length, 0);
    }
}
