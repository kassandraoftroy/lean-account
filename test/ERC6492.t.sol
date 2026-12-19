// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {UniversalAccountFactory} from "../src/UniversalAccountFactory.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {Setup} from "./utils/Setup.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";

bytes32 constant ERC6492_SUFFIX = 0x6492649264926492649264926492649264926492649264926492649264926492;

contract ERC6492Checker {
    function isValidSig(address signer, bytes32 hash, bytes calldata signature) external returns (bool) {
        if (signature.length >= 32 && bytes32(signature[signature.length - 32:]) == ERC6492_SUFFIX) {
            (address factory, bytes memory factoryCalldata, bytes memory wrapped) =
                abi.decode(signature[:signature.length - 32], (address, bytes, bytes));
            if (signer.code.length == 0) Address.functionCall(factory, factoryCalldata);
            return IERC1271(signer).isValidSignature(hash, wrapped) == IERC1271.isValidSignature.selector;
        }
        return IERC1271(signer).isValidSignature(hash, signature) == IERC1271.isValidSignature.selector;
    }
}

contract ERC6492Test is Setup {
    bytes32 constant HASH = keccak256("application message");

    function _messageHash(address account, bytes32 hash) private view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("LeanAccount"),
                keccak256("1"),
                block.chainid,
                account
            )
        );
        bytes32 message = keccak256(abi.encode(keccak256("AccountMessage(bytes32 hash)"), hash));
        return keccak256(abi.encodePacked(hex"1901", domain, message));
    }

    /// The checker relays a separate authorization to deploy the 4337 account.
    function _wrap(LeanSphincsSigner.Key memory key, uint256 index, bytes memory proof)
        private
        view
        returns (bytes memory)
    {
        Core.Signer[] memory list = _hybridSigners(alice, key);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = factory.deploymentHash(factory.getAddress(list, index), deadline);
        bytes memory deployment =
            abi.encodeCall(factory.createWithSig, (list, index, deadline, _hybrid(aliceKey, key, digest)));
        return abi.encodePacked(abi.encode(address(factory), deployment, proof), ERC6492_SUFFIX);
    }

    function test_counterfactualHybridSignatureVerifiesThroughFactoryDeployment() public {
        LeanSphincsSigner.Key memory key = _key("counterfactual");
        Core.Signer[] memory list = _hybridSigners(alice, key);
        address predicted = factory.getAddress(list, 0);
        bytes32 digest = _messageHash(predicted, HASH);
        bytes memory proof = _hybrid(aliceKey, key, digest);
        bytes memory wrapped = _wrap(key, 0, proof);
        ERC6492Checker checker = new ERC6492Checker();

        assertEq(predicted.code.length, 0);
        assertTrue(checker.isValidSig(predicted, HASH, wrapped));
        assertGt(predicted.code.length, 0);
        assertEq(LeanAccountWith4337(payable(predicted)).messageHash(HASH), digest);
        assertTrue(checker.isValidSig(predicted, HASH, wrapped));
        assertTrue(checker.isValidSig(predicted, HASH, proof));
        assertEq(factory.createWithSig(list, 0, 0, ""), predicted);
    }

    function test_messageProofCannotAuthorizeDeployment() public {
        LeanSphincsSigner.Key memory key = _key("counterfactual");
        Core.Signer[] memory list = _hybridSigners(alice, key);
        address predicted = factory.getAddress(list, 0);
        bytes memory proof = _hybrid(aliceKey, key, _messageHash(predicted, HASH));
        ERC6492Checker checker = new ERC6492Checker();

        bytes memory deployment = abi.encodeCall(factory.createWithSig, (list, 0, block.timestamp + 1 days, proof));
        bytes memory wrapped = abi.encodePacked(abi.encode(address(factory), deployment, proof), ERC6492_SUFFIX);
        vm.expectRevert(UniversalAccountFactory.InvalidAuthorization.selector);
        checker.isValidSig(predicted, HASH, wrapped);
        assertEq(predicted.code.length, 0);

        deployment = abi.encodeCall(factory.create4337, (list, 0));
        wrapped = abi.encodePacked(abi.encode(address(factory), deployment, proof), ERC6492_SUFFIX);
        vm.expectRevert(UniversalAccountFactory.NotSenderCreator.selector);
        checker.isValidSig(predicted, HASH, wrapped);
        assertEq(predicted.code.length, 0);
    }

    function test_counterfactualHybridSignatureRejectsOtherNonceOrHash() public {
        LeanSphincsSigner.Key memory key = _key("counterfactual");
        Core.Signer[] memory list = _hybridSigners(alice, key);
        address predicted = factory.getAddress(list, 0);
        address elsewhere = factory.getAddress(list, 1);
        bytes memory proof = _hybrid(aliceKey, key, _messageHash(predicted, HASH));
        ERC6492Checker checker = new ERC6492Checker();

        assertEq(elsewhere.code.length, 0);
        assertFalse(checker.isValidSig(elsewhere, HASH, _wrap(key, 1, proof)));
        assertGt(elsewhere.code.length, 0);
        assertEq(predicted.code.length, 0);
        assertFalse(checker.isValidSig(predicted, keccak256("other message"), _wrap(key, 0, proof)));
        assertGt(predicted.code.length, 0);
    }
}
