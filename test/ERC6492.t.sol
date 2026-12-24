// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LeanAccount4337} from "../src/LeanAccount4337.sol";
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
    using LeanSphincsSigner for LeanSphincsSigner.Key;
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

    function test_checkerCannotDeployButCanVerifyOnceActivated() public {
        LeanSphincsSigner.Key memory key = _key("counterfactual");
        Core.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        PackedUserOperation memory op = _deployOp(initial, 0, "");
        address predicted = op.sender;
        bytes32 digest = _messageHash(predicted, HASH);
        bytes memory proof = _auth(initial, key.sign(digest, 0));
        bytes memory deployment = abi.encodeCall(factory.createAccount, (initial, 0));
        bytes memory wrapped = abi.encodePacked(abi.encode(address(factory), deployment, proof), ERC6492_SUFFIX);
        ERC6492Checker checker = new ERC6492Checker();

        // Only SenderCreator may deploy through the ERC-4337 factory entry point.
        vm.expectRevert(UniversalAccountFactory.NotSenderCreator.selector);
        checker.isValidSig(predicted, HASH, wrapped);
        assertEq(predicted.code.length, 0);

        vm.deal(predicted, 1 ether);
        op.signature = _auth(initial, key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(LeanAccount4337(payable(predicted)).messageHash(HASH), digest);
        assertTrue(checker.isValidSig(predicted, HASH, wrapped));
        assertTrue(checker.isValidSig(predicted, HASH, proof));
        assertFalse(checker.isValidSig(predicted, keccak256("other message"), wrapped));
    }
}
