// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {Setup} from "./utils/Setup.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";

bytes32 constant ERC6492_SUFFIX = 0x6492649264926492649264926492649264926492649264926492649264926492;

contract ERC6492Checker {
    function isValidSig(address signer, bytes32 hash, bytes calldata signature) external returns (bool) {
        if (signature.length >= 32 && bytes32(signature[signature.length - 32:]) == ERC6492_SUFFIX) {
            (address factory, bytes memory factoryCalldata, bytes memory wrapped) =
                abi.decode(signature[:signature.length - 32], (address, bytes, bytes));
            if (signer.code.length == 0) {
                (bool ok,) = factory.call(factoryCalldata);
                require(ok);
            }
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

    function _wrap(Core.Signer[] memory list, uint256 deploymentNonce, bytes memory proof)
        private
        view
        returns (bytes memory)
    {
        bytes memory deployment = abi.encodeCall(factory.create, (list, deploymentNonce));
        return abi.encodePacked(abi.encode(address(factory), deployment, proof), ERC6492_SUFFIX);
    }

    function _counterfactual()
        private
        returns (Core.Signer[] memory list, address predicted, bytes32 digest, bytes memory proof)
    {
        LeanSphincsSigner.Key memory key = _key("counterfactual");
        list = _hybridSigners(alice, key);
        predicted = factory.getAddress(list, 0);
        digest = _messageHash(predicted, HASH);
        proof = _pack(_ecdsa(aliceKey, digest), key.sign(digest, 0));
    }

    function test_counterfactualHybridSignatureVerifiesThroughFactoryDeployment() public {
        (Core.Signer[] memory list, address predicted, bytes32 digest, bytes memory proof) = _counterfactual();
        ERC6492Checker checker = new ERC6492Checker();

        assertEq(predicted.code.length, 0);
        assertTrue(checker.isValidSig(predicted, HASH, _wrap(list, 0, proof)));
        assertGt(predicted.code.length, 0);
        assertEq(LeanAccount(payable(predicted)).messageHash(HASH), digest);
        assertTrue(checker.isValidSig(predicted, HASH, _wrap(list, 0, proof)));
        assertTrue(checker.isValidSig(predicted, HASH, proof));
        assertEq(factory.create(list, 0), predicted);
    }

    function test_counterfactualHybridSignatureRejectsOtherNonceOrHash() public {
        (Core.Signer[] memory list, address predicted,, bytes memory proof) = _counterfactual();
        address elsewhere = factory.getAddress(list, 1);
        ERC6492Checker checker = new ERC6492Checker();

        assertEq(elsewhere.code.length, 0);
        assertFalse(checker.isValidSig(elsewhere, HASH, _wrap(list, 1, proof)));
        assertGt(elsewhere.code.length, 0);
        assertEq(predicted.code.length, 0);
        assertFalse(checker.isValidSig(predicted, keccak256("other message"), _wrap(list, 0, proof)));
        assertGt(predicted.code.length, 0);
    }
}
