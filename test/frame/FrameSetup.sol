// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {Setup} from "../utils/Setup.sol";
import {IPortableAccountCore} from "../../src/interfaces/IPortableAccountCore.sol";
import {FrameCode} from "../../src/libraries/FrameCode.sol";
import {FrameEcdsaAuthenticator} from "../../src/authenticators/FrameEcdsaAuthenticator.sol";
import {FrameLeanSphincsAuthenticator} from "../../src/authenticators/FrameLeanSphincsAuthenticator.sol";
import {FrameModel, ModeledFrameHelper, Secp256k1VerifierModel} from "./FrameModel.sol";

abstract contract FrameSetup is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    address constant FRAME_ENTRY_POINT = address(0xaa);
    address constant SECP256K1_VERIFIER = address(0x81a1);
    address constant LEAN_SPHINCS_VERIFIER = address(0x81a3);

    FrameModel model;
    address frameHelper;
    ModeledFrameHelper modeledHelper;
    FrameEcdsaAuthenticator frameEcdsa;
    FrameLeanSphincsAuthenticator framePq;
    uint256 transactions;
    bytes aliceBytes;
    bytes32 aliceKeyId;

    function setUp() public virtual override {
        super.setUp();
        model = new FrameModel();
        modeledHelper = new ModeledFrameHelper(model);
        frameHelper = factory.frameHelper();
        vm.etch(SECP256K1_VERIFIER, address(new Secp256k1VerifierModel()).code);
        vm.etch(LEAN_SPHINCS_VERIFIER, _deploy(FrameCode.LEAN_SPHINCS_PROOF).code);
        frameEcdsa = FrameEcdsaAuthenticator(address(ecdsaAuthenticator));
        framePq = FrameLeanSphincsAuthenticator(address(leanSphincsAuthenticator));
        aliceBytes = abi.encodePacked(alice);
        aliceKeyId = bytes32(uint256(uint160(alice)));
    }

    /// Allow constructors to verify the real helper before providing modeled instructions.
    function _begin(address sender) internal returns (bytes32 sigHash) {
        vm.etch(frameHelper, address(modeledHelper).code);
        sigHash = keccak256(abi.encode("a frame transaction", sender, transactions++));
        model.begin(sender, sigHash);
    }

    /// Assumed default account rule. Only a live, full EIP-8571 key can authorize a transaction.
    function _transactionSigner(address account, IPortableAccountCore.Signer memory signer)
        internal
        view
        returns (bytes32)
    {
        (bytes32 id, bytes12 config) = keystore.authenticateTransaction(account, _auth(signer));
        return config == 0 ? id : bytes32(0);
    }

    /// The PROOF frame of an ECDSA signature of `hash`: the protocol's verifier, the address in a word, and
    /// v || r || s with v the recovery id. A zero message stands for the signature hash.
    function _proveEcdsa(uint256 privateKey, bytes32 message, bytes32 hash) internal {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, hash);
        model.proofFrame(SECP256K1_VERIFIER, abi.encode(vm.addr(privateKey)), message, abi.encodePacked(v - 27, r, s));
    }

    /// Sign the full 40-byte transaction hash for the zero alias. Explicit application digests use a zero tail.
    function _proveLeanSphincs(LeanSphincsSigner.Key memory key, bytes32 message, bytes32 hash) internal {
        bytes8 suffix = message == 0 ? model.sigHashSuffix() : bytes8(0);
        model.proofFrame40(LEAN_SPHINCS_VERIFIER, _publicKey(key), message, 0, key.sign(hash, suffix));
    }
}
