// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {Setup} from "../utils/Setup.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {FrameCode} from "../../src/libraries/FrameCode.sol";
import {FrameModel, LeanAccountHarness, ModeledFrameHelper, Secp256k1VerifierModel} from "./FrameModel.sol";

/// Runs the account and proof verifiers with Frame instructions supplied by the test model.
abstract contract FrameSetup is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    address constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 constant APPROVE_PAYMENT = 1;
    uint256 constant APPROVE_EXECUTION = 2;
    uint256 constant APPROVE_EXECUTION_AND_PAYMENT = 3;

    FrameModel model;
    uint256 transactions;
    /// LeanAccount, with its instructions answered by the model.
    LeanAccountHarness frameCode;
    bytes aliceBytes;
    bytes32 aliceKeyId;

    function setUp() public virtual override {
        super.setUp();
        vm.setEvmVersion("prague");
        model = new FrameModel();
        vm.etch(SECP256K1_VERIFIER, address(new Secp256k1VerifierModel()).code);
        frameCode = new LeanAccountHarness(entryPoint, frameHelper, model);
        vm.etch(authenticatorHelper, address(new ModeledFrameHelper(model)).code);
        aliceBytes = abi.encodePacked(alice);
        aliceKeyId = bytes32(uint256(uint160(alice)));
    }

    /// Restore the real helper when exercising an EVM without HASCLAIM.
    function _restoreAuthenticatorHelper() internal {
        vm.etch(authenticatorHelper, FrameCode.FRAME_HELPER_RUNTIME);
    }

    /// Use an actual 7702 designation for the EOA. Only the Frames and 7851 instructions are modeled.
    function _delegate(address code_) internal {
        vm.signAndAttachDelegation(code_, aliceKey);
    }

    /// A frame transaction of Alice with the claims of her ECDSA key (when `ecdsa`) and of `key`.
    function _proved(bool ecdsa, LeanSphincsSigner.Key memory key) internal returns (bytes32 sigHash) {
        sigHash = _begin(alice);
        if (ecdsa) _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
    }

    function _missing(address authenticator, bytes32 keyId) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(LeanAccount.MissingClaim.selector, authenticator, keyId);
    }

    /// A new frame transaction of `sender`, and its signature hash.
    function _begin(address sender) internal returns (bytes32 sigHash) {
        sigHash = keccak256(abi.encode("a frame transaction", sender, transactions++));
        model.begin(sender, sigHash);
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
        model.proofFrame40(leanSphincsProof, _publicKey(key), message, 0, key.sign(hash, suffix));
    }

    /// The VERIFY frame of `account`, with these flags.
    function _verify(address account, uint256 flags) internal {
        model.verifyFrame(flags);
        vm.prank(FRAME_ENTRY_POINT);
        LeanAccount(payable(account)).verifyFrame();
    }

    /// The VERIFY frame of `account` reverts: the transaction is invalid.
    function _verifyReverts(address account, uint256 flags, bytes memory err) internal {
        model.verifyFrame(flags);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(err);
        LeanAccount(payable(account)).verifyFrame();
    }

    function _verifyReverts(address account, uint256 flags, bytes4 err) internal {
        _verifyReverts(account, flags, abi.encodeWithSelector(err));
    }

    /// A SENDER frame: a call by the protocol as the sender, which must have approved.
    function _senderFrame(address target, uint256 value, bytes memory data) internal returns (bool ok) {
        require(model.senderApproved() && model.payer() != address(0), "not approved");
        vm.prank(model.sender());
        (ok,) = target.call{value: value}(data);
    }
}
