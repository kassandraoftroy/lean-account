// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {Setup} from "../utils/Setup.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {IPortableAccountCore} from "../../src/interfaces/IPortableAccountCore.sol";
import {FrameModel, LeanAccountWith4337Harness, Secp256k1VerifierModel} from "./FrameModel.sol";

/// Runs the account and proof verifiers with Frame instructions supplied by the test model.
abstract contract FrameSetup is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    address constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 constant APPROVE_PAYMENT = 1;
    uint256 constant APPROVE_EXECUTION = 2;
    uint256 constant APPROVE_EXECUTION_AND_PAYMENT = 3;

    FrameModel model;
    uint256 transactions;
    /// LeanAccountWith4337, with its instructions answered by the model.
    LeanAccountWith4337Harness frameCode;
    bytes aliceBytes;
    bytes32 aliceWord;

    function setUp() public virtual override {
        super.setUp();
        vm.setEvmVersion("prague");
        model = new FrameModel();
        vm.etch(SECP256K1_VERIFIER, address(new Secp256k1VerifierModel()).code);
        frameCode = new LeanAccountWith4337Harness(entryPoint, frameHelper, model);
        aliceBytes = abi.encodePacked(alice);
        aliceWord = bytes32(uint256(uint160(alice)));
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

    /// The claim at `claim` among those of the signer that signs is missing.
    function _missing(uint256 claim, address verifier, bytes32 key) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(LeanAccountBase.MissingClaim.selector, claim, verifier, key);
    }

    /// A frame instruction outside a frame transaction halts.
    function _noTransaction() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(FrameModel.Invalid.selector, "not a frame transaction");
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
        model.proofFrame(
            SECP256K1_VERIFIER, bytes32(uint256(uint160(vm.addr(privateKey)))), message, abi.encodePacked(v - 27, r, s)
        );
    }

    /// The PROOF frame of a leanSphincs signature of `hash`: the proof verifier, the hash of the public key, and
    /// the public key then the signature. It keeps the members of Alice's default signer with this key, so
    /// that _verify can give them.
    function _proveLeanSphincs(LeanSphincsSigner.Key memory key, bytes32 message, bytes32 hash) internal {
        _remember(_members(alice, key));
        bytes memory publicKey = _publicKey(key);
        model.proofFrame(
            leanSphincsProof, keccak256(publicKey), message, abi.encodePacked(publicKey, key.sign(hash, 0))
        );
    }

    /// The members of the AllOf signers the tests use, by the id of the signer.
    mapping(bytes32 id => bytes members) membersOf;

    /// What the VERIFY frame of `account` gives for its first signer.
    function _dataOf(address account) internal view returns (bytes memory) {
        return _first(LeanAccountBase(payable(account)).signers());
    }

    /// What the first signer of `list` needs to name its claims: the members when it is an AllOf signer that
    /// _remember has seen, and nothing otherwise.
    function _first(IPortableAccountCore.Signer[] memory list) internal view returns (bytes memory) {
        if (list.length == 0) return "";
        return membersOf[list[0].id];
    }

    /// The same for every signer of `list`.
    function _each(IPortableAccountCore.Signer[] memory list) internal view returns (bytes[] memory data) {
        data = new bytes[](list.length);
        for (uint256 i; i < list.length; ++i) {
            data[i] = membersOf[list[i].id];
        }
    }

    /// Keep the members of an AllOf signer for _verify.
    function _remember(bytes memory members) internal returns (bytes memory) {
        membersOf[keccak256(members)] = members;
        return members;
    }

    /// The VERIFY frame of `account`, with these flags, by its first signer.
    function _verify(address account, uint256 flags) internal {
        _verify(account, flags, 0, _dataOf(account));
    }

    /// The VERIFY frame of `account`, with these flags, by the signer at `signer`.
    function _verify(address account, uint256 flags, uint256 signer, bytes memory data) internal {
        model.verifyFrame(flags);
        vm.prank(FRAME_ENTRY_POINT);
        LeanAccount(payable(account)).verifyFrame(signer, data);
    }

    /// The VERIFY frame of `account` reverts: the transaction is invalid.
    function _verifyReverts(address account, uint256 flags, bytes memory err) internal {
        _verifyReverts(account, flags, 0, _dataOf(account), err);
    }

    function _verifyReverts(address account, uint256 flags, uint256 signer, bytes memory data, bytes memory err)
        internal
    {
        model.verifyFrame(flags);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(err);
        LeanAccount(payable(account)).verifyFrame(signer, data);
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
