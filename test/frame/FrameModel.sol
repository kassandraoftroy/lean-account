// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";

/// @notice Model the EIP-8141 and EIP-7851 instructions used by the accounts. The model
///         runs PROOF verifiers, answers frame queries, records approvals and tracks pending delegations.
/// @dev    Tests supply the signature hash and previous frame status. This omits wire encoding,
///         gas accounting, fee settlement and client enforcement of the proof execution environment.
contract FrameModel {
    uint256 constant APPROVE_PAYMENT = 1;
    uint256 constant APPROVE_EXECUTION = 2;

    uint256 transaction;
    bool inTransaction;
    address public sender;
    bytes32 public sigHash;
    mapping(bytes32 => bool) claims;

    /// The approval scope in the flags of the VERIFY frame that runs.
    uint256 public allowedScope;
    bool public senderApproved;
    address public payer;

    uint256 verifyIndex;
    uint256 currentIndex;
    address previousTarget;
    uint256 previousStatus;

    /// The transaction is invalid.
    error Invalid(string why);
    /// APPROVE reverts.
    error ApproveReverts(string why);

    function begin(address sender_, bytes32 sigHash_) external {
        transaction++;
        verifyIndex = 0;
        previousTarget = address(0);
        previousStatus = 0;
        (sender, sigHash) = (sender_, sigHash_);
        inTransaction = true;
        (allowedScope, senderApproved, payer) = (0, false, address(0));
    }

    /// A PROOF frame. A zero `message` stands for the signature hash.
    function proofFrame(address verifier, bytes32 key, bytes32 message, bytes calldata proof) external {
        require(key != 0, Invalid("the key of a claim is not zero"));
        if (message == 0) message = sigHash;
        require(verifier.code.length != 0, Invalid("an account without code is not a verifier"));
        (bool holds,) = verifier.staticcall(abi.encodePacked(key, message, proof));
        require(holds, Invalid("a claim does not hold"));
        claims[keccak256(abi.encode(transaction, verifier, key, message))] = true;
        verifyIndex++;
    }

    /// Place the guard after VERIFY and an update, reporting that update's target and outcome.
    function beginGuard(address target, bool updated) external {
        currentIndex = verifyIndex + 2;
        previousTarget = target;
        previousStatus = updated ? 1 : 0;
    }

    /// What follows is no frame transaction: every instruction halts, as in a transaction of another type.
    function end() external {
        inTransaction = false;
    }

    /// Decode the same helper inputs the account sends to FrameHelper.yul.
    function instruction(bytes calldata input) external view returns (bytes32) {
        require(inTransaction, Invalid("not a frame transaction"));
        uint8 op = uint8(input[0]);
        uint256 param = uint256(bytes32(input[1:33]));
        if (op == 1) {
            if (param == 0x08) return sigHash;
            if (param == 0x0a) return bytes32(currentIndex);
        }
        if (op == 3) {
            (address verifier, bytes32 key, bytes32 message) = abi.decode(input[1:], (address, bytes32, bytes32));
            return hasClaim(verifier, key, message) ? bytes32(uint256(1)) : bytes32(0);
        }
        uint256 index = uint256(bytes32(input[33:65]));
        if (op == 2 && index == verifyIndex && param == 6) return bytes32(allowedScope);
        if (op == 2 && index + 1 == currentIndex) {
            if (param == 0) return bytes32(uint256(uint160(previousTarget)));
            if (param == 5) return bytes32(previousStatus);
        }
        revert Invalid("unknown Frame instruction");
    }

    /// The flags of the VERIFY frame about to run.
    function verifyFrame(uint256 flags) external {
        currentIndex = verifyIndex;
        allowedScope = flags & 3;
    }

    /// HASCLAIM.
    function hasClaim(address verifier, bytes32 key, bytes32 message) public view returns (bool) {
        return claims[keccak256(abi.encode(transaction, verifier, key, message))];
    }

    /// SETSELFDELEGATE of EIP-7851, by the account (the caller): records the delegation the account will have when
    /// the frame ends, with ECDSA disabled. The instruction ends the call. (The
    /// protocol also halts in a static context and in an account that is not a delegated EOA: not modelled.)
    mapping(address => address) public pendingDelegate;

    function setSelfDelegate(address delegate) external {
        require(inTransaction, Invalid("SETSELFDELEGATE outside a transaction of the model"));
        require(delegate != address(0) && !refuseDelegation, LeanAccountBase.FrameInstructionFailed());
        pendingDelegate[msg.sender] = delegate;
    }

    /// For the tests: SETSELFDELEGATE halts whatever the address.
    bool public refuseDelegation;

    function setRefuseDelegation(bool refuse) external {
        refuseDelegation = refuse;
    }

    /// APPROVE, by the account that runs the frame (the caller: the frame's target).
    function approve(uint256 scope) external {
        address target = msg.sender;
        require(scope != 0 && scope & ~allowedScope == 0, ApproveReverts("the frame's flags do not allow this scope"));
        if (scope & APPROVE_EXECUTION != 0) {
            require(!senderApproved, ApproveReverts("the sender has approved already"));
            require(target == sender, ApproveReverts("only the sender approves execution"));
        }
        if (scope & APPROVE_PAYMENT != 0) {
            require(payer == address(0), ApproveReverts("a payer has approved already"));
            require(senderApproved || scope & APPROVE_EXECUTION != 0, ApproveReverts("the sender has not approved"));
            payer = target;
        }
        if (scope & APPROVE_EXECUTION != 0) senderApproved = true;
    }
}

/// @notice The account's real storage and validation logic with modeled Frames instructions.
contract LeanAccountHarness is LeanAccount {
    FrameModel immutable MODEL;

    constructor(Signer[] memory initialSigners, address frameHelper_, FrameModel model)
        LeanAccount(initialSigners, frameHelper_)
    {
        MODEL = model;
    }

    function _instruction(bytes memory input) internal view override returns (bytes32) {
        return MODEL.instruction(input);
    }

    function _approve(uint256 scope) internal override {
        MODEL.approve(scope);
    }

    function _setSelfDelegate(address delegate) internal override {
        MODEL.setSelfDelegate(delegate);
    }
}

/// @notice LeanAccountWith4337 with its instructions of EIP-8141 and EIP-7851 answered by a FrameModel. Everything
///         else is the contract's own code.
contract LeanAccountWith4337Harness is LeanAccountWith4337 {
    FrameModel immutable MODEL;

    constructor(IEntryPoint entryPoint_, address frameHelper_, FrameModel model)
        LeanAccountWith4337(entryPoint_, frameHelper_)
    {
        MODEL = model;
    }

    function _instruction(bytes memory input) internal view override returns (bytes32) {
        return MODEL.instruction(input);
    }

    function _approve(uint256 scope) internal override {
        MODEL.approve(scope);
    }

    function _setSelfDelegate(address delegate) internal override {
        MODEL.setSelfDelegate(delegate);
    }
}

/// @notice `SECP256K1_VERIFIER` of EIP-8141, as its `secp256k1_verifier` defines it: the input is
///         `key (32 bytes) || msg (32) || v (1) || r (32) || s (32)`, v the recovery id, 0 or 1, r and s canonical
///         with s in the lower half, and the key the signer's address in a word. The protocol evaluates it
///         natively in a PROOF frame, and it halts on any other call; here it is a contract that reverts when
///         the signature is not valid, for the model to call.
contract Secp256k1VerifierModel {
    uint256 constant N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;

    fallback() external {
        require(msg.data.length == 129);
        bytes32 key = bytes32(msg.data[0:32]);
        bytes32 message = bytes32(msg.data[32:64]);
        uint8 v = uint8(msg.data[64]);
        uint256 r = uint256(bytes32(msg.data[65:97]));
        uint256 s = uint256(bytes32(msg.data[97:129]));
        require(v <= 1 && 0 < r && r < N && 0 < s && s <= N / 2);
        address signer = ecrecover(message, v + 27, bytes32(r), bytes32(s));
        require(signer != address(0) && key == bytes32(uint256(uint160(signer))));
    }
}
