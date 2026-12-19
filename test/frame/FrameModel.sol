// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {IPACEKeystore} from "../../src/interfaces/IPACEKeystore.sol";
import {PACE_KEYSTORE} from "../../src/libraries/AccountKey.sol";

// Test-only address. The draft has not assigned a native delegate.
address constant MIMIC_SCA_DELEGATE = address(0xD001);

/// @notice Model the EIP-8141 and EIP-7851 instructions used by the accounts. The model
///         runs PROOF verifiers, answers frame queries, records approvals and tracks pending delegations.
/// @dev    Tests supply the first 32 bytes of the signing hash and previous frame status. The model omits
///         transaction encoding, gas accounting, fee settlement and the proof execution environment.
contract FrameModel {
    uint256 constant APPROVE_PAYMENT = 1;
    uint256 constant APPROVE_EXECUTION = 2;

    uint256 transaction;
    // The test factory uses this getter to model a hypothetical isFrameTransaction().
    // This introspection is our addition to the model. EIP-8141 does not provide it.
    bool public inTransaction;
    address public sender;
    bytes32 public sigHash;
    mapping(bytes32 => bool) claims;

    /// The approval scope in the flags of the VERIFY frame that runs.
    uint256 public allowedScope;
    bool public senderApproved;
    address public payer;

    uint256 verifyIndex;
    uint256 currentIndex;
    bytes32 deployWord;
    address previousTarget;
    uint256 previousStatus;

    /// The transaction is invalid.
    error Invalid(string why);
    /// APPROVE reverts.
    error ApproveReverts(string why);

    function begin(address sender_, bytes32 sigHash_) external {
        transaction++;
        verifyIndex = 0;
        currentIndex = 0;
        deployWord = 0;
        previousTarget = address(0);
        previousStatus = 0;
        (sender, sigHash) = (sender_, sigHash_);
        inTransaction = true;
        (allowedScope, senderApproved, payer) = (0, false, address(0));
    }

    /// Give the synthetic transaction hash a nonzero tail to distinguish it from a zero-padded app digest.
    function sigHashSuffix() public view returns (bytes8) {
        return bytes8(keccak256(abi.encode(sigHash))) | bytes8(uint64(1));
    }

    function _claim(bytes memory key, bytes memory message) private pure returns (bytes memory) {
        return abi.encodePacked(uint8(key.length), uint8(message.length), key, message);
    }

    /// A 32-byte zero message stands for the first 32 bytes of the transaction signing hash.
    function proofFrame(address verifier, bytes calldata key, bytes32 message, bytes calldata proof) external {
        _prove(verifier, key, abi.encodePacked(message), proof);
    }

    /// Only a fully zero 40-byte message stands for the entire transaction signing hash.
    function proofFrame40(address verifier, bytes calldata key, bytes32 message, bytes8 suffix, bytes calldata proof)
        external
    {
        _prove(verifier, key, abi.encodePacked(message, suffix), proof);
    }

    function _prove(address verifier, bytes calldata key, bytes memory message, bytes calldata proof) private {
        require(key.length >= 32 && key.length <= 64, Invalid("invalid claim key length"));
        require(keccak256(key) != keccak256(new bytes(key.length)), Invalid("the key of a claim is not zero"));
        require(verifier.code.length != 0, Invalid("an account without code is not a verifier"));
        // The modeled proof entry points accept exactly 32 or 40 message bytes.
        bytes memory zero = new bytes(message.length);
        bytes memory signingHash =
            message.length == 32 ? abi.encodePacked(sigHash) : abi.encodePacked(sigHash, sigHashSuffix());
        if (keccak256(message) == keccak256(zero)) message = signingHash;
        bytes memory claim = _claim(key, message);
        (bool holds,) = verifier.staticcall(bytes.concat(claim, proof));
        require(holds, Invalid("a claim does not hold"));
        claims[keccak256(abi.encode(transaction, verifier, claim))] = true;
        // Index both equivalent queries during PROOF so the modeled HASCLAIM needs only a lookup.
        if (keccak256(message) == keccak256(signingHash)) {
            claims[keccak256(abi.encode(transaction, verifier, _claim(key, zero)))] = true;
        }
        verifyIndex++;
    }

    /// The deployment is the first non-proof frame here. Only its first word is queried.
    function deployFrame(bytes calldata data) external {
        currentIndex = verifyIndex++;
        deployWord = bytes32(data);
    }

    /// Place the guard after VERIFY and an update, reporting that update's target and outcome.
    function beginGuard(address target, bool updated) external {
        currentIndex = verifyIndex + 2;
        previousTarget = target;
        previousStatus = updated ? 1 : 0;
    }

    /// Decode the same helper inputs the account sends to FrameHelper.yul.
    function instruction(bytes calldata input) external view returns (bytes32) {
        uint8 op = uint8(input[0]);
        uint256 param = uint256(bytes32(input[1:33]));
        if (op == 1) {
            if (param == 0x02) return bytes32(uint256(uint160(sender)));
            require(param == 0x0a, Invalid("unsupported TXPARAM"));
            return bytes32(currentIndex);
        }
        if (op == 3) {
            // Only exact, well-formed claims can be present, including both length bytes.
            return claims[keccak256(abi.encode(transaction, param, input[33:]))] ? bytes32(uint256(1)) : bytes32(0);
        }
        uint256 index = uint256(bytes32(input[33:65]));
        // FRAMEDATALOAD at byte zero in the current DEFAULT deployment frame.
        if (op == 6 && index == currentIndex && index + 1 == verifyIndex && param == 0) return deployWord;
        if (op == 2 && index == verifyIndex && param == 6) return bytes32(allowedScope);
        if (op == 2 && index + 1 == currentIndex) {
            if (param == 0) return bytes32(uint256(uint160(previousTarget)));
            if (param == 5) return bytes32(previousStatus);
        }
        revert Invalid("unknown Frame instruction");
    }

    /// The flags of the VERIFY frame about to run.
    function verifyFrame(uint256 flags) public {
        currentIndex = verifyIndex;
        allowedScope = flags & 3;
    }

    /// Query a 32-byte message, including the transaction alias.
    function hasClaim(address verifier, bytes memory key, bytes32 message) public view returns (bool) {
        return claims[keccak256(abi.encode(transaction, verifier, _claim(key, abi.encodePacked(message))))];
    }

    /// Record the delegation requested by a delegated account or its initcode. The protocol
    /// installs it at frame end or code deposit respectively. Tests model the installation separately.
    mapping(address => address) public pendingDelegate;

    function setSelfDelegate(address delegate) external {
        require(inTransaction, Invalid("SETSELFDELEGATE outside a transaction of the model"));
        require(delegate != address(0) && !refuseDelegation, LeanAccountBase.FrameInstructionFailed());
        // Creation rule from forshtat/EIPs#11. The registration must already exist at this instruction.
        if (delegate == MIMIC_SCA_DELEGATE) {
            require(PACE_KEYSTORE.readKey(msg.sender).proofVerifier != address(0), Invalid("no registered key"));
        }
        pendingDelegate[msg.sender] = delegate;
    }

    /// Model the first empty VERIFY against the external key, independently of the constructor's check.
    function verifyNative(address account, uint256 flags, bytes calldata data) external {
        verifyFrame(flags);
        require(pendingDelegate[account] == MIMIC_SCA_DELEGATE && data.length == 0, Invalid("bad native VERIFY"));
        IPACEKeystore.Key memory row = PACE_KEYSTORE.readKey(account);
        bytes memory claim = _claim(row.key, new bytes(row.messageLength));
        require(
            row.proofVerifier == address(0x81a3) && row.messageLength == 40 && row.key.length == 40
                && claims[keccak256(abi.encode(transaction, row.proofVerifier, claim))],
            Invalid("missing PQ claim")
        );
        _approve(account, allowedScope);
    }

    /// For the tests: SETSELFDELEGATE halts whatever the address.
    bool public refuseDelegation;

    function setRefuseDelegation(bool refuse) external {
        refuseDelegation = refuse;
    }

    /// APPROVE, by the account that runs the frame (the caller: the frame's target).
    function approve(uint256 scope) external {
        _approve(msg.sender, scope);
    }

    function _approve(address target, uint256 scope) private {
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

/// Substitute the instruction helper while running the production factory and account code.
contract ModeledFrameHelper {
    FrameModel immutable MODEL;

    constructor(FrameModel model) {
        MODEL = model;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        if (uint8(input[0]) == 4) {
            MODEL.approve(uint256(bytes32(input[1:33])));
            return "";
        }
        if (uint8(input[0]) == 5) {
            MODEL.setSelfDelegate(address(uint160(uint256(bytes32(input[1:33])))));
            return "";
        }
        return abi.encode(MODEL.instruction(input));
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
///         `0x2020 || key (32 bytes) || msg (32) || v (1) || r (32) || s (32)`. The signer's address is
///         left-padded to 32 bytes, v is the recovery id (0 or 1), and r and s are canonical with low s.
///         The model substitutes a contract for the native PROOF verifier and reverts on invalid signatures.
contract Secp256k1VerifierModel {
    uint256 constant N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;

    fallback() external {
        require(msg.data.length == 131 && bytes2(msg.data[:2]) == hex"2020");
        bytes32 key = bytes32(msg.data[2:34]);
        bytes32 message = bytes32(msg.data[34:66]);
        uint8 v = uint8(msg.data[66]);
        uint256 r = uint256(bytes32(msg.data[67:99]));
        uint256 s = uint256(bytes32(msg.data[99:131]));
        require(v <= 1 && 0 < r && r < N && 0 < s && s <= N / 2);
        address signer = ecrecover(message, v + 27, bytes32(r), bytes32(s));
        require(signer != address(0) && key == bytes32(uint256(uint160(signer))));
    }
}
