// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Model transaction-local claims, TXPARAM_SENDER and SETSELFDELEGATE from initcode.
/// @dev Tests supply the first 32 bytes of the signing hash and run real proof verifiers.
///      Transaction encoding, fees, native default account execution and gas accounting are out of scope.
contract FrameModel {
    uint256 transaction;
    address public sender;
    bytes32 public sigHash;
    mapping(bytes32 => bool) claims;
    mapping(address => address) public pendingDelegate;

    error Invalid(string why);

    function begin(address sender_, bytes32 sigHash_) external {
        transaction++;
        (sender, sigHash) = (sender_, sigHash_);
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
    }

    /// Decode the inputs the factory and authenticators send to FrameHelper.yul.
    function instruction(bytes calldata input) external view returns (bytes32) {
        uint8 op = uint8(input[0]);
        uint256 param = uint256(bytes32(input[1:33]));
        if (op == 1 && param == 0x02) return bytes32(uint256(uint160(sender)));
        if (op == 3) {
            // Only exact, well-formed claims can be present, including both length bytes.
            return claims[keccak256(abi.encode(transaction, param, input[33:]))] ? bytes32(uint256(1)) : bytes32(0);
        }
        revert Invalid("unknown Frame instruction");
    }

    /// Query a 32-byte message, including the transaction alias.
    function hasClaim(address verifier, bytes memory key, bytes32 message) public view returns (bool) {
        return claims[keccak256(abi.encode(transaction, verifier, _claim(key, abi.encodePacked(message))))];
    }

    /// For the factory path the caller must be the account under construction.
    function setSelfDelegate(address delegate) external {
        require(msg.sender == sender && msg.sender.code.length == 0, Invalid("expected sender initcode"));
        require(delegate != address(0), Invalid("zero delegate"));
        pendingDelegate[msg.sender] = delegate;
    }
}

contract ModeledFrameHelper {
    FrameModel immutable MODEL;

    constructor(FrameModel model) {
        MODEL = model;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        if (uint8(input[0]) == 5) {
            MODEL.setSelfDelegate(address(uint160(uint256(bytes32(input[1:33])))));
            return "";
        }
        return abi.encode(MODEL.instruction(input));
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
