// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";
import {IFrameVerifier} from "../interfaces/IFrameVerifier.sol";

/// @title LeanSphincsVerifier
/// @notice leanSPHINCS:160-v1 uses a 40-byte public key (20-byte seed followed by a 20-byte root).
///         The 6,772-byte signature covers the digest followed by eight zero bytes.
contract LeanSphincsVerifier is IVerifier, IFrameVerifier {
    ILeanSphincs public immutable leanSphincs;
    /// @notice The proof frame verifier for the same leanSPHINCS parameters and key encoding.
    address public immutable frameVerifier;

    /// @notice The EVM verifier does not match the pinned upstream runtime.
    error NoLeanSphincs();
    /// @notice A proof frame verifier address is required.
    error NoFrameVerifier();

    constructor(ILeanSphincs leanSphincs_, address frameVerifier_) {
        require(LeanSphincs.isValidVerifier(address(leanSphincs_)), NoLeanSphincs());
        // A protocol verifier can have no EVM bytecode.
        require(frameVerifier_ != address(0), NoFrameVerifier());
        leanSphincs = leanSphincs_;
        frameVerifier = frameVerifier_;
    }

    /// @dev A zero root is not a key: it is an argument left unset.
    function isKey(bytes calldata key) public pure returns (bool) {
        return key.length == LeanSphincs.PUBLIC_KEY_BYTES && bytes20(key[20:]) != 0;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        // Even a placeholder key should run the verifier during gas estimation.
        bool validKey = isKey(key);
        bytes memory pk = validKey ? key : new bytes(LeanSphincs.PUBLIC_KEY_BYTES);
        bool verified = leanSphincs.verify(pk, abi.encodePacked(hash, bytes8(0)), signature);
        if (!validKey || !verified) return 0xffffffff;
        return this.verify.selector;
    }

    function frameClaim(bytes calldata key) external view returns (address, uint8, bytes memory) {
        if (!isKey(key)) return (address(0), 0, "");
        return (frameVerifier, 40, key);
    }
}
