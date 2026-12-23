// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {FrameAuthenticator} from "./FrameAuthenticator.sol";

/// @title LeanSphincsAuthenticator
/// @notice leanSPHINCS:160-v1 uses a 40-byte public key (20-byte seed followed by a 20-byte root).
///         The 6,772-byte signature covers the digest followed by eight zero bytes.
contract LeanSphincsAuthenticator is FrameAuthenticator {
    ILeanSphincs public immutable leanSphincs;
    /// @notice The proof frame verifier for the same leanSPHINCS parameters and key encoding.
    address public immutable frameVerifier;

    /// @notice The EVM verifier does not match the pinned upstream runtime.
    error NoLeanSphincs();
    /// @notice A proof frame verifier address is required.
    error NoFrameVerifier();

    constructor(ILeanSphincs leanSphincs_, address frameVerifier_, address frameHelper_)
        FrameAuthenticator(frameHelper_, LeanSphincs.PUBLIC_KEY_BYTES)
    {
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

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) public view override returns (bytes4) {
        // The upstream EVM verifier reverts on a noncanonical signature length.
        if (signature.length != LeanSphincs.SIGNATURE_BYTES) return 0xffffffff;
        // Even a placeholder key should run the verifier during gas estimation.
        bool validKey = isKey(key);
        bytes memory pk = validKey ? key : new bytes(LeanSphincs.PUBLIC_KEY_BYTES);
        bool verified = leanSphincs.verify(pk, abi.encodePacked(hash, bytes8(0)), signature);
        if (!validKey || !verified) return 0xffffffff;
        return this.verify.selector;
    }

    function keyId(bytes calldata key) public pure override returns (bytes32) {
        return isKey(key) ? keccak256(key) : bytes32(0);
    }

    function _authenticate(bytes32 hash, bytes calldata key) internal view override returns (bytes32 id) {
        id = keyId(key);
        // Both fields are 40 bytes. A zero message resolves to the full transaction hash.
        if (id != 0 && !_hasClaim(frameVerifier, abi.encodePacked(hex"2828", key, hash, bytes8(0)))) return 0;
    }
}
