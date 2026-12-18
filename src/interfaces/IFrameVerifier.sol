// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IFrameVerifier
/// @notice Maps an account key to the claim checked by EIP-8141 HASCLAIM.
///         The PROOF frame performs signature verification.
interface IFrameVerifier {
    /// @notice Return the proof verifier, signed message length (32 or 40) and 32–64 byte claim key.
    ///         The key excludes the length prefix and must contain at least one nonzero byte.
    ///         Return (address(0), 0, "") if unsupported.
    function frameClaim(bytes calldata key)
        external
        view
        returns (address frameVerifier, uint8 messageLength, bytes memory frameKey);
}
