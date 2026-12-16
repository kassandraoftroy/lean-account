// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IFrameVerifier
/// @notice Maps an account key to the claims checked by EIP-8141 HASCLAIM.
///         The PROOF frames perform signature verification.
interface IFrameVerifier {
    struct Claim {
        address verifier;
        bytes32 key;
    }

    /// @notice `key` is not a key of this verifier.
    error UnsupportedKey();

    /// @notice Return the proof verifier and claim key of every claim this key needs: one for a single key,
    ///         one per member for a key that stands for several. `data` carries what the key commits to and
    ///         the account does not store, and is empty for a single key.
    /// @dev    It reverts when `key` is not a key of this verifier, so an account can refuse the key before it
    ///         has any `data` for it. It returns an empty list when `data` is not what the key needs.
    function frameClaims(bytes calldata key, bytes calldata data) external view returns (Claim[] memory);
}
