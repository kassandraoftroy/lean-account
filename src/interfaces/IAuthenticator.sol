// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Authenticator interface from draft EIP-8571. Zero means no valid signature.
interface IAuthenticator {
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 id);
    function authenticateTransaction(bytes calldata data) external view returns (bytes32 id);
}
