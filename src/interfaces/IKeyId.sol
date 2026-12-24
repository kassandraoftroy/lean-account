// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Local enrollment extension. Validate the public key without a signature.
///         Return the same ID as successful authentication, or zero for an invalid key.
interface IKeyId {
    function keyId(bytes calldata key) external view returns (bytes32);
}
