// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore as Core} from "./IPortableAccountCore.sol";

/// @notice Same CREATE2 address for both activation paths. The index is the salt.
///         The initial credential is a constructor argument on both paths.
interface IUniversalAccountFactory {
    function getAddress(Core.Signer calldata initial, uint256 deploymentNonce) external view returns (address);

    /// @notice DEFAULT deploy frame only. Requires a transaction proof for the single initial key.
    function createNative(Core.Signer calldata initial, uint256 deploymentNonce) external returns (address);

    /// @notice Proxy deployment authorization for both UserOperation initCode and ERC-6492.
    function deploymentHash(address account, uint256 deadline) external view returns (bytes32);

    function createWithSig(
        Core.Signer calldata initial,
        uint256 deploymentNonce,
        uint256 deadline,
        bytes calldata signature
    ) external returns (address);

    /// @dev Read by the constructor. An implementation of zero selects the native path.
    function bootContext() external view returns (address implementation, address frameHelper);
}
