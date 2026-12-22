// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore as Core} from "./IPortableAccountCore.sol";

/// @notice Same CREATE2 address for both activation paths. The index is the salt.
///         The initial credential is a constructor argument on both paths.
interface IUniversalAccountFactory {
    function getAddress(Core.Signer calldata initial, uint256 deploymentNonce) external view returns (address);

    /// @notice DEFAULT deploy frame only. Requires a transaction proof for the single initial key.
    function createNative(Core.Signer calldata initial, uint256 deploymentNonce) external returns (address);

    /// @notice Deploy a LeanAccount proxy via a DEFAULT frame or the pinned EntryPoint's SenderCreator.
    function createProxy(Core.Signer calldata initial, uint256 deploymentNonce) external returns (address);

    /// @dev Assumed transaction context, available inside CREATE2 as well as at the factory.
    function isFrameTransaction() external view returns (bool);

    function nativeDelegate() external view returns (address);
    function implementation() external view returns (address);
    function frameHelper() external view returns (address);
}
