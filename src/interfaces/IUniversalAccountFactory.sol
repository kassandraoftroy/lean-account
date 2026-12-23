// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "./IPortableAccountCore.sol";

/// @notice Each ordered initial signer list and wallet-selected index identifies one proxy.
/// @dev The CREATE2 salt is keccak256(abi.encode(initial, deploymentNonce)), including at index zero.
interface IUniversalAccountFactory {
    /// @notice Validate the initial list and predict the address without consuming the index.
    /// @dev Rejects an explicit false from the optional verifier `isKey` extension. This does not establish that
    ///      a selected wallet can use the signer records.
    function getAddress(IPortableAccountCore.Signer[] calldata initial, uint256 deploymentNonce)
        external
        view
        returns (address);

    /// @notice Deploy the proxy without storing signers in the DEFAULT frame.
    function deploy(bytes32 salt) external returns (address account);

    /// @notice Deploy and initialize a new proxy or return the existing address untouched.
    function create(IPortableAccountCore.Signer[] calldata initial, uint256 deploymentNonce)
        external
        returns (address account);

    /// @notice Deploy a fresh account and install the destination using packed ERC-7913 signatures.
    function createAndMigrateWithSig(
        IPortableAccountCore.Signer[] calldata initial,
        uint256 deploymentNonce,
        address target,
        bytes calldata initData,
        uint256 deadline,
        bytes calldata signatures
    ) external returns (address account);

    /// @notice Deploy a fresh account and install the destination using native Frames claims.
    /// @dev Each initial signer must prove the account's migrationHash as the explicit PROOF message.
    function createAndMigrateWithClaim(
        IPortableAccountCore.Signer[] calldata initial,
        uint256 deploymentNonce,
        address target,
        bytes calldata initData,
        uint256 deadline
    ) external returns (address account);
}
