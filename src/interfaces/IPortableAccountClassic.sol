// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "./IPortableAccountCore.sol";

/// @notice Replaceable wallet logic behind an ERC-1967 proxy.
interface IPortableAccountClassic is IPortableAccountCore {
    /// @notice Switch implementations without changing any Keystore rows.
    /// @dev Pass empty bytes for no setup. Otherwise encode (bytes32[] ids, bytes setup)
    ///      with all current row IDs in ascending order and the destination calldata.
    function migrate(address implementation, bytes calldata initData) external;
}
