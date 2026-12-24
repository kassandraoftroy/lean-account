// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "./IPortableAccountCore.sol";

/// @notice Proposed wallet interface for a Keystore-backed account with a protocol delegation.
interface IPortableAccountFrames is IPortableAccountCore {
    /// @notice Change the delegate by self-call while keeping the same Keystore rows.
    function setDelegate(address delegate) external;
}
