// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "./IPortableAccountCore.sol";

/// @notice A migration destination checks the current signer and returns the PACE_ID for its layout and keystore.
///         Called on the implementation itself, never through an account proxy.
interface IPortableImplementation {
    function checkSigner(IPortableAccountCore.Signer calldata current) external view returns (bytes32);
}
