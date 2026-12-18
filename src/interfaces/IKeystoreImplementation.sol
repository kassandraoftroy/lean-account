// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice An upgrade destination checks that it can use the keystore and reports its layout.
///         Called on the implementation itself, never through an account proxy.
interface IKeystoreImplementation {
    function checkKeystore(address keystore) external view returns (bytes32);
}
