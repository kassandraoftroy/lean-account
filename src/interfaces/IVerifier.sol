// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";

/// @notice An ERC-7913 signature verifier with an explicit key format check.
interface IVerifier is IERC7913SignatureVerifier {
    /// @notice Whether the account may register this encoded key.
    function isKey(bytes calldata key) external view returns (bool);
}
