// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";

/// @notice Optional key registration check for ERC-7913 verifiers. LeanAccount requires
///         both this extension and IFrameVerifier. Signature validation alone needs only ERC-7913.
interface IVerifier is IERC7913SignatureVerifier {
    /// @notice Whether the account may register this encoded key.
    function isKey(bytes calldata key) external view returns (bool);
}
