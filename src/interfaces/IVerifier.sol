// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";

/// @notice Optional key registration check for ERC-7913 verifiers. LeanAccountWith4337 requires
///         both this extension and IFrameVerifier. Signature validation alone needs only ERC-7913.
///         The ERC-7913 `key` is always the 32-byte `id` of the account's key. A public key that the id
///         only commits to travels at the start of the signature.
interface IVerifier is IERC7913SignatureVerifier {
    /// @notice Whether the account may register this id.
    function isKey(bytes calldata key) external view returns (bool);
}
