// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "./IVerifier.sol";

/// @notice Provisional single-key PACE sketch. Neither this ABI nor the layout is standardized.
interface IPACEKeystore {
    struct Key {
        IVerifier adapter; // ERC-7913
        uint8 keyLength; // original adapter input length before left-padding
        address proofVerifier; // Frames
        uint8 messageLength;
        bytes key; // full public key used in the claim
    }

    function readKey(address account) external view returns (Key memory);
    function setKey(Key calldata next) external;
}
