// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {EcdsaAuthenticator} from "./EcdsaAuthenticator.sol";
import {FrameClaims} from "./FrameClaims.sol";

/// @notice Accepts inline ECDSA signatures or secp256k1 proof frames (v || r || s, v = 0 or 1).
contract FrameEcdsaAuthenticator is EcdsaAuthenticator, FrameClaims {
    address private constant SECP256K1_FRAME_VERIFIER = address(0x81a1);

    constructor(address frameHelper_) FrameClaims(frameHelper_) {}

    function _claim(bytes32 hash, bytes calldata key) internal view override returns (bytes32 id) {
        id = keyId(key);
        if (id != 0 && !_hasClaim(SECP256K1_FRAME_VERIFIER, abi.encodePacked(hex"2020", id, hash))) return 0;
    }
}
