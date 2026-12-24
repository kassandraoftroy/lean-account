// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {FrameCode} from "../libraries/FrameCode.sol";

/// @dev Shared EIP-8141 HASCLAIM query. Only the key-only proof path calls the helper.
abstract contract FrameClaims {
    address public immutable frameHelper;

    constructor(address helper) {
        require(helper.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME));
        frameHelper = helper;
    }

    function _hasClaim(address verifier, bytes memory claim) internal view returns (bool) {
        (bool ok, bytes memory result) =
            frameHelper.staticcall(abi.encodePacked(uint8(3), uint256(uint160(verifier)), claim));
        return ok && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }
}
