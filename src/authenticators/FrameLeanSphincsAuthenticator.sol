// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";
import {FrameClaims} from "./FrameClaims.sol";
import {LeanSphincsAuthenticator} from "./LeanSphincsAuthenticator.sol";

/// @notice Accepts inline leanSPHINCS signatures or proof frames with the same 40-byte key.
contract FrameLeanSphincsAuthenticator is LeanSphincsAuthenticator, FrameClaims {
    address public immutable frameVerifier;

    error NoFrameVerifier();

    constructor(ILeanSphincs leanSphincs_, address frameVerifier_, address frameHelper_)
        LeanSphincsAuthenticator(leanSphincs_)
        FrameClaims(frameHelper_)
    {
        // A protocol verifier can have no EVM bytecode.
        require(frameVerifier_ != address(0), NoFrameVerifier());
        frameVerifier = frameVerifier_;
    }

    function _claim(bytes32 hash, bytes calldata key) internal view override returns (bytes32 id) {
        id = keyId(key);
        if (id != 0 && !_hasClaim(frameVerifier, abi.encodePacked(hex"2828", key, hash, bytes8(0)))) return 0;
    }
}
