// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";
import {FrameCode} from "../libraries/FrameCode.sol";
import {EcdsaAuthenticator} from "./EcdsaAuthenticator.sol";
import {LeanSphincsAuthenticator} from "./LeanSphincsAuthenticator.sol";

/// @dev Optional EIP-8141 support. HASCLAIM reads a transaction proof when the message is zero.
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

/// @notice Accepts inline proofs and secp256k1 proof frames (v || r || s, v = 0 or 1).
contract FrameEcdsaAuthenticator is EcdsaAuthenticator, FrameClaims {
    address private constant SECP256K1_FRAME_VERIFIER = address(0x81a1);

    constructor(address frameHelper_) FrameClaims(frameHelper_) {}

    function _claim(bytes32 hash, bytes calldata key) internal view override returns (bytes32 id) {
        id = keyId(key);
        if (id != 0 && !_hasClaim(SECP256K1_FRAME_VERIFIER, abi.encodePacked(hex"2020", id, hash))) return 0;
    }
}

/// @notice Accepts inline proofs and leanSPHINCS proof frames with the same 40-byte key.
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
