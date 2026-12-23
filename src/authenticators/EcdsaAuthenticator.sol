// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {FrameAuthenticator} from "./FrameAuthenticator.sol";

/// @title EcdsaAuthenticator
/// @notice The key is a 20-byte Ethereum address. ERC-4337 uses `r || s || v` with v = 27 or 28
///         over the unprefixed hash. The Frames proof verifier uses `v || r || s` with v = 0 or 1.
contract EcdsaAuthenticator is FrameAuthenticator {
    /// @dev The protocol verifier address in the EIP-8141 draft.
    address private constant SECP256K1_FRAME_VERIFIER = address(0x81a1);

    constructor(address frameHelper_) FrameAuthenticator(frameHelper_, 20) {}

    function isKey(bytes calldata key) public pure returns (bool) {
        // forge-lint: disable-next-line(unsafe-typecast): the key is 20 bytes
        return key.length == 20 && bytes20(key) != 0;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) public pure override returns (bytes4) {
        // Gas estimation with a placeholder key must still pay for recovery.
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(hash, signature);
        // forge-lint: disable-next-line(unsafe-typecast): isKey checks that the key is 20 bytes
        if (!isKey(key) || err != ECDSA.RecoverError.NoError || recovered != address(bytes20(key))) return 0xffffffff;
        return this.verify.selector;
    }

    function keyId(bytes calldata key) public pure override returns (bytes32) {
        // forge-lint: disable-next-line(unsafe-typecast): isKey checks the exact length.
        return isKey(key) ? bytes32(uint256(uint160(bytes20(key)))) : bytes32(0);
    }

    function _authenticate(bytes32 hash, bytes calldata key) internal view override returns (bytes32 id) {
        id = keyId(key);
        if (id != 0 && !_hasClaim(SECP256K1_FRAME_VERIFIER, abi.encodePacked(hex"2020", id, hash))) return 0;
    }
}
