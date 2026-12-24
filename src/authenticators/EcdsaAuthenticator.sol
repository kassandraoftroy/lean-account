// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {InlineAuthenticator} from "./InlineAuthenticator.sol";

/// @title EcdsaAuthenticator
/// @notice The key is a 20-byte Ethereum address. ERC-4337 uses `r || s || v` with v = 27 or 28
///         over the unprefixed hash.
contract EcdsaAuthenticator is InlineAuthenticator {
    constructor() InlineAuthenticator(20) {}

    function keyId(bytes calldata key) public pure override returns (bytes32) {
        if (key.length != 20) return 0;
        // The zero address naturally maps to the invalid ID.
        // forge-lint: disable-next-line(unsafe-typecast): the key is 20 bytes
        return bytes32(uint256(uint160(bytes20(key))));
    }

    function _verifiedId(bytes calldata key, bytes32 hash, bytes calldata signature)
        internal
        pure
        override
        returns (bytes32)
    {
        // Gas estimation with a placeholder key must still pay for recovery.
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(hash, signature);
        bytes32 id = keyId(key);
        if (err != ECDSA.RecoverError.NoError || id != bytes32(uint256(uint160(recovered)))) return 0;
        return id;
    }
}
