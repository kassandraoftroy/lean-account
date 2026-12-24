// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {InlineAuthenticator} from "./InlineAuthenticator.sol";

/// @title EcdsaAuthenticator
/// @notice The key is a 20-byte Ethereum address. ERC-4337 uses `r || s || v` with v = 27 or 28
///         over the unprefixed hash.
contract EcdsaAuthenticator is InlineAuthenticator {
    constructor() InlineAuthenticator(20) {}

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
}
