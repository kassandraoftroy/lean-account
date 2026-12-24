// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IKeyId} from "../interfaces/IKeyId.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";

/// @dev EIP-8571 data is a fixed-length public key followed by an inline signature.
abstract contract InlineAuthenticator is IAuthenticator, IKeyId, IVerifier {
    uint256 private immutable KEY_LENGTH;

    constructor(uint256 keyLength) {
        KEY_LENGTH = keyLength;
    }

    function keyId(bytes calldata key) public pure virtual returns (bytes32);
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) public view virtual returns (bytes4);

    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32) {
        if (hash == 0 || data.length < KEY_LENGTH) return 0;
        if (data.length == KEY_LENGTH) return _claim(hash, data);
        bytes calldata key = data[:KEY_LENGTH];
        return verify(key, hash, data[KEY_LENGTH:]) == this.verify.selector ? keyId(key) : bytes32(0);
    }

    function authenticateTransaction(bytes calldata data) external view returns (bytes32) {
        return _claim(0, data);
    }

    /// @dev Only authenticators with an additional source of proofs can accept a key alone.
    function _claim(bytes32, bytes calldata) internal view virtual returns (bytes32) {
        return 0;
    }
}
