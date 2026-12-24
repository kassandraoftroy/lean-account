// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IKeyId} from "../interfaces/IKeyId.sol";

/// @dev A key alone selects a claim in Frame-capable subclasses. Any trailing bytes select
///      inline verification exclusively, including for ERC-1271 calls outside Frames.
abstract contract InlineAuthenticator is IAuthenticator, IKeyId, IERC7913SignatureVerifier {
    uint256 private immutable KEY_LENGTH;

    constructor(uint256 keyLength) {
        KEY_LENGTH = keyLength;
    }

    function keyId(bytes calldata key) public pure virtual returns (bytes32);

    /// @dev Return the key ID for a valid inline proof, or zero on failure.
    function _verifiedId(bytes calldata key, bytes32 hash, bytes calldata signature)
        internal
        view
        virtual
        returns (bytes32);

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return _verifiedId(key, hash, signature) != 0 ? IERC7913SignatureVerifier.verify.selector : bytes4(0xffffffff);
    }

    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32) {
        if (hash == 0 || data.length < KEY_LENGTH) return 0;
        if (data.length == KEY_LENGTH) return _claim(hash, data);
        return _verifiedId(data[:KEY_LENGTH], hash, data[KEY_LENGTH:]);
    }

    function authenticateTransaction(bytes calldata key) external view returns (bytes32) {
        // Only this entry point can use the zero alias for the current transaction hash.
        return _claim(0, key);
    }

    /// @dev Only authenticators with an additional source of proofs can accept a key alone.
    function _claim(bytes32, bytes calldata) internal view virtual returns (bytes32) {
        return 0;
    }
}
