// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IKeyId} from "../interfaces/IKeyId.sol";
import {IPortableAccount} from "../interfaces/IPortableAccount.sol";
import {IAuthenticator} from "../interfaces/IAuthenticator.sol";

library SignerValidation {
    /// @dev Fail closed on reverts and malformed results. Copy at most a word, including
    ///      on failure. No fixed gas budget is imposed on the authenticator.
    function _word(IAuthenticator authenticator, bytes memory input) private view returns (bytes32 result) {
        assembly ("memory-safe") {
            let ok := staticcall(gas(), authenticator, add(input, 32), mload(input), 0, 32)
            if and(ok, eq(returndatasize(), 32)) { result := mload(0) }
        }
    }

    function keyId(IPortableAccount.Signer memory signer) internal view returns (bytes32) {
        if (signer.key.length == 0) return 0;
        return _word(signer.authenticator, abi.encodeCall(IKeyId.keyId, (signer.key)));
    }

    function verify(IPortableAccount.Signer memory signer, bytes32 id, bytes32 hash, bytes memory proof)
        internal
        view
        returns (bool)
    {
        if (hash == 0 || id == 0 || signer.key.length == 0 || proof.length == 0) return false;
        return _word(
            signer.authenticator, abi.encodeCall(IAuthenticator.authenticate, (hash, bytes.concat(signer.key, proof)))
        ) == id;
    }

    function authenticate(IPortableAccount.Signer memory signer, bytes32 hash) internal view returns (bytes32) {
        bytes memory input = hash == 0
            ? abi.encodeCall(IAuthenticator.authenticateTransaction, (signer.key))
            : abi.encodeCall(IAuthenticator.authenticate, (hash, signer.key));
        return _word(signer.authenticator, input);
    }
}
