// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IKeyId} from "../interfaces/IKeyId.sol";
import {IPortableAccountCore} from "../interfaces/IPortableAccountCore.sol";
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

    function keyId(IPortableAccountCore.Signer memory signer) internal view returns (bytes32) {
        if (signer.key.length == 0) return 0;
        return _word(signer.authenticator, abi.encodeCall(IKeyId.keyId, (signer.key)));
    }
}
