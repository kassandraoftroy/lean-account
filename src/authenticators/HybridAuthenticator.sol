// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IKeyId} from "../interfaces/IKeyId.sol";
import {EcdsaAuthenticator} from "./EcdsaAuthenticator.sol";
import {LeanSphincsAuthenticator} from "./LeanSphincsAuthenticator.sol";

/// @notice One signer requiring both ECDSA and leanSPHINCS over the same message or transaction.
/// @dev The key is the packed Ethereum address followed by the leanSPHINCS public key.
///      Inline proofs append r || s || v and then the leanSPHINCS signature.
contract HybridAuthenticator is IAuthenticator, IKeyId {
    uint256 private constant KEY_LENGTH = 20 + LeanSphincs.PUBLIC_KEY_BYTES;
    uint256 private constant PQ_PROOF_OFFSET = KEY_LENGTH + 65;

    EcdsaAuthenticator public immutable ecdsa;
    LeanSphincsAuthenticator public immutable leanSphincs;

    error InvalidAuthenticators();

    constructor(EcdsaAuthenticator ecdsa_, LeanSphincsAuthenticator leanSphincs_) {
        require(
            address(ecdsa_).code.length != 0 && address(leanSphincs_).code.length != 0
                && address(ecdsa_) != address(leanSphincs_),
            InvalidAuthenticators()
        );
        ecdsa = ecdsa_;
        leanSphincs = leanSphincs_;
    }

    function keyId(bytes calldata key) external view returns (bytes32) {
        if (key.length != KEY_LENGTH || ecdsa.keyId(key[:20]) == 0 || leanSphincs.keyId(key[20:]) == 0) return 0;
        return keccak256(key);
    }

    function authenticateTransaction(bytes calldata key) external view returns (bytes32) {
        if (key.length != KEY_LENGTH) return 0;
        return _both(key, ecdsa.authenticateTransaction(key[:20]), leanSphincs.authenticateTransaction(key[20:]));
    }

    /// @dev Key alone requires both authenticators to support claims. Inline data needs both proofs.
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32) {
        if (hash == 0) return 0;
        if (data.length == KEY_LENGTH) {
            return _both(data, ecdsa.authenticate(hash, data[:20]), leanSphincs.authenticate(hash, data[20:]));
        }
        if (data.length != PQ_PROOF_OFFSET + LeanSphincs.SIGNATURE_BYTES) return 0;

        // Run both checks even when the first signature is a placeholder for gas estimation.
        bytes32 first = ecdsa.authenticate(hash, bytes.concat(data[:20], data[KEY_LENGTH:PQ_PROOF_OFFSET]));
        bytes32 second = leanSphincs.authenticate(hash, bytes.concat(data[20:KEY_LENGTH], data[PQ_PROOF_OFFSET:]));
        return _both(data[:KEY_LENGTH], first, second);
    }

    function _both(bytes calldata key, bytes32 first, bytes32 second) private view returns (bytes32) {
        if (first == 0 || second == 0) return 0;
        if (first != ecdsa.keyId(key[:20]) || second != leanSphincs.keyId(key[20:])) return 0;
        return keccak256(key);
    }
}
