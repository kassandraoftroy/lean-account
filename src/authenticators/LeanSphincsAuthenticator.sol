// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {InlineAuthenticator} from "./InlineAuthenticator.sol";

/// @title LeanSphincsAuthenticator
/// @notice leanSPHINCS:160-v1 uses a 40-byte public key (20-byte seed followed by a 20-byte root).
///         The 6,772-byte signature covers the digest followed by eight zero bytes.
contract LeanSphincsAuthenticator is InlineAuthenticator {
    ILeanSphincs public immutable leanSphincs;

    /// @notice The EVM verifier does not match the pinned upstream runtime.
    error NoLeanSphincs();

    constructor(ILeanSphincs leanSphincs_) InlineAuthenticator(LeanSphincs.PUBLIC_KEY_BYTES) {
        require(LeanSphincs.isValidVerifier(address(leanSphincs_)), NoLeanSphincs());
        leanSphincs = leanSphincs_;
    }

    /// @dev A zero root is not a key: it is an argument left unset.
    function isKey(bytes calldata key) public pure returns (bool) {
        return key.length == LeanSphincs.PUBLIC_KEY_BYTES && bytes20(key[20:]) != 0;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) public view override returns (bytes4) {
        // The upstream EVM verifier reverts on a noncanonical signature length.
        if (signature.length != LeanSphincs.SIGNATURE_BYTES) return 0xffffffff;
        // Even a placeholder key should run the verifier during gas estimation.
        bool validKey = isKey(key);
        bytes memory pk = validKey ? key : new bytes(LeanSphincs.PUBLIC_KEY_BYTES);
        bool verified = leanSphincs.verify(pk, abi.encodePacked(hash, bytes8(0)), signature);
        if (!validKey || !verified) return 0xffffffff;
        return this.verify.selector;
    }

    function keyId(bytes calldata key) public pure override returns (bytes32) {
        return isKey(key) ? keccak256(key) : bytes32(0);
    }
}
