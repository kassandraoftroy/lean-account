// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";
import {IFrameVerifier} from "../interfaces/IFrameVerifier.sol";

/// @title EcdsaVerifier
/// @notice The key is a 20-byte Ethereum address. ERC-4337 uses `r || s || v` with v = 27 or 28
///         over the unprefixed hash. The Frames proof verifier uses `v || r || s` with v = 0 or 1.
contract EcdsaVerifier is IVerifier, IFrameVerifier {
    /// @dev The protocol verifier address in the EIP-8141 draft.
    address private constant SECP256K1_FRAME_VERIFIER = address(0x81a1);

    function isKey(bytes calldata key) public pure returns (bool) {
        // forge-lint: disable-next-line(unsafe-typecast): the key is 20 bytes
        return key.length == 20 && bytes20(key) != 0;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external pure returns (bytes4) {
        // Gas estimation with a placeholder key must still pay for recovery.
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(hash, signature);
        // forge-lint: disable-next-line(unsafe-typecast): isKey checks that the key is 20 bytes
        if (!isKey(key) || err != ECDSA.RecoverError.NoError || recovered != address(bytes20(key))) return 0xffffffff;
        return this.verify.selector;
    }

    function frameClaim(bytes calldata key) external pure returns (address, uint8, bytes memory) {
        if (!isKey(key)) return (address(0), 0, "");
        // forge-lint: disable-next-line(unsafe-typecast): isKey checks that the key is 20 bytes
        return (SECP256K1_FRAME_VERIFIER, 32, abi.encode(address(bytes20(key))));
    }
}
