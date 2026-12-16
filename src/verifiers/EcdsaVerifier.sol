// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";
import {IFrameVerifier} from "../interfaces/IFrameVerifier.sol";

/// @title EcdsaVerifier
/// @notice The key is an Ethereum address in a 32-byte word, which is also the key of its Frames claim.
///         ERC-4337 uses `r || s || v` with v = 27 or 28 over the unprefixed hash. The Frames proof
///         verifier uses `v || r || s` with v = 0 or 1.
contract EcdsaVerifier is IVerifier, IFrameVerifier {
    /// @dev The protocol verifier address in the EIP-8141 draft.
    address private constant SECP256K1_FRAME_VERIFIER = address(0x81a1);

    function isKey(bytes calldata key) public pure returns (bool) {
        // forge-lint: disable-next-line(unsafe-typecast): the key is 32 bytes
        return key.length == 32 && bytes32(key) != 0 && uint256(bytes32(key)) >> 160 == 0;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external pure returns (bytes4) {
        if (!isKey(key)) return 0xffffffff;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(hash, signature);
        // forge-lint: disable-next-line(unsafe-typecast): isKey checks that the key is 32 bytes
        if (err != ECDSA.RecoverError.NoError || uint256(uint160(recovered)) != uint256(bytes32(key))) {
            return 0xffffffff;
        }
        return this.verify.selector;
    }

    function frameClaims(bytes calldata key, bytes calldata data) external pure returns (Claim[] memory claims) {
        require(isKey(key), UnsupportedKey());
        if (data.length != 0) return claims;
        claims = new Claim[](1);
        // forge-lint: disable-next-line(unsafe-typecast): isKey checks that the key is 32 bytes
        claims[0] = Claim(SECP256K1_FRAME_VERIFIER, bytes32(key));
    }
}
