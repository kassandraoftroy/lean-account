// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IFrameVerifier} from "../interfaces/IFrameVerifier.sol";
import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";

struct Claim {
    address verifier;
    uint8 messageLength;
    bytes key;
}

/// @dev Identical claim mapping and HASCLAIM encoding during creation and wallet operation.
library FrameClaims {
    function lookup(IVerifier verifier, bytes memory key) internal view returns (address, uint8, bytes memory) {
        (bool ok, bytes memory answer) = address(verifier).staticcall(abi.encodeCall(IFrameVerifier.frameClaim, (key)));
        // A 32–64 byte key takes one or two data words after the three fields and key length.
        if (ok && (answer.length == 160 || answer.length == 192)) return abi.decode(answer, (address, uint8, bytes));
        return (address(0), 0, "");
    }

    function resolve(Core.Signer memory signer) internal view returns (Claim memory claim) {
        IVerifier verifier = signer.verifier;
        bytes memory key = signer.key;
        require(address(verifier).code.length != 0, Core.NotAVerifier(verifier));
        (claim.verifier, claim.messageLength, claim.key) = lookup(verifier, key);
        require(
            key.length != 0 && claim.verifier != address(0) && (claim.messageLength == 32 || claim.messageLength == 40)
                && claim.key.length >= 32 && claim.key.length <= 64
                && keccak256(claim.key) != keccak256(new bytes(claim.key.length)) && _reversible(key, claim.key)
                && verifier.isKey(key),
            Core.InvalidKey(verifier, key)
        );
    }

    /// @dev Recover the adapter input from the stored key by removing only zero padding.
    function _reversible(bytes memory key, bytes memory claimKey) private pure returns (bool) {
        return key.length <= claimKey.length
            && keccak256(bytes.concat(new bytes(claimKey.length - key.length), key)) == keccak256(claimKey);
    }

    /// @dev EIP-8141 proves_key accepts either width for the transaction hash.
    function alternateTransactionQuery(Claim memory claim) internal pure returns (bytes memory) {
        uint8 alternate = claim.messageLength == 32 ? 40 : 32;
        return query(Claim(claim.verifier, alternate, claim.key), bytes32(0));
    }

    function query(Claim memory claim, bytes32 digest) internal pure returns (bytes memory input) {
        // forge-lint: disable-next-line(unsafe-typecast): resolve limits the key to 64 bytes.
        uint8 keyLength = uint8(claim.key.length);
        input = abi.encodePacked(
            uint8(3), uint256(uint160(claim.verifier)), keyLength, claim.messageLength, claim.key, digest
        );
        if (claim.messageLength == 40) input = bytes.concat(input, bytes8(0));
    }
}
