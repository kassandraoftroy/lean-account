// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {Claim} from "./FrameClaims.sol";

// EIP-8141 account key, ERC-7201 namespace eip8141.key.
bytes32 constant KEY_SLOT = 0x4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500;

/// @dev The protocol reads verifier (20 bytes) || length (1 byte) || key (32..64 bytes).
library AccountKey {
    error InvalidAccountKey();

    function _words() private pure returns (bytes32[3] storage words) {
        assembly ("memory-safe") {
            words.slot := KEY_SLOT
        }
    }

    function isSet() internal view returns (bool) {
        return _words()[0] != 0;
    }

    function matches(Claim memory claim) internal view returns (bool) {
        (address verifier, bytes memory key) = read();
        return claim.verifier == verifier && keccak256(claim.key) == keccak256(key);
    }

    /// @dev FrameClaims.resolve bounds the length. Zero padding fills the final word.
    ///      Leave the third slot untouched when the key fits in two words.
    function store(Claim memory claim) internal {
        uint256 length = claim.key.length;
        // forge-lint: disable-next-line(unsafe-typecast): FrameClaims.resolve bounds the length.
        bytes memory row = abi.encodePacked(claim.verifier, uint8(length), claim.key, bytes32(0));
        assembly ("memory-safe") {
            sstore(KEY_SLOT, mload(add(row, 32)))
            sstore(add(KEY_SLOT, 1), mload(add(row, 64)))
            if gt(length, 43) { sstore(add(KEY_SLOT, 2), mload(add(row, 96))) }
        }
    }

    function read() internal view returns (address verifier, bytes memory key) {
        bytes32[3] storage words = _words();
        bytes32 header = words[0];
        // forge-lint: disable-next-line(unsafe-typecast): only the first 20 bytes encode the verifier.
        verifier = address(bytes20(header));
        uint256 length = uint8(header[20]);
        require(verifier != address(0) && length >= 32 && length <= 64, InvalidAccountKey());
        bytes memory row = abi.encodePacked(header, words[1], length > 43 ? words[2] : bytes32(0));
        key = Bytes.slice(row, 21, 21 + length);
    }
}
