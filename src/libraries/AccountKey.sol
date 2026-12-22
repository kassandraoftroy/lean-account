// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {IPACEKeystore} from "../interfaces/IPACEKeystore.sol";
import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";
import {Claim} from "./FrameClaims.sol";

// Zero-salt CREATE2 deployment of the mock. The proposed protocol address is unassigned.
IPACEKeystore constant PACE_KEYSTORE = IPACEKeystore(0x09E7468050b31e88bf2D7BAD3FB7EE8F73790E8a);
// ERC-7201 namespace leanaccount.storage.PACE. Bind wallet compatibility to this keystore.
bytes32 constant PACE_STORAGE = 0x34b58a37f1994de7f8a3377f840f7d6b7e60e5ec6d5d311c7ab2d53fee4f3c00;
bytes32 constant PACE_ID = keccak256(abi.encode(PACE_STORAGE, PACE_KEYSTORE));

// Programmable wallets cache the preimage in the EIP-8141 layout. The system contract has no local key.
bytes32 constant KEY_SLOT = 0x4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500;

/// @dev Only a matching keystore row authorizes use of the cached public key.
library AccountKey {
    error InvalidAccountKey();
    error WrongRegisteredKey();

    /// @dev One entry from EIPs#12993. The authenticator is a separate field of the row.
    function id(Claim memory claim) internal pure returns (bytes32) {
        // forge-lint: disable-next-line(unsafe-typecast): a validated key is 32 to 64 bytes.
        return keccak256(abi.encodePacked(claim.verifier, uint8(claim.key.length), claim.messageLength, claim.key));
    }

    function registered(address authenticator, Claim memory claim) internal view returns (bool) {
        (bytes12 config, address active) = PACE_KEYSTORE.signer(address(this), id(claim));
        return config == 0 && active != address(0) && active == authenticator;
    }

    /// @dev Register from the account itself. A delegated wallet must adopt an existing row unchanged.
    ///      Assume a sender-specific keystore exception for ERC-7562, including account creation.
    function register(address authenticator, Claim memory claim, bool first) internal {
        if (first && address(this).code.length != 0) {
            uint256 count = PACE_KEYSTORE.rowCount(address(this));
            if (count != 0) {
                require(count == 1 && registered(authenticator, claim), Core.SignerChanged());
                return;
            }
        }
        IPACEKeystore.Signer[] memory signers = new IPACEKeystore.Signer[](1);
        signers[0] = IPACEKeystore.Signer(id(claim), 0, authenticator);
        PACE_KEYSTORE.setSigners(signers);
        require(registered(authenticator, claim), WrongRegisteredKey());
    }

    function _words() private pure returns (bytes32[3] storage words) {
        assembly ("memory-safe") {
            words.slot := KEY_SLOT
        }
    }

    /// @dev FrameClaims.resolve bounds the length. Zero padding fills the final word.
    ///      Leave the third slot untouched when the key fits in two words.
    function cache(Claim memory claim) internal {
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
