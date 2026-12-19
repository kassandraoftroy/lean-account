// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPACEKeystore} from "../interfaces/IPACEKeystore.sol";
import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";
import {Claim} from "./FrameClaims.sol";

// Provisional zero-salt CREATE2 deployment of MockPACEKeystore for this sketch.
IPACEKeystore constant PACE_KEYSTORE = IPACEKeystore(0x8ed2512602e501d1a3261304484a1fD095e10d9F);

// ERC-7201 namespace leanaccount.storage.PACE. Only the activation flag and update nonce live here.
bytes32 constant PACE_STORAGE = 0x34b58a37f1994de7f8a3377f840f7d6b7e60e5ec6d5d311c7ab2d53fee4f3c00;
bytes32 constant PACE_ID = keccak256(abi.encode(PACE_STORAGE, PACE_KEYSTORE));

/// @dev One external record for both native and programmable accounts.
library AccountKey {
    error InvalidAccountKey();
    error WrongRegisteredKey();

    /// @dev The adapter may use the same bytes or left-pad them, e.g. an address in a word.
    function reversible(bytes memory key, bytes memory claimKey) internal pure returns (bool) {
        return key.length <= claimKey.length
            && keccak256(bytes.concat(new bytes(claimKey.length - key.length), key)) == keccak256(claimKey);
    }

    function read() internal view returns (IPACEKeystore.Key memory) {
        return PACE_KEYSTORE.readKey(address(this));
    }

    function write(Core.Signer memory next, Claim memory claim, bool first) internal {
        // forge-lint: disable-next-line(unsafe-typecast): a reversible input fits in the 64-byte claim.
        uint8 keyLength = uint8(next.key.length);
        IPACEKeystore.Key memory row =
            IPACEKeystore.Key(next.verifier, keyLength, claim.verifier, claim.messageLength, claim.key);
        if (first && address(this).code.length != 0) {
            IPACEKeystore.Key memory existing = read();
            if (address(existing.adapter) != address(0)) {
                require(keccak256(abi.encode(existing)) == keccak256(abi.encode(row)), Core.SignerChanged());
                return;
            }
        }
        PACE_KEYSTORE.setKey(row);
        require(keccak256(abi.encode(read())) == keccak256(abi.encode(row)), WrongRegisteredKey());
    }
}
