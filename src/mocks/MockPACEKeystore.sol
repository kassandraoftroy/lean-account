// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPACEKeystore} from "../interfaces/IPACEKeystore.sol";
import {IPortableAccountCore} from "../interfaces/IPortableAccountCore.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";

/// @notice Experimental stand-in for a chain's shared PACE keystore. No admin, recovery or native rotation.
contract MockPACEKeystore is IPACEKeystore {
    // Keep all four words at fixed offsets from keccak256(abi.encode(account, 0)).
    // A Solidity storage bytes field would put long keys behind a second hash.
    struct Row {
        IVerifier adapter;
        uint8 keyLength;
        address proofVerifier;
        uint8 messageLength;
        uint8 length;
        bytes32 first;
        bytes32 second;
    }

    mapping(address account => Row) private rows;

    error UnauthorizedWrite();
    error InvalidKey();

    function setKey(Key calldata next) external {
        Row storage row = rows[msg.sender];
        // No callback is possible during construction. Only the first registration can use that path.
        if (msg.sender.code.length == 0) {
            require(address(row.adapter) == address(0), UnauthorizedWrite());
        } else {
            require(IPortableAccountCore(msg.sender).isKeyUpdateAuthorized(), UnauthorizedWrite());
        }
        bytes calldata key = next.key;
        require(
            address(next.adapter) != address(0) && next.proofVerifier != address(0)
                && (next.messageLength == 32 || next.messageLength == 40) && key.length >= 32 && key.length <= 64
                && next.keyLength != 0 && next.keyLength <= key.length,
            InvalidKey()
        );
        row.adapter = next.adapter;
        row.keyLength = next.keyLength;
        row.proofVerifier = next.proofVerifier;
        row.messageLength = next.messageLength;
        // forge-lint: disable-next-line(unsafe-typecast): bounded to 64 bytes above.
        row.length = uint8(key.length);
        row.first = bytes32(key[:32]);
        row.second = bytes32(key[32:]);
    }

    function readKey(address account) external view returns (Key memory) {
        Row storage row = rows[account];
        bytes memory key = abi.encodePacked(row.first, row.second);
        uint256 length = row.length;
        assembly ("memory-safe") {
            mstore(key, length)
        }
        return Key(row.adapter, row.keyLength, row.proofVerifier, row.messageLength, key);
    }
}
