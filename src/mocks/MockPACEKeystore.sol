// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPACEKeystore, IKeyUpdateGuard, DEFAULT_PQ_ACCOUNT_DELEGATE} from "../interfaces/IPACEKeystore.sol";

/// @notice Single full key per account. Only the account itself can replace its row.
contract MockPACEKeystore is IPACEKeystore {
    mapping(address account => bytes32) private activeId;
    mapping(bytes32 id => mapping(address account => address authenticator)) private rows;

    error UnauthorizedWrite();
    error InvalidRow();

    event SignerAdded(address indexed account, bytes32 indexed id, address indexed authenticator);
    event SignerRemoved(address indexed account, bytes32 indexed id);

    function setSigners(Signer[] calldata signers) external {
        require(signers.length == 1, InvalidRow());
        Signer calldata next = signers[0];
        require(next.id != 0 && next.config == 0 && next.authenticator != address(0), InvalidRow());

        bytes32 previous = activeId[msg.sender];
        if (msg.sender.code.length == 0) {
            // A constructor has no runtime to call back into.
            require(previous == 0, UnauthorizedWrite());
        } else if (msg.sender.codehash != keccak256(abi.encodePacked(hex"ef0101", DEFAULT_PQ_ACCOUNT_DELEGATE))) {
            require(IKeyUpdateGuard(msg.sender).isKeyUpdateAuthorized(), UnauthorizedWrite());
        }

        if (previous != 0) {
            delete rows[previous][msg.sender];
            emit SignerRemoved(msg.sender, previous);
        }
        activeId[msg.sender] = next.id;
        rows[next.id][msg.sender] = next.authenticator;
        emit SignerAdded(msg.sender, next.id, next.authenticator);
    }

    /// @dev A single slot read for VERIFY. Zero authenticator means the row is absent.
    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator) {
        return (bytes12(0), rows[id][account]);
    }

    function rowCount(address account) external view returns (uint256) {
        return activeId[account] == 0 ? 0 : 1;
    }
}
