// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPACEKeystore, IKeyUpdateGuard, DEFAULT_PQ_ACCOUNT_DELEGATE} from "../interfaces/IPACEKeystore.sol";

/// @notice Single full key per account. Models the two native storage reads in ethereum/EIPs#12993.
/// @dev No admin or recovery. The caller owns its row. The protocol reads slots 0 and 2 directly.
contract MockPACEKeystore is IPACEKeystore {
    mapping(address account => uint256) public rowCount;
    mapping(address account => bytes32) private activeId;
    mapping(bytes32 id => mapping(address account => bytes32)) private rows;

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
        } else {
            rowCount[msg.sender] = 1;
        }
        activeId[msg.sender] = next.id;
        // The high 12 bytes are zero config. The low 20 bytes hold the authenticator.
        rows[next.id][msg.sender] = bytes32(uint256(uint160(next.authenticator)));
        emit SignerAdded(msg.sender, next.id, next.authenticator);
    }

    function isRegistered(address account, bytes32 id, address authenticator) external view returns (bool) {
        return authenticator != address(0) && rowCount[account] == 1
            && rows[id][account] == bytes32(uint256(uint160(authenticator)));
    }
}
