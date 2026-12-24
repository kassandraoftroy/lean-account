// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {IAuthenticator} from "./interfaces/IAuthenticator.sol";
import {IKeystore} from "./interfaces/IKeystore.sol";

// EIP-8571 by Mislav Javor and Chris Hunter, https://eips.ethereum.org/EIPS/eip-8571
contract Keystore is IKeystore {
    /// One slot: the config in the high 12 bytes, the authenticator in the low 20.
    struct Row {
        address authenticator;
        bytes12 config;
    }

    /// One slot: the number of full keys in the high 16 bytes, the number of all rows in the low 16.
    struct Count {
        uint128 all;
        uint128 full;
    }

    /// The account is the last key of every mapping, so every slot is keccak256(account || x).
    /// Validation does not read the counts.
    mapping(address account => Count) private _counts;
    /// Not used. It keeps the rows at mapping slot 2.
    uint256 private _unused;
    mapping(bytes32 id => mapping(address account => Row)) private _rows;

    function authenticate(address account, bytes32 hash, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config)
    {
        // EIP-8141 reads a zero message as the hash of the current transaction, so a zero hash is refused here.
        if (hash == 0 || auth.length < 20) return (0, 0);
        return _lookUp(account, auth, abi.encodeCall(IAuthenticator.authenticate, (hash, auth[20:])));
    }

    function authenticateTransaction(address account, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config)
    {
        if (auth.length < 20) return (0, 0);
        return _lookUp(account, auth, abi.encodeCall(IAuthenticator.authenticateTransaction, (auth[20:])));
    }

    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator) {
        Row storage row = _rows[id][account];
        return (row.config, row.authenticator);
    }

    function signerCount(address account) external view returns (uint256 all, uint256 full) {
        Count storage count = _counts[account];
        return (count.all, count.full);
    }

    function addSigner(bytes32 id, bytes12 config, address authenticator) external {
        require(id != 0 && authenticator != address(0), InvalidKey(authenticator, id));
        Row storage row = _rows[id][msg.sender];
        require(row.authenticator == address(0), DuplicateSigner(id));
        Count storage count = _counts[msg.sender];
        if (config == 0) {
            ++count.full;
        } else {
            // The first row of an account is a full key.
            require(count.full != 0, NoFullKey());
        }
        ++count.all;
        row.authenticator = authenticator;
        row.config = config;
        emit SignerAdded(msg.sender, id, authenticator, config);
    }

    function removeSigner(bytes32 id) external {
        Row storage row = _rows[id][msg.sender];
        (address authenticator, bytes12 config) = (row.authenticator, row.config);
        require(authenticator != address(0), UnknownSigner(id));
        Count storage count = _counts[msg.sender];
        if (config == 0) {
            // The last full key stays.
            require(count.full > 1, NoFullKey());
            --count.full;
        }
        --count.all;
        delete _rows[id][msg.sender];
        emit SignerRemoved(msg.sender, id, authenticator, config);
    }

    /// Asks the authenticator that `auth` names for the id of the key, and reads the account's row for it.
    function _lookUp(address account, bytes calldata auth, bytes memory question)
        private
        view
        returns (bytes32 id, bytes12 config)
    {
        address authenticator = address(bytes20(auth[:20]));
        id = _word(authenticator, question);
        Row storage row = _rows[id][account];
        // The authenticator vouches only for the rows that name it.
        if (id == 0 || row.authenticator != authenticator) return (0, 0);
        config = row.config;
    }

    /// The one word that a static call answers. Zero if the call fails or answers anything else.
    /// Only the first word of an answer is copied, so a long answer costs the Keystore nothing.
    function _word(address target, bytes memory input) private view returns (bytes32 word) {
        assembly ("memory-safe") {
            // A gas limit above what is left gives the call all but one 64th of the gas.
            let ok := staticcall(not(0), target, add(input, 0x20), mload(input), 0, 0x20)
            if and(ok, eq(returndatasize(), 0x20)) { word := mload(0) }
        }
    }
}
