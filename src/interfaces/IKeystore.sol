// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

// EIP-8571 by Mislav Javor and Chris Hunter, https://eips.ethereum.org/EIPS/eip-8571
interface IKeystore {
    event SignerAdded(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);
    event SignerRemoved(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);

    error InvalidKey(address authenticator, bytes32 id);
    error DuplicateSigner(bytes32 id);
    error UnknownSigner(bytes32 id);
    error NoFullKey();

    function authenticate(address account, bytes32 hash, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config);
    function authenticateTransaction(address account, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config);
    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator);
    function signerCount(address account) external view returns (uint256 all, uint256 full);

    function addSigner(bytes32 id, bytes12 config, address authenticator) external;
    function removeSigner(bytes32 id) external;
}
