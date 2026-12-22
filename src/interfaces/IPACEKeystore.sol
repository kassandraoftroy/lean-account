// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// Test-only assignment for the unassigned native target of ethereum/EIPs#12993.
address constant DEFAULT_PQ_ACCOUNT_DELEGATE = address(uint160(uint256(keccak256("Mock.DefaultPQAccount"))));

/// @notice Single-row subset of the proposed PACE keystore. The read helpers are local to this sketch.
interface IPACEKeystore {
    struct Signer {
        bytes32 id;
        bytes12 config;
        address authenticator;
    }

    function setSigners(Signer[] calldata signers) external;
    function rowCount(address account) external view returns (uint256);
    function isRegistered(address account, bytes32 id, address authenticator) external view returns (bool);
}

/// @dev Mock-only guard so a wallet's arbitrary calls cannot bypass its rotation policy.
interface IKeyUpdateGuard {
    function isKeyUpdateAuthorized() external view returns (bool);
}
