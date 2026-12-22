// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "./IVerifier.sol";

/// @notice Programmable wallets share one signer across transports and implementation changes.
/// @dev The default account system contract shares only the external PACE row.
interface IPortableAccountCore {
    struct Signer {
        IVerifier verifier;
        bytes key;
    }

    /// @dev The adapter consumes the last keyLength bytes of the cached claim key.
    ///      The keystore id commits to the verifier, both lengths and the full claim key.
    /// @custom:storage-location erc7201:leanaccount.storage.PACE
    struct Layout {
        IVerifier adapter;
        uint8 keyLength;
        uint8 messageLength;
        uint256 updateNonce;
    }

    event SignerAdded(IVerifier indexed verifier, bytes key);
    event SignerRemoved(IVerifier indexed verifier, bytes key);
    event Migrated(address indexed implementation);

    error AlreadyInitialized();
    error NoSigner();
    error NotAVerifier(IVerifier verifier);
    error InvalidKey(IVerifier verifier, bytes key);
    error NotSelf();
    error InvalidImplementation(address implementation);
    error NotPortableAccount();
    error SignerChanged();
    error UpdateNonceChanged();

    /// @notice Starts at zero after initialization. Each rotation and each migration adds one.
    ///         Independent of the transport's transaction or UserOperation nonce.
    function updateNonce() external view returns (uint256);

    /// @notice Run the destination's optional setup and switch code in one operation.
    ///         The user must trust the destination code, which gains full control of the account.
    function migrate(address implementation, bytes calldata initData) external;
}
