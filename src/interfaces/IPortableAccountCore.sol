// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "./IVerifier.sol";

// ERC-7201 namespace leanaccount.storage.Signer. The key itself lives at eip8141.key.
bytes32 constant SIGNER_STORAGE = 0x774aa185e783699d488c9663a4a13d536fd83a63b16332fc393afa917d7f9600;

/// @notice Programmable wallets share one signer across transports and implementation changes.
/// @dev Only the account key at KEY_SLOT is shared with the EIP-8141 default code.
///      The Solidity ABI and the metadata below are wallet extensions.
interface IPortableAccountCore {
    struct Signer {
        IVerifier verifier;
        bytes key;
    }

    /// @dev The adapter consumes the last keyLength bytes of the protocol key.
    ///      messageLength pins the ERC-1271 claim format. Either transaction hash width is valid.
    /// @custom:storage-location erc7201:leanaccount.storage.Signer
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

    function signer() external view returns (Signer memory);

    /// @notice Starts at zero after initialization. Each rotation and each migration adds one.
    ///         Independent of the transport's transaction or UserOperation nonce.
    function updateNonce() external view returns (uint256);

    /// @notice Run the destination's optional setup and switch code in one operation.
    ///         The user must trust the destination code, which gains full control of the account.
    function migrate(address implementation, bytes calldata initData) external;
}
