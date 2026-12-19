// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "./IVerifier.sol";

/// @notice One signer shared by all transports, preserved across implementation changes.
interface IPortableAccountCore {
    struct Signer {
        IVerifier verifier;
        bytes key;
    }

    /// @custom:storage-location erc7201:leanaccount.storage.PACE
    struct Layout {
        bool initialized;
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

    /// @dev Mock keystore callback. A direct batch call must not bypass rotation checks.
    function isKeyUpdateAuthorized() external view returns (bool);

    /// @notice Starts at zero after initialization. Each rotation and each migration adds one.
    ///         Independent of the transport's transaction or UserOperation nonce.
    function updateNonce() external view returns (uint256);

    /// @notice Run the destination's optional setup and switch code in one operation.
    ///         The user must trust the destination code, which gains full control of the account.
    function migrate(address implementation, bytes calldata initData) external;
}
