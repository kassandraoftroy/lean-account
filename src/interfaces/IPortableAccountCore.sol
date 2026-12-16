// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// ERC-7201 namespace shared by the bootloader, deployed proxies and delegated EOAs.
// keccak256(abi.encode(uint256(keccak256("leanaccount.storage.LeanAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant SIGNER_STORAGE = 0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00;

/// @notice One ordered, nonempty list of keys. Each key controls the account on its own. A policy over several
///         keys, such as "all of them", is an authenticator that holds them as one key (see AllOf).
///         The list lives at the account address and survives migration, including any prior rotations.
interface IPortableAccountCore {
    /// @notice One key. `authenticator` is the verifier contract that checks its signatures, and `id` names the
    ///         key under that contract: an address in a word, or the hash of a public key or of a key set.
    ///         `config` is 12 bytes for the account to read. The accounts here define no value for it and
    ///         accept only zero.
    struct Signer {
        bytes32 id;
        bytes12 config;
        address authenticator;
    }

    /// @custom:storage-location erc7201:leanaccount.storage.LeanAccount
    struct Layout {
        Signer[] signers;
        uint256 updateNonce;
    }

    event SignerAdded(bytes32 indexed id, address indexed authenticator, bytes12 config);
    event SignerRemoved(bytes32 indexed id, address indexed authenticator, bytes12 config);
    event Migrated(address indexed implementation);

    error AlreadyInitialized();
    error NoSigners();
    error NotAVerifier(address authenticator);
    error InvalidKey(address authenticator, bytes32 id);
    error DuplicateSigner(address authenticator, bytes32 id);
    error NotSelf();
    error InvalidImplementation(address implementation);
    error NotPortableAccount();
    error SignersChanged();
    error UpdateNonceChanged();

    function signers() external view returns (Signer[] memory);

    /// @notice Starts at zero after initialization. Each rotation and each migration adds one.
    ///         Independent of the transport's transaction or UserOperation nonce.
    function updateNonce() external view returns (uint256);

    /// @notice Run the destination's optional setup and switch code in one operation.
    ///         The user must trust the destination code, which gains full control of the account.
    function migrate(address implementation, bytes calldata initData) external;
}
