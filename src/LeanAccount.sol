// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IUniversalAccountFactory} from "./interfaces/IUniversalAccountFactory.sol";
import {LeanAccountBase} from "./LeanAccountBase.sol";
import {SignerValidation} from "./libraries/SignerValidation.sol";

/// @notice Frames account with signer rotation. The factory uses it as the initial implementation of every proxy.
///         A standalone deployment with initial signers has fixed code. An empty list creates an implementation
///         for proxies or delegated EOAs.
contract LeanAccount is LeanAccountBase {
    IUniversalAccountFactory private immutable FACTORY = IUniversalAccountFactory(msg.sender);

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant MIGRATE_TYPEHASH =
        keccak256("Migrate(address bootloader,address implementation,bytes initData,uint256 deadline)");

    error WrongInitialSigners();
    error InvalidAuthorization();

    constructor(Signer[] memory initialSigners, address frameHelper_) LeanAccountBase(frameHelper_) {
        if (initialSigners.length != 0) _setInitialSigners(initialSigners);
    }

    /// @notice Check the native claims of one committed signer without writing the signer list in the
    ///         validation prefix. `signer` and `data` are those of verifyFrame.
    function verifyInitialFrame(Signer[] calldata initial, uint256 signer, bytes calldata data) external {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        _requireInitial(initial);
        require(signer < initial.length, NoSigners());
        _requireClaims(initial[signer], data, _sigHash());
        _approveFrame();
    }

    /// @notice Anyone can record the exact initial list after deployment, including after payment approval.
    function initializeProxy(Signer[] calldata initial) external {
        _requireInitial(initial);
        if (_signers().length == 0) _replaceSigners(initial);
    }

    function _requireInitial(Signer[] memory initial) private view {
        // A rotation or migration permanently closes activation, even if the original keys return.
        require(updateNonce() == 0, AlreadyInitialized());
        require(ERC1967Utils.getImplementation() == IMPLEMENTATION && !_isDelegated(), NotPortableAccount());
        require(FACTORY.getAddress(initial) == address(this), WrongInitialSigners());
    }

    /// @notice The proxy address commits to the complete ordered signer list. Delivery is permissionless.
    function migrationHash(address account, address target, bytes calldata initData, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Bootloader"), keccak256("1"), block.chainid, account));
        bytes32 message = keccak256(abi.encode(MIGRATE_TYPEHASH, IMPLEMENTATION, target, keccak256(initData), deadline));
        return MessageHashUtils.toTypedDataHash(domain, message);
    }

    /// @notice The same authorization works at creation or on a previously deployed bootloader proxy.
    function migrateSigned(address target, bytes calldata initData, uint256 deadline, bytes calldata signature)
        external
    {
        require(block.timestamp <= deadline, InvalidAuthorization());
        Signer[] memory current = _signers();
        _requireInitial(current);
        bytes32 hash = migrationHash(address(this), target, initData, deadline);
        require(SignerValidation.validate(current, signature, hash) == 0, InvalidAuthorization());
        // Setup sees the account itself as caller, regardless of who submitted the authorization.
        this.migrate(target, initData);
    }
}
