// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {IExecution4337} from "./interfaces/IExecution4337.sol";
import {IVerifier} from "./interfaces/IVerifier.sol";
import {LeanAccountBase} from "./LeanAccountBase.sol";
import {SignerValidation} from "./libraries/SignerValidation.sol";

/// @notice A Frames account with an additional ERC-4337 entry point. Both paths use the same signer list.
///         A UserOperation signature is the index of one signer on one byte, then that signer's signature.
contract LeanAccountWith4337 is LeanAccountBase, BaseAccount, IExecution4337 {
    using TransientSlot for *;

    bytes3 private constant ECDSA_DISABLED_PREFIX = 0xef0101;

    bytes4 private constant UPDATE_VERSION = "BL01";
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant UPDATE_TYPEHASH =
        keccak256("ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)");
    bytes32 private constant PENDING_EXECUTION = keccak256("leanaccount.storage.PendingExecution");

    bytes32 private constant SIGNER_TYPEHASH = keccak256("Signer(bytes32 id,bytes12 config,address authenticator)");
    bytes32 private constant SET_SIGNERS_TYPEHASH =
        keccak256("SetSigners(Signer[] signers)Signer(bytes32 id,bytes12 config,address authenticator)");
    bytes32 private constant INITIALIZE_TYPEHASH = keccak256(
        "Initialize4337(address implementation,Signer[] signers)Signer(bytes32 id,bytes12 config,address authenticator)"
    );

    /// @custom:storage-location erc7201:leanaccount.storage.SignerProofs
    struct SignerProofs {
        mapping(bytes32 => bool) registered;
    }

    bytes32 private constant SIGNER_PROOFS_SLOT = 0xf26fd53e346e694f41e619ed16958c68358c9274890e9adcecad906f76beb100;

    IEntryPoint private immutable ENTRY_POINT;
    address private immutable SENDER_CREATOR;

    error NotInitializer();
    error FramesInitializationRequired();
    error InvalidProof();
    error InvalidUpdate();
    error PendingExecution();
    error UnsupportedExecution();

    constructor(IEntryPoint entryPoint_, address frameHelper_) LeanAccountBase(frameHelper_) {
        ENTRY_POINT = entryPoint_;
        // Avoid a call back into the EntryPoint during validation (ERC-7562).
        SENDER_CREATOR = address(entryPoint_.senderCreator());
    }

    /// @notice Initialize an ERC-1967 proxy at creation, or a delegated EOA in a call to itself.
    ///         This path does not execute Frame instructions.
    function initialize4337(Signer[] memory signers_) external {
        _requireUninitialized();
        require(msg.sender == address(this) || address(this).code.length == 0, NotInitializer());
        // A newly ECDSA-disabled EOA must prove its incoming signer set through the Frames initializer.
        require(
            address(this).code.length != 23 || bytes3(address(this).code) != ECDSA_DISABLED_PREFIX,
            FramesInitializationRequired()
        );
        _setInitialSigners(signers_);
    }

    /// @notice EIP-7702 setup via a sponsored UserOperation. The delegation authorizes code only.
    ///         The EOA separately signs the initial policy. One incoming signer authorizes the UserOperation.
    function initializeSponsored4337(Signer[] calldata signers_, bytes calldata authorization) external {
        _requireUninitialized();
        require(msg.sender == SENDER_CREATOR, NotInitializer());
        require(address(this).codehash == keccak256(abi.encodePacked(hex"ef0100", IMPLEMENTATION)), NotInitializer());
        (address recovered, ECDSA.RecoverError err,) =
            ECDSA.tryRecoverCalldata(sponsoredSetupHash(address(this), signers_), authorization);
        require(err == ECDSA.RecoverError.NoError && recovered == address(this), InvalidProof());
        _setInitialSigners(signers_);
    }

    /// @notice Call on the implementation before signing the delegation. This authorization is for setup only.
    function sponsoredSetupHash(address account, Signer[] memory signers_) public view returns (bytes32) {
        bytes32 message = keccak256(abi.encode(INITIALIZE_TYPEHASH, IMPLEMENTATION, _hashSigners(signers_)));
        return _typedDataHash(account, message);
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return ENTRY_POINT;
    }

    /// @notice Prove possession of a proposed signer list without adding the proofs to a UserOperation.
    ///         A relay can submit this first when the proofs would exceed the public mempool size limit.
    function proveSigners4337(Signer[] memory signers_, bytes[] calldata proofs) external {
        _checkSigners(signers_);
        bytes32 digest = setSignersHash(signers_);
        // The current list can change before these proofs are used, so every proposed signer proves here.
        _requireSignerProofs(signers_, proofs, digest, true);
        _signerProofs().registered[digest] = true;
    }

    /// @notice Replace the signer list via a self-call. One current signer authorizes the UserOperation.
    ///         Pass one proof per proposed signer here, empty for a signer that stays in the list, or an
    ///         empty array after registering the proofs separately.
    function setSigners4337(Signer[] memory signers_, bytes[] calldata proofs) external onlySelf {
        _setSigners4337(signers_, proofs);
    }

    /// @notice Use directly as UserOperation callData. One current signer authorizes the entire
    ///         operation. The proposed signers prove possession as in setSigners4337.
    function setSignersAndMigrate4337(
        Signer[] memory next,
        bytes[] calldata proofs,
        address target,
        bytes calldata initData
    ) external {
        _requireFromEntryPoint();
        _setSigners4337(next, proofs);
        _migrate(target, initData);
    }

    function _setSigners4337(Signer[] memory signers_, bytes[] memory proofs) private {
        _checkSigners(signers_);
        bytes32 digest = setSignersHash(signers_);
        SignerProofs storage signerProofs = _signerProofs();
        if (proofs.length == 0) {
            require(signerProofs.registered[digest], InvalidProof());
        } else {
            _requireSignerProofs(signers_, proofs, digest, false);
        }
        delete signerProofs.registered[digest];
        _replaceSigners(signers_);
    }

    /// @notice The EIP-712 digest a proposed signer signs to prove possession for this ordered list.
    function setSignersHash(Signer[] memory signers_) public view returns (bytes32) {
        return _typedDataHash(address(this), keccak256(abi.encode(SET_SIGNERS_TYPEHASH, _hashSigners(signers_))));
    }

    function _hashSigners(Signer[] memory signers_) private pure returns (bytes32) {
        bytes32[] memory hashes = new bytes32[](signers_.length);
        for (uint256 i = 0; i < hashes.length; ++i) {
            hashes[i] =
                keccak256(abi.encode(SIGNER_TYPEHASH, signers_[i].id, signers_[i].config, signers_[i].authenticator));
        }
        return keccak256(abi.encodePacked(hashes));
    }

    /// @dev A signer that joins the list proves possession. With `all`, so does a signer that is in it.
    function _requireSignerProofs(Signer[] memory signers_, bytes[] memory proofs, bytes32 digest, bool all)
        private
        view
    {
        require(proofs.length == signers_.length, InvalidProof());
        for (uint256 i = 0; i < signers_.length; ++i) {
            if (!all && _isSigner(signers_[i])) continue;
            require(SignerValidation.verify(signers_[i], digest, proofs[i]), InvalidProof());
        }
    }

    function _signerProofs() private pure returns (SignerProofs storage layout) {
        assembly ("memory-safe") {
            layout.slot := SIGNER_PROOFS_SLOT
        }
    }

    function _checkKey(Signer memory signer) internal view override {
        super._checkKey(signer);
        require(
            IVerifier(signer.authenticator).isKey(abi.encodePacked(signer.id)),
            InvalidKey(signer.authenticator, signer.id)
        );
    }

    function _authorizeMigration() internal override {
        if (msg.sender != address(ENTRY_POINT)) super._authorizeMigration();
    }

    function supportsExecution4337(address caller, bytes4 selector) external view returns (bool) {
        return caller == address(ENTRY_POINT)
            && (selector == BaseAccount.execute.selector || selector == BaseAccount.executeBatch.selector);
    }

    /// @notice Call on the source implementation with the current nonce and ordered list.
    ///         userOpHash already binds the application.
    function validationUpdateHash(
        address account,
        uint256 nonce,
        Signer[] memory current,
        bytes32 userOpHash,
        bytes calldata update
    ) public view returns (bytes32) {
        bytes32 state = keccak256(abi.encode(IMPLEMENTATION, nonce, current));
        return _typedDataHash(
            account, keccak256(abi.encode(UPDATE_TYPEHASH, UPDATE_VERSION, state, userOpHash, keccak256(update)))
        );
    }

    function _typedDataHash(address account, bytes32 message) private view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("LeanAccount"), keccak256("1"), block.chainid, account));
        return MessageHashUtils.toTypedDataHash(domain, message);
    }

    /// @dev BL01 || uint32(update.length) || update || signer index || signature.
    ///      Authenticate every byte before decoding the optional rotation or writing any state.
    function _validateSignature(PackedUserOperation calldata op, bytes32 userOpHash)
        internal
        override
        returns (uint256)
    {
        bytes calldata sig = op.signature;
        Signer[] memory current = _signers();
        if (sig.length >= 4 && bytes4(sig[:4]) == UPDATE_VERSION) {
            if (sig.length < 8) return 1;
            uint256 end = 8 + uint256(uint32(bytes4(sig[4:8])));
            if (end < 28 || end > sig.length) return 1;
            bytes calldata update = sig[8:end];
            bytes32 digest = validationUpdateHash(address(this), updateNonce(), current, userOpHash, update);
            if (SignerValidation.validate(current, sig[end:], digest) != 0) return 1;
            _applyUpdate(update, op.callData);
        } else if (SignerValidation.validate(current, sig, userOpHash) != 0) {
            return 1;
        }
        // EntryPoint validates the entire bundle before executing any calls. A later update
        // must never redirect an earlier call. The flag expires at the transaction boundary.
        if (op.callData.length != 0) PENDING_EXECUTION.asBoolean().tstore(true);
        return 0;
    }

    /// @dev bytes20(target) || optional abi.encode(next, proofs). A zero target means rotation only.
    ///      No arbitrary initData or application code runs during validation.
    function _applyUpdate(bytes calldata update, bytes calldata application) private {
        require(!PENDING_EXECUTION.asBoolean().tload(), PendingExecution());
        address target = address(bytes20(update[:20]));
        if (update.length > 20) {
            (Signer[] memory next, bytes[] memory proofs) = abi.decode(update[20:], (Signer[], bytes[]));
            _setSigners4337(next, proofs);
        } else {
            require(target != address(0), InvalidUpdate());
        }

        if (target != address(0)) {
            _authorizeMigration();
            // SETSELFDELEGATE takes effect only at the end of the outer transaction.
            require(!_isDelegated(), InvalidUpdate());
            _migrate(target, update[:0]);
        }
        if (application.length != 0) {
            address destination = target == address(0) ? IMPLEMENTATION : target;
            require(
                application.length >= 4
                    && IExecution4337(destination).supportsExecution4337(msg.sender, bytes4(application[:4])),
                UnsupportedExecution()
            );
        }
    }
}
