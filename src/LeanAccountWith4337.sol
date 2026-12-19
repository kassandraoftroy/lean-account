// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {Claim} from "./libraries/FrameClaims.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {IExecution4337} from "./interfaces/IExecution4337.sol";
import {IVerifier} from "./interfaces/IVerifier.sol";
import {LeanAccountBase} from "./LeanAccountBase.sol";
import {SignerValidation} from "./libraries/SignerValidation.sol";

/// @notice A Frames account with an additional ERC-4337 entry point. Both paths use the same signer.
contract LeanAccountWith4337 is LeanAccountBase, IAccount, ERC7821, IExecution4337 {
    using TransientSlot for *;

    bytes3 private constant ECDSA_DISABLED_PREFIX = 0xef0101;

    bytes4 private constant UPDATE_VERSION = "BL01";
    bytes32 private constant UPDATE_TYPEHASH =
        keccak256("ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)");
    bytes32 private constant PENDING_EXECUTION = keccak256("leanaccount.storage.PendingExecution");

    bytes32 private constant SIGNER_TYPEHASH = keccak256("Signer(address verifier,bytes key)");
    bytes32 private constant SET_SIGNER_TYPEHASH =
        keccak256("SetSigner(Signer signer)Signer(address verifier,bytes key)");
    bytes32 private constant INITIALIZE_TYPEHASH =
        keccak256("Initialize4337(address implementation,Signer signer)Signer(address verifier,bytes key)");

    IEntryPoint private immutable ENTRY_POINT;
    address private immutable SENDER_CREATOR;

    error NotFromEntryPoint(address msgSender, address entity, address entryPoint);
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
    function initialize4337(Signer memory initial) external {
        _requireUninitialized();
        require(msg.sender == address(this) || address(this).code.length == 0, NotInitializer());
        // A newly ECDSA-disabled EOA must prove its incoming key through the Frames initializer.
        require(
            address(this).code.length != 23 || bytes3(address(this).code) != ECDSA_DISABLED_PREFIX,
            FramesInitializationRequired()
        );
        _replaceSigner(initial, _checkKey(initial.verifier, initial.key));
    }

    /// @notice EIP-7702 setup via a sponsored UserOperation. The delegation authorizes code only.
    ///         The EOA separately signs the initial policy. The incoming signer authorizes the UserOperation.
    function initializeSponsored4337(Signer calldata initial, bytes calldata authorization) external {
        _requireUninitialized();
        require(msg.sender == SENDER_CREATOR, NotInitializer());
        require(address(this).codehash == keccak256(abi.encodePacked(hex"ef0100", IMPLEMENTATION)), NotInitializer());
        (address recovered, ECDSA.RecoverError err,) =
            ECDSA.tryRecoverCalldata(sponsoredSetupHash(address(this), initial), authorization);
        require(err == ECDSA.RecoverError.NoError && recovered == address(this), InvalidProof());
        _replaceSigner(initial, _checkKey(initial.verifier, initial.key));
    }

    /// @notice Call on the implementation before signing the delegation. This authorization is for setup only.
    function sponsoredSetupHash(address account, Signer memory initial) public view returns (bytes32) {
        bytes32 message = keccak256(abi.encode(INITIALIZE_TYPEHASH, IMPLEMENTATION, _hashSigner(initial)));
        return _typedDataHash(account, message);
    }

    function entryPoint() public view returns (IEntryPoint) {
        return ENTRY_POINT;
    }

    function _requireFromEntryPoint() internal view {
        require(msg.sender == address(ENTRY_POINT), NotFromEntryPoint(msg.sender, address(this), address(ENTRY_POINT)));
    }

    /// @inheritdoc IAccount
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        _requireFromEntryPoint();
        validationData = _validateSignature(op, userOpHash);
        // The EntryPoint checks the nonce and enforces the prefund.
        if (missingAccountFunds != 0) LowLevelCall.callNoReturn(msg.sender, missingAccountFunds, "");
    }

    /// @notice The current signer authorizes the operation. The new signer proves possession.
    function setSigner4337(Signer calldata next, bytes calldata proof) external onlySelf {
        _setSigner4337(next, proof);
    }

    /// @notice Use directly as UserOperation callData to rotate and migrate atomically.
    function setSignerAndMigrate4337(
        Signer calldata next,
        bytes calldata proof,
        address target,
        bytes calldata initData
    ) external {
        _requireFromEntryPoint();
        _setSigner4337(next, proof);
        _migrate(target, initData);
    }

    function _setSigner4337(Signer memory next, bytes memory proof) private {
        Claim memory claim = _checkKey(next.verifier, next.key);
        require(SignerValidation.verify(next, setSignerHash(next), proof), InvalidProof());
        _replaceSigner(next, claim);
    }

    function setSignerHash(Signer memory next) public view returns (bytes32) {
        return _typedDataHash(address(this), keccak256(abi.encode(SET_SIGNER_TYPEHASH, _hashSigner(next))));
    }

    function _hashSigner(Signer memory value) private pure returns (bytes32) {
        return keccak256(abi.encode(SIGNER_TYPEHASH, value.verifier, keccak256(value.key)));
    }

    function _checkKey(IVerifier verifier, bytes memory key) internal view override returns (Claim memory claim) {
        claim = super._checkKey(verifier, key);
        require(verifier.isKey(key), InvalidKey(verifier, key));
    }

    function _authorizeMigration() internal override {
        if (msg.sender != address(ENTRY_POINT)) super._authorizeMigration();
    }

    /// @dev The EntryPoint authenticates the UserOperation before the ERC-7821 batch runs.
    function _erc7821AuthorizedExecutor(address caller, bytes32, bytes calldata) internal view override returns (bool) {
        return caller == address(ENTRY_POINT);
    }

    function supportsExecution4337(address caller, bytes4 selector) external view returns (bool) {
        return caller == address(ENTRY_POINT) && selector == ERC7821.execute.selector;
    }

    /// @notice Call on the source implementation with the current nonce and signer.
    ///         userOpHash already binds the application.
    function validationUpdateHash(
        address account,
        uint256 nonce,
        Signer memory current,
        bytes32 userOpHash,
        bytes calldata update
    ) public view returns (bytes32) {
        bytes32 state = keccak256(abi.encode(IMPLEMENTATION, nonce, current));
        return _typedDataHash(
            account, keccak256(abi.encode(UPDATE_TYPEHASH, UPDATE_VERSION, state, userOpHash, keccak256(update)))
        );
    }

    /// @dev BL01 || uint32(update.length) || update || raw signature. Ordinary operations use 0x00 || raw signature.
    ///      Authenticate every byte before decoding the optional rotation or writing any state.
    function _validateSignature(PackedUserOperation calldata op, bytes32 userOpHash) internal returns (uint256) {
        bytes calldata sig = op.signature;
        Signer memory current = signer();
        if (sig.length >= 4 && bytes4(sig[:4]) == UPDATE_VERSION) {
            if (sig.length < 8) return 1;
            uint256 end = 8 + uint256(uint32(bytes4(sig[4:8])));
            if (end < 28 || end > sig.length) return 1;
            bytes calldata update = sig[8:end];
            bytes32 digest = validationUpdateHash(address(this), updateNonce(), current, userOpHash, update);
            if (!SignerValidation.verify(current, digest, sig[end:])) return 1;
            _applyUpdate(update, op.callData);
        } else if (sig.length < 2 || sig[0] != 0 || !SignerValidation.verify(current, userOpHash, sig[1:])) {
            return 1;
        }
        // EntryPoint validates the entire bundle before executing any calls. A later update
        // must never redirect an earlier call. The flag expires at the transaction boundary.
        if (op.callData.length != 0) PENDING_EXECUTION.asBoolean().tstore(true);
        return 0;
    }

    /// @dev bytes20(target) || optional abi.encode(next, proof). A zero target means rotation only.
    ///      No arbitrary initData or application code runs during validation.
    function _applyUpdate(bytes calldata update, bytes calldata application) private {
        require(!PENDING_EXECUTION.asBoolean().tload(), PendingExecution());
        address target = address(bytes20(update[:20]));
        if (update.length > 20) {
            (Signer memory next, bytes memory proof) = abi.decode(update[20:], (Signer, bytes));
            _setSigner4337(next, proof);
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
