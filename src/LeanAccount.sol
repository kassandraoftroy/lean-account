// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IAuthenticator} from "./interfaces/IAuthenticator.sol";
import {IExecution4337} from "./interfaces/IExecution4337.sol";
import {IPortableAccount} from "./interfaces/IPortableAccount.sol";
import {FrameCode} from "./libraries/FrameCode.sol";
import {SignerValidation} from "./libraries/SignerValidation.sol";

// ERC-7201 namespace leanaccount.storage.SingleSigner.
bytes32 constant SIGNER_STORAGE = 0x999bb313a1af56dfa01247a3a9a229686212a73dd8da0893a4bcd260f2da1800;

/// @notice One signer controls the same account through ERC-4337 and EIP-8141.
contract LeanAccount is IPortableAccount, IAccount, ERC7821, IExecution4337, IERC1271, TokenCallbackHandler {
    /// @custom:storage-location erc7201:leanaccount.storage.SingleSigner
    struct Layout {
        Signer signer;
        uint256 updateNonce;
        bytes32 keyId;
        mapping(bytes32 digest => bytes32 id) stagedProofs;
    }

    using TransientSlot for *;

    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant MESSAGE_TYPEHASH = keccak256("AccountMessage(bytes32 hash)");
    bytes32 private constant SIGNER_TYPEHASH = keccak256("Signer(address authenticator,bytes key)");
    bytes32 private constant SET_SIGNER_TYPEHASH =
        keccak256("SetSigner(Signer signer)Signer(address authenticator,bytes key)");
    bytes32 private constant INITIALIZE_TYPEHASH =
        keccak256("Initialize4337(address implementation,Signer signer)Signer(address authenticator,bytes key)");

    bytes4 private constant UPDATE_VERSION = "BL01";
    bytes32 private constant UPDATE_TYPEHASH =
        keccak256("ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)");
    bytes32 private constant PENDING_EXECUTION = keccak256("leanaccount.storage.PendingExecution");

    bytes3 private constant ECDSA_DISABLED_PREFIX = 0xef0101;
    address internal constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 private constant TXPARAM_CURRENT_FRAME_INDEX = 0x0a;
    uint256 private constant FRAMEPARAM_RESOLVED_TARGET = 0x00;
    uint256 private constant FRAMEPARAM_STATUS = 0x05;
    uint256 private constant FRAMEPARAM_ALLOWED_SCOPE = 0x06;

    address internal immutable IMPLEMENTATION = address(this);
    IEntryPoint private immutable ENTRY_POINT;
    address public immutable senderCreator;
    address public immutable frameHelper;

    event SignerAdded(IAuthenticator indexed authenticator, bytes key);
    event SignerRemoved(IAuthenticator indexed authenticator, bytes key);
    event Migrated(address indexed implementation);

    error AlreadyInitialized();
    error NoSigner();
    error NotAnAuthenticator(IAuthenticator authenticator);
    error InvalidKey(IAuthenticator authenticator, bytes key);
    error NotSelf();
    error InvalidImplementation(address implementation);
    error NotPortableAccount();
    error SignerChanged();
    error UpdateNonceChanged();
    error NotFromEntryPoint(address msgSender, address entity, address entryPoint);
    error NotInitializer();
    error FramesInitializationRequired();
    error InvalidProof();
    error InvalidUpdate();
    error PendingExecution();
    error UnsupportedExecution();
    error NotFrameEntryPoint();
    error FrameInstructionFailed();
    error MissingClaim(address authenticator, bytes32 keyId);
    error NothingToApprove();
    error UpdateFailed();

    constructor(IEntryPoint entryPoint_, address frameHelper_) {
        require(frameHelper_.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME), FrameInstructionFailed());
        frameHelper = frameHelper_;
        ENTRY_POINT = entryPoint_;
        // EntryPoint v0.9 deploys SenderCreator as its first CREATE. This works even on a
        // Frames chain before EntryPoint deployment, without a callback during validation.
        senderCreator = address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", entryPoint_, hex"01")))));
        if (address(entryPoint_).code.length != 0) require(address(entryPoint_.senderCreator()) == senderCreator);
    }

    modifier onlySelf() {
        require(msg.sender == address(this), NotSelf());
        _;
    }

    function implementation() external view returns (address) {
        return IMPLEMENTATION;
    }

    function signer() public view returns (Signer memory) {
        return _layout().signer;
    }

    /// @notice Counts rotations and migrations independently of either transport's nonce.
    function updateNonce() public view returns (uint256) {
        return _layout().updateNonce;
    }

    function _layout() internal pure returns (Layout storage layout) {
        assembly ("memory-safe") {
            layout.slot := SIGNER_STORAGE
        }
    }

    function _requireUninitialized() internal view {
        require(address(this) != IMPLEMENTATION && _layout().keyId == 0, AlreadyInitialized());
    }

    /// @notice Preflight the same key check used for enrollment. Return the storage layout for migration.
    function checkSigner(Signer calldata current) external view returns (bytes32) {
        require(address(this) == IMPLEMENTATION, NotPortableAccount());
        _checkSigner(current);
        return SIGNER_STORAGE;
    }

    function _checkSigner(Signer memory next) private view returns (bytes32 id) {
        require(address(next.authenticator).code.length != 0, NotAnAuthenticator(next.authenticator));
        id = SignerValidation.keyId(next);
        require(id != 0, InvalidKey(next.authenticator, next.key));
    }

    function _replaceSigner(Signer memory next, bytes32 id) private {
        Layout storage state = _layout();
        if (state.keyId != 0) {
            ++state.updateNonce;
            emit SignerRemoved(state.signer.authenticator, state.signer.key);
        }
        state.signer = next;
        state.keyId = id;
        emit SignerAdded(next.authenticator, next.key);
    }

    // ERC-1271

    /// @notice Digest the signer signs for an ERC-1271 application hash at this account.
    /// @dev The digest binds the account and chain. Validation always uses the current signer.
    function messageHash(bytes32 hash) public view returns (bytes32) {
        return _typedDataHash(address(this), keccak256(abi.encode(MESSAGE_TYPEHASH, hash)));
    }

    /// @notice An inline authenticator proof or exactly 0x01 for Frames claims over the same message.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        bytes32 digest = messageHash(hash);
        Signer memory current = signer();
        bytes32 id = _layout().keyId;
        bool valid = signature.length == 1 && signature[0] == 0x01
            ? digest != 0 && id != 0 && SignerValidation.authenticate(current, digest) == id
            : SignerValidation.verify(current, id, digest, signature);
        return valid ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }

    function _typedDataHash(address account, bytes32 message) internal view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("LeanAccount"), keccak256("1"), block.chainid, account));
        return MessageHashUtils.toTypedDataHash(domain, message);
    }

    // ERC-4337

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
        _replaceSigner(initial, _checkSigner(initial));
    }

    /// @notice EIP-7702 setup via a sponsored UserOperation. The delegation authorizes code only.
    ///         The EOA separately signs the initial policy. The incoming signer authorizes the UserOperation.
    function initializeSponsored4337(Signer calldata initial, bytes calldata authorization) external {
        _requireUninitialized();
        require(msg.sender == senderCreator, NotInitializer());
        require(address(this).codehash == keccak256(abi.encodePacked(hex"ef0100", IMPLEMENTATION)), NotInitializer());
        (address recovered, ECDSA.RecoverError err,) =
            ECDSA.tryRecoverCalldata(sponsoredSetupHash(address(this), initial), authorization);
        require(err == ECDSA.RecoverError.NoError && recovered == address(this), InvalidProof());
        _replaceSigner(initial, _checkSigner(initial));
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

    /// @notice Anyone can relay the incoming key's proof so two PQ signatures do not
    ///         have to fit in one UserOperation. This alone grants no authority.
    function proveSigner4337(Signer calldata next, bytes calldata proof) external {
        bytes32 id = _checkSigner(next);
        bytes32 digest = setSignerHash(next);
        require(SignerValidation.verify(next, id, digest, proof), InvalidProof());
        _layout().stagedProofs[digest] = id;
    }

    /// @notice The current signer authorizes the operation. Use an empty proof after proveSigner4337.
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
        bytes32 id = _checkSigner(next);
        bytes32 digest = setSignerHash(next);
        if (proof.length == 0) require(_layout().stagedProofs[digest] == id, InvalidProof());
        else require(SignerValidation.verify(next, id, digest, proof), InvalidProof());
        delete _layout().stagedProofs[digest];
        _replaceSigner(next, id);
    }

    function setSignerHash(Signer memory next) public view returns (bytes32) {
        return _typedDataHash(address(this), keccak256(abi.encode(SET_SIGNER_TYPEHASH, _hashSigner(next))));
    }

    function _hashSigner(Signer memory value) private pure returns (bytes32) {
        return keccak256(abi.encode(SIGNER_TYPEHASH, value.authenticator, keccak256(value.key)));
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
            if (!SignerValidation.verify(current, _layout().keyId, digest, sig[end:])) return 1;
            _applyUpdate(update, op.callData);
        } else if (
            sig.length < 2 || sig[0] != 0 || !SignerValidation.verify(current, _layout().keyId, userOpHash, sig[1:])
        ) {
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

    // Frames

    /// @notice Prove the incoming key during delegated EOA setup.
    function initialize(Signer calldata initial) external onlySelf {
        _requireUninitialized();
        require(_isDelegated(), NotPortableAccount());
        _enrollWithClaim(initial);
    }

    function setSigner(Signer calldata next) public onlySelf {
        _requireCurrentClaim();
        _enrollWithClaim(next);
    }

    function _enrollWithClaim(Signer calldata next) private {
        bytes32 id = _checkSigner(next);
        _requireClaim(next, id);
        _replaceSigner(next, id);
    }

    function setSignerAndMigrate(Signer calldata next, address target, bytes calldata initData) external {
        setSigner(next);
        _migrate(target, initData);
    }

    /// @notice Call the implementation directly at the start of an atomic application batch.
    ///         Skip that batch if the preceding account update failed, even after changing wallets.
    function requireUpdateSuccess() external view {
        uint256 previous = _txParam(TXPARAM_CURRENT_FRAME_INDEX) - 1;
        require(
            _frameParam(previous, FRAMEPARAM_RESOLVED_TARGET) == uint160(msg.sender)
                && _frameParam(previous, FRAMEPARAM_STATUS) == 1,
            UpdateFailed()
        );
    }

    /// @notice Approve execution, payment, or both, as requested by the current frame.
    function verifyFrame() external {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        _requireCurrentClaim();
        uint256 index = _txParam(TXPARAM_CURRENT_FRAME_INDEX);
        uint256 scope = _frameParam(index, FRAMEPARAM_ALLOWED_SCOPE);
        require(scope != 0, NothingToApprove());
        _approve(scope);
    }

    function _requireCurrentClaim() private view {
        bytes32 id = _layout().keyId;
        require(id != 0, NoSigner());
        _requireClaim(signer(), id);
    }

    function _requireClaim(Signer memory current, bytes32 id) private view {
        require(SignerValidation.authenticate(current, 0) == id, MissingClaim(address(current.authenticator), id));
    }

    function _txParam(uint256 param) private view returns (uint256) {
        return uint256(_instruction(abi.encodePacked(uint8(1), param)));
    }

    function _frameParam(uint256 index, uint256 param) private view returns (uint256) {
        return uint256(_instruction(abi.encodePacked(uint8(2), param, index)));
    }

    function _approve(uint256 scope) internal virtual {
        _terminalInstruction(abi.encodePacked(uint8(4), scope));
    }

    function _isDelegated() internal view returns (bool) {
        if (address(this).code.length != 23) return false;
        bytes32 hash = address(this).codehash;
        return hash == keccak256(abi.encodePacked(hex"ef0100", IMPLEMENTATION))
            || hash == keccak256(abi.encodePacked(hex"ef0101", IMPLEMENTATION));
    }

    function _setSelfDelegate(address delegate) internal virtual {
        _terminalInstruction(abi.encodePacked(uint8(5), uint256(uint160(delegate))));
    }

    /// @dev Frame reads halt exceptionally outside Frames.
    function _instruction(bytes memory input) internal view virtual returns (bytes32) {
        (bool ok, bytes memory output) = frameHelper.staticcall(input);
        require(ok && output.length == 32, FrameInstructionFailed());
        return abi.decode(output, (bytes32));
    }

    /// @dev APPROVE and SETSELFDELEGATE return no data when they end the helper call. The enclosing frame
    ///      must also succeed for the protocol to retain the approval or pending delegation.
    function _terminalInstruction(bytes memory input) internal {
        (bool ok, bytes memory output) = frameHelper.delegatecall(input);
        require(ok && output.length == 0, FrameInstructionFailed());
    }

    // Migration

    /// @inheritdoc IPortableAccount
    function migrate(address target, bytes calldata initData) external {
        if (msg.sender != address(ENTRY_POINT)) {
            require(msg.sender == address(this), NotSelf());
            // A legacy EOA can still originate a self-call.
            if (_isDelegated()) _requireCurrentClaim();
        }
        _migrate(target, initData);
    }

    function _migrate(address target, bytes calldata initData) internal {
        bool delegated = _isDelegated();
        require(delegated || ERC1967Utils.getImplementation() == IMPLEMENTATION, NotPortableAccount());
        // Reject delegation designators without loading the entire destination runtime into memory.
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(target, 0, 0, 1)
            prefix := byte(0, mload(0))
        }
        require(target.code.length != 0 && prefix != 0xef, InvalidImplementation(target));

        Signer memory current = signer();
        require(address(current.authenticator) != address(0), NoSigner());
        try LeanAccount(payable(target)).checkSigner(current) returns (bytes32 layoutId) {
            require(layoutId == SIGNER_STORAGE, InvalidImplementation(target));
        } catch {
            revert InvalidImplementation(target);
        }

        // Consume the migration before setup can call out. Reject nested updates even if they restore the key.
        uint256 nonce = ++_layout().updateNonce;
        if (initData.length != 0) {
            bytes32 beforeSetup = _policyHash();
            Address.functionDelegateCall(target, initData);
            require(updateNonce() == nonce, UpdateNonceChanged());
            require(beforeSetup == _policyHash(), SignerChanged());
        }

        if (delegated) _setSelfDelegate(target);
        else ERC1967Utils.upgradeToAndCall(target, "");
        emit Migrated(target);
    }

    function _policyHash() private view returns (bytes32) {
        return keccak256(abi.encode(signer(), _layout().keyId, ERC1967Utils.getImplementation()));
    }

    receive() external payable {}
}
