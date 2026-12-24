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
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IAuthenticator} from "./interfaces/IAuthenticator.sol";
import {IKeyId} from "./interfaces/IKeyId.sol";
import {IKeystore} from "./interfaces/IKeystore.sol";
import {Keystore} from "./Keystore.sol";
import {IExecution4337} from "./interfaces/IExecution4337.sol";
import {IPortableAccountClassic} from "./interfaces/IPortableAccountClassic.sol";

/// @notice ERC-4337 wallet with ERC-1271 signatures and full keys in the EIP-8571 Keystore.
contract LeanAccount4337 is IPortableAccountClassic, IAccount, ERC7821, IExecution4337, IERC1271, TokenCallbackHandler {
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

    bytes32 internal constant UPDATE_NONCE = keccak256("leanaccount.storage.UpdateNonce");

    address internal immutable IMPLEMENTATION = address(this);
    IEntryPoint private immutable ENTRY_POINT;
    address public immutable senderCreator;

    IKeystore public immutable keystore;

    event Migrated(address indexed implementation);

    error InvalidKeystore();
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
    error InvalidProof();
    error InvalidUpdate();
    error PendingExecution();
    error UnsupportedExecution();

    constructor(IEntryPoint entryPoint_, IKeystore keystore_) {
        require(address(keystore_).codehash == keccak256(type(Keystore).runtimeCode), InvalidKeystore());
        keystore = keystore_;
        ENTRY_POINT = entryPoint_;
        // EntryPoint v0.9 deploys SenderCreator as its first CREATE. Derive it without a
        // callback during validation, even if the EntryPoint has yet to be deployed.
        senderCreator = address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", entryPoint_, hex"01")))));
        if (address(entryPoint_).code.length != 0) require(address(entryPoint_.senderCreator()) == senderCreator);
    }

    modifier onlySelf() {
        require(msg.sender == address(this), NotSelf());
        _;
    }

    /// @notice Local migration check. A compatible target must report its own implementation.
    function implementation() external view returns (address) {
        return IMPLEMENTATION;
    }

    /// @notice Counts rotations and migrations separately from EntryPoint nonces.
    ///         Direct changes in the Keystore do not increment this counter.
    function updateNonce() public view returns (uint256) {
        return StorageSlot.getUint256Slot(UPDATE_NONCE).value;
    }

    function _requireUninitialized() internal view {
        (uint256 all,) = keystore.signerCount(address(this));
        require(address(this) != IMPLEMENTATION && all == 0, AlreadyInitialized());
    }

    /// @notice Validate the enrollment input and return the ID the factory will register.
    function checkSigner(Signer calldata initial) external view returns (bytes32) {
        require(address(this) == IMPLEMENTATION, NotPortableAccount());
        return _checkSigner(initial);
    }

    function _checkSigner(Signer memory next) private view returns (bytes32 id) {
        IAuthenticator authenticator = next.authenticator;
        require(address(authenticator).code.length != 0, NotAnAuthenticator(authenticator));
        if (next.key.length != 0) {
            bytes memory input = abi.encodeCall(IKeyId.keyId, (next.key));
            // Forward available gas, but copy at most one word and accept only an exact 32-byte reply.
            assembly ("memory-safe") {
                let ok := staticcall(gas(), authenticator, add(input, 32), mload(input), 0, 32)
                if and(ok, eq(returndatasize(), 32)) { id := mload(0) }
            }
        }
        require(id != 0, InvalidKey(authenticator, next.key));
    }

    /// @dev Add first. The Keystore never allows removing the last full key.
    function _addSigner(Signer memory next) private returns (bytes32 id) {
        id = _checkSigner(next);
        keystore.addSigner(id, 0, address(next.authenticator));
    }

    function _authenticate(bytes32 hash, bytes memory auth) private view returns (bytes32) {
        (bytes32 id, bytes12 config) = keystore.authenticate(address(this), hash, auth);
        return config == 0 ? id : bytes32(0);
    }

    // ERC-1271

    /// @notice Digest the signer signs for an ERC-1271 application hash at this account.
    /// @dev The digest binds the account and chain. Validation always uses the live Keystore rows.
    function messageHash(bytes32 hash) public view returns (bytes32) {
        return _typedDataHash(address(this), keccak256(abi.encode(MESSAGE_TYPEHASH, hash)));
    }

    /// @notice EIP-8571 auth = authenticator || data. The authenticator defines the proof format.
    function isValidSignature(bytes32 hash, bytes calldata auth) external view returns (bytes4) {
        return _authenticate(messageHash(hash), auth) != 0 ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }

    function _typedDataHash(address account, bytes32 message) internal view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("LeanAccount"), keccak256("1"), block.chainid, account));
        return MessageHashUtils.toTypedDataHash(domain, message);
    }

    // ERC-4337

    /// @notice Enroll before runtime code is installed and return the registered key ID.
    function initialize4337(Signer calldata initial) external returns (bytes32) {
        _requireUninitialized();
        require(address(this).code.length == 0, NotInitializer());
        return _addSigner(initial);
    }

    /// @notice EIP-7702 setup through SenderCreator, with or without a paymaster.
    ///         The EOA separately signs the initial policy. The incoming signer authorizes the UserOperation.
    function initialize7702(Signer calldata initial, bytes calldata authorization) external {
        _requireUninitialized();
        require(msg.sender == senderCreator, NotInitializer());
        require(address(this).codehash == keccak256(abi.encodePacked(hex"ef0100", IMPLEMENTATION)), NotInitializer());
        (address recovered, ECDSA.RecoverError err,) =
            ECDSA.tryRecoverCalldata(setup7702Hash(address(this), initial), authorization);
        require(err == ECDSA.RecoverError.NoError && recovered == address(this), InvalidProof());
        _addSigner(initial);
    }

    /// @notice Call on the implementation before signing the delegation. This authorization is for setup only.
    function setup7702Hash(address account, Signer memory initial) public view returns (bytes32) {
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

    /// @notice The current signer authorizes the UserOperation. The incoming signer proves possession inline.
    function setSigner4337(bytes32 previousId, Signer calldata next, bytes calldata proof) external onlySelf {
        _setSigner4337(previousId, next, proof);
    }

    /// @notice Use directly as UserOperation callData to rotate and migrate atomically.
    function setSignerAndMigrate4337(
        bytes32 previousId,
        Signer calldata next,
        bytes calldata proof,
        address target,
        bytes calldata initData
    ) external {
        _requireFromEntryPoint();
        _setSigner4337(previousId, next, proof);
        _migrate(target, initData);
    }

    /// @dev PQ-to-PQ rotation carries both signatures in one UserOperation. Public submission
    ///      assumes a larger ERC-7562 size limit and, for validation updates, enough verification gas.
    function _setSigner4337(bytes32 previousId, Signer memory next, bytes memory proof) private {
        require(proof.length != 0, InvalidProof());
        (bytes12 config, address previous) = keystore.signer(address(this), previousId);
        require(previous != address(0) && config == 0, NoSigner());
        bytes32 id = _addSigner(next);
        bytes memory auth = abi.encodePacked(next.authenticator, next.key, proof);
        require(_authenticate(setSignerHash(next), auth) == id, InvalidProof());
        keystore.removeSigner(previousId);
        ++StorageSlot.getUint256Slot(UPDATE_NONCE).value;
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

    /// @notice Call on the source implementation with the nonce and the full row authorizing the update.
    ///         userOpHash already binds the application.
    function validationUpdateHash(
        address account,
        uint256 nonce,
        bytes32 currentId,
        address authenticator,
        bytes32 userOpHash,
        bytes calldata update
    ) public view returns (bytes32) {
        bytes32 state = keccak256(abi.encode(IMPLEMENTATION, nonce, currentId, authenticator));
        return _typedDataHash(
            account, keccak256(abi.encode(UPDATE_TYPEHASH, UPDATE_VERSION, state, userOpHash, keccak256(update)))
        );
    }

    /// @dev Ordinary signatures are EIP-8571 auth. The Keystore forbids the zero authenticator,
    ///      so only updates use address(0) || BL01 || uint32(update.length) || update || id || auth.
    function _validateSignature(PackedUserOperation calldata op, bytes32 userOpHash) internal returns (uint256) {
        bytes calldata sig = op.signature;
        if (sig.length < 20) return 1;
        if (bytes20(sig[:20]) == 0) {
            sig = sig[20:];
            if (sig.length < 8 || bytes4(sig[:4]) != UPDATE_VERSION) return 1;
            uint256 end = 8 + uint256(uint32(bytes4(sig[4:8])));
            if (end < 28 || end + 52 > sig.length) return 1;
            bytes calldata update = sig[8:end];
            bytes32 id = bytes32(sig[end:end + 32]);
            bytes calldata auth = sig[end + 32:];
            bytes32 digest =
                validationUpdateHash(address(this), updateNonce(), id, address(bytes20(auth[:20])), userOpHash, update);
            if (id == 0 || _authenticate(digest, auth) != id) return 1;
            _applyUpdate(id, update, op.callData);
        } else if (_authenticate(userOpHash, sig) == 0) {
            return 1;
        }
        // EntryPoint validates the entire bundle before executing any calls. A later update
        // must never redirect an earlier call. The flag expires at the transaction boundary.
        if (op.callData.length != 0) PENDING_EXECUTION.asBoolean().tstore(true);
        return 0;
    }

    /// @dev bytes20(target) || optional abi.encode(next, proof). A zero target means rotation only.
    ///      No arbitrary initData or application code runs during validation.
    function _applyUpdate(bytes32 previousId, bytes calldata update, bytes calldata application) private {
        require(!PENDING_EXECUTION.asBoolean().tload(), PendingExecution());
        address target = address(bytes20(update[:20]));
        if (update.length > 20) {
            (Signer memory next, bytes memory proof) = abi.decode(update[20:], (Signer, bytes));
            _setSigner4337(previousId, next, proof);
        } else {
            require(target != address(0), InvalidUpdate());
        }

        if (target != address(0)) _migrate(target, update[:0]);
        if (application.length != 0) {
            address destination = target == address(0) ? IMPLEMENTATION : target;
            require(
                application.length >= 4
                    && IExecution4337(destination).supportsExecution4337(msg.sender, bytes4(application[:4])),
                UnsupportedExecution()
            );
        }
    }

    // ERC-1967 migration

    /// @inheritdoc IPortableAccountClassic
    function migrate(address target, bytes calldata initData) external {
        require(msg.sender == address(ENTRY_POINT) || msg.sender == address(this), NotSelf());
        _migrate(target, initData);
    }

    function _isProxy() private view returns (bool) {
        // A delegated EOA may have stale storage from an earlier wallet.
        return address(this).code.length != 23 && ERC1967Utils.getImplementation() == IMPLEMENTATION;
    }

    function _migrate(address target, bytes calldata initData) private {
        require(_isProxy(), NotPortableAccount());
        (uint256 all, uint256 full) = keystore.signerCount(address(this));
        require(full != 0, NoSigner());
        _checkImplementation(target);

        uint256 nonce = ++StorageSlot.getUint256Slot(UPDATE_NONCE).value;
        if (initData.length != 0) {
            // The Keystore deliberately has no enumeration API. The caller supplies the IDs so that
            // even a same-count replacement during setup cannot silently change the signer policy.
            (bytes32[] memory ids, bytes memory setup) = abi.decode(initData, (bytes32[], bytes));
            require(ids.length == all, SignerChanged());
            bytes32 beforeSetup = _policyHash(ids);
            Address.functionDelegateCall(target, setup);
            require(updateNonce() == nonce, UpdateNonceChanged());
            (uint256 remaining,) = keystore.signerCount(address(this));
            require(remaining == all && beforeSetup == _policyHash(ids), SignerChanged());
        }
        ERC1967Utils.upgradeToAndCall(target, "");
        emit Migrated(target);
    }

    function _checkImplementation(address target) private view {
        // Reject delegation indicators and proxies that report another implementation.
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(target, 0, 0, 1)
            prefix := byte(0, mload(0))
        }
        require(target.code.length != 0 && prefix != 0xef, InvalidImplementation(target));
        try LeanAccount4337(payable(target)).implementation() returns (address reported) {
            require(reported == target, InvalidImplementation(target));
        } catch {
            revert InvalidImplementation(target);
        }
        try IPortableAccountClassic(target).keystore() returns (IKeystore store) {
            require(address(store) == address(keystore), InvalidImplementation(target));
        } catch {
            revert InvalidImplementation(target);
        }
    }

    function _policyHash(bytes32[] memory ids) private view returns (bytes32 result) {
        result = bytes32(uint256(uint160(ERC1967Utils.getImplementation())));
        bytes32 previous;
        for (uint256 i; i < ids.length; ++i) {
            bytes32 id = ids[i];
            (bytes12 config, address authenticator) = keystore.signer(address(this), id);
            require(id > previous && authenticator != address(0), SignerChanged());
            result = keccak256(abi.encode(result, config, authenticator));
            previous = id;
        }
    }

    receive() external payable {}
}
