// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {FrameClaims, Claim} from "./libraries/FrameClaims.sol";
import {IPortableImplementation} from "./interfaces/IPortableImplementation.sol";
import {SIGNER_STORAGE} from "./interfaces/IPortableAccountCore.sol";
import {AccountKey} from "./libraries/AccountKey.sol";
import {IVerifier} from "./interfaces/IVerifier.sol";
import {PortableAccountCore} from "./PortableAccountCore.sol";
import {FrameCode} from "./libraries/FrameCode.sol";
import {SignerValidation} from "./libraries/SignerValidation.sol";

/// Frames and message validation, signer rotation, delegated EOA setup and migration.
abstract contract LeanAccountBase is PortableAccountCore, IPortableImplementation, IERC1271, TokenCallbackHandler {
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant MESSAGE_TYPEHASH = keccak256("AccountMessage(bytes32 hash)");

    address internal constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 private constant TXPARAM_CURRENT_FRAME_INDEX = 0x0a;
    uint256 private constant FRAMEPARAM_RESOLVED_TARGET = 0x00;
    uint256 private constant FRAMEPARAM_STATUS = 0x05;
    uint256 private constant FRAMEPARAM_ALLOWED_SCOPE = 0x06;

    address public immutable frameHelper;

    error NotFrameEntryPoint();
    error FrameInstructionFailed();
    error ZeroClaimDigest();
    error MissingClaim(address frameVerifier, bytes32 keyHash);
    error NothingToApprove();
    error UpdateFailed();

    constructor(address frameHelper_) {
        require(frameHelper_.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME), FrameInstructionFailed());
        frameHelper = frameHelper_;
    }

    /// @notice Digest the signer signs for an ERC-1271 application hash at this account.
    /// @dev The digest binds the account and chain. Validation always uses the current signer.
    function messageHash(bytes32 hash) public view returns (bytes32) {
        return _typedDataHash(address(this), keccak256(abi.encode(MESSAGE_TYPEHASH, hash)));
    }

    /// @notice Verify inline ERC-7913 proofs, or exactly 0x01 for native claims over the same digest.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (signature.length == 1 && signature[0] == 0x01) {
            try this.validateMessageClaims(hash) returns (bytes4 result) {
                return result;
            } catch {
                return 0xffffffff;
            }
        }
        return SignerValidation.verify(signer(), messageHash(hash), signature)
            ? IERC1271.isValidSignature.selector
            : bytes4(0xffffffff);
    }

    /// @dev The static self-call lets ERC-1271 catch unsupported adapters and missing proofs.
    function validateMessageClaims(bytes32 hash) external view onlySelf returns (bytes4) {
        bytes32 digest = messageHash(hash);
        require(digest != bytes32(0), ZeroClaimDigest());
        _requireCurrentClaim(digest);
        return IERC1271.isValidSignature.selector;
    }

    function _typedDataHash(address account, bytes32 message) internal view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("LeanAccount"), keccak256("1"), block.chainid, account));
        return MessageHashUtils.toTypedDataHash(domain, message);
    }

    /// @notice Prove the key in a self-call in the same atomic batch as set-delegate.
    ///         A keyed account keeps its existing verifier and key. Rotate separately.
    function initialize(Signer calldata initial) external onlySelf {
        _requireUninitialized();
        require(_isDelegated(), NotPortableAccount());
        Claim memory claim = FrameClaims.resolve(initial);
        _requireClaim(claim, bytes32(0));
        if (AccountKey.isSet()) {
            require(AccountKey.matches(claim), SignerChanged());
            _installAdapter(initial, claim.messageLength);
        } else {
            _replaceSigner(initial, claim);
        }
    }

    /// @notice Both keys must prove the same Frame transaction.
    function setSigner(Signer calldata next) public onlySelf {
        _requireCurrentClaim(bytes32(0));
        Claim memory claim = FrameClaims.resolve(next);
        _requireClaim(claim, bytes32(0));
        _replaceSigner(next, claim);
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

    function checkSigner(Signer calldata current) external view returns (bytes32) {
        require(address(this) == IMPLEMENTATION, NotPortableAccount());
        FrameClaims.resolve(current);
        return SIGNER_STORAGE;
    }

    function _authorizeMigration() internal virtual override onlySelf {
        // A legacy EOA can still originate a self-call. Require the active policy as well.
        if (_isDelegated()) _requireCurrentClaim(bytes32(0));
    }

    /// @notice Approve execution, payment, or both, as requested by the current frame.
    function verifyFrame() external {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        _requireCurrentClaim(bytes32(0));
        _approveFrame();
    }

    function _approveFrame() internal {
        uint256 index = _txParam(TXPARAM_CURRENT_FRAME_INDEX);
        uint256 scope = _frameParam(index, FRAMEPARAM_ALLOWED_SCOPE);
        require(scope != 0, NothingToApprove());
        _approve(scope);
    }

    /// @notice Resolve a signer's Frames claim through its verifier. A valid claim has a nonzero verifier and key.
    function frameClaim(IVerifier verifier, bytes memory key)
        public
        view
        returns (address frameVerifier, uint8 messageLength, bytes memory frameKey)
    {
        return FrameClaims.lookup(verifier, key);
    }

    /// @dev Transaction proofs use the stored protocol key directly, just like EIP-8141.
    ///      Explicit ERC-1271 claims must also match the enrolled adapter's message format.
    function _requireCurrentClaim(bytes32 digest) private view {
        Layout storage layout = _layout();
        require(address(layout.adapter) != address(0), NoSigner());
        Claim memory claim;
        if (digest == 0) {
            (claim.verifier, claim.key) = AccountKey.read();
            claim.messageLength = layout.messageLength;
        } else {
            claim = FrameClaims.resolve(signer());
            require(
                claim.messageLength == layout.messageLength && AccountKey.matches(claim), AccountKey.InvalidAccountKey()
            );
        }
        _requireClaim(claim, digest);
    }

    function _requireClaim(Claim memory claim, bytes32 digest) private view {
        require(
            _instruction(FrameClaims.query(claim, digest)) == bytes32(uint256(1))
                || (digest == 0 && _instruction(FrameClaims.alternateTransactionQuery(claim)) == bytes32(uint256(1))),
            MissingClaim(claim.verifier, keccak256(claim.key))
        );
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

    function _migrate(address target, bytes calldata initData) internal override {
        if (!_isDelegated()) return super._migrate(target, initData);
        _prepareMigration(target, initData);
        _setSelfDelegate(target);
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
}
