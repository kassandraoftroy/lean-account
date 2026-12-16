// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IPortableImplementation} from "./interfaces/IPortableImplementation.sol";
import {SIGNER_STORAGE} from "./interfaces/IPortableAccountCore.sol";
import {PortableAccountCore} from "./PortableAccountCore.sol";
import {FrameCode} from "./libraries/FrameCode.sol";
import {IFrameVerifier} from "./interfaces/IFrameVerifier.sol";

/// Shared Frames validation, signer rotation, delegated EOA setup and migration. Any one signer of the list
/// approves a transaction.
abstract contract LeanAccountBase is PortableAccountCore, IPortableImplementation, TokenCallbackHandler {
    address internal constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 private constant TXPARAM_SIG_HASH = 0x08;
    uint256 private constant TXPARAM_CURRENT_FRAME_INDEX = 0x0a;
    uint256 private constant FRAMEPARAM_RESOLVED_TARGET = 0x00;
    uint256 private constant FRAMEPARAM_STATUS = 0x05;
    uint256 private constant FRAMEPARAM_ALLOWED_SCOPE = 0x06;

    address public immutable frameHelper;

    error NotFrameEntryPoint();
    error FrameInstructionFailed();
    error MissingClaim(uint256 claim, address frameVerifier, bytes32 key);
    error InvalidData();
    error NothingToApprove();
    error UpdateFailed();

    constructor(address frameHelper_) {
        require(frameHelper_.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME), FrameInstructionFailed());
        frameHelper = frameHelper_;
    }

    /// @notice In the same atomic batch as EOA delegation, prove each incoming key in a self-call.
    ///         `data[i]` is what the authenticator of `initial[i]` needs to name its claims.
    function initialize(Signer[] calldata initial, bytes[] calldata data) external onlySelf {
        _requireUninitialized();
        require(_isDelegated(), NotPortableAccount());
        _setFrameSigners(initial, data);
    }

    /// @notice Replace the signer list in a self-call of a frame transaction, which one current signer has
    ///         approved. The same transaction must prove the claims of every signer that joins the list.
    ///         `data[i]` is what the authenticator of `signers_[i]` needs to name its claims. A signer that
    ///         stays needs none.
    function setSigners(Signer[] calldata signers_, bytes[] calldata data) external onlySelf {
        _rotate(signers_, data);
    }

    /// @notice Rotate and migrate in one SENDER self-call. Every signer that joins the list must prove its
    ///         claims in the same transaction. The destination must accept the new list.
    function setSignersAndMigrate(
        Signer[] calldata next,
        bytes[] calldata data,
        address target,
        bytes calldata initData
    ) external onlySelf {
        _rotate(next, data);
        _migrate(target, initData);
    }

    /// @notice Call the implementation directly at the start of an atomic application batch.
    ///         Skip that batch if the preceding account update failed, even after changing wallets.
    function requireUpdateSuccess() external {
        uint256 previous = _txParam(TXPARAM_CURRENT_FRAME_INDEX) - 1;
        require(
            _frameParam(previous, FRAMEPARAM_RESOLVED_TARGET) == uint160(msg.sender)
                && _frameParam(previous, FRAMEPARAM_STATUS) == 1,
            UpdateFailed()
        );
    }

    function checkSigners(Signer[] calldata current) external view returns (bytes32) {
        require(address(this) == IMPLEMENTATION, NotPortableAccount());
        _checkSigners(current);
        return SIGNER_STORAGE;
    }

    function _authorizeMigration() internal virtual override onlySelf {
        // A legacy EOA can still originate a self-call. Require a frame transaction as well: there the account
        // calls itself only after a signer has approved, and anywhere else the instruction halts.
        if (_isDelegated()) _sigHash();
    }

    /// @notice Approve execution, payment, or both, as requested by the current frame. `signer` is the index
    ///         of the one signer whose claims the transaction proves, and `data` is what its authenticator
    ///         needs to name them: nothing for a single key, the members for AllOf.
    function verifyFrame(uint256 signer, bytes calldata data) external {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        Signer[] storage list = _signers();
        require(signer < list.length, NoSigners());
        _requireClaims(list[signer], data, _sigHash());
        _approveFrame();
    }

    function _approveFrame() internal {
        uint256 index = _txParam(TXPARAM_CURRENT_FRAME_INDEX);
        uint256 scope = _frameParam(index, FRAMEPARAM_ALLOWED_SCOPE);
        require(scope != 0, NothingToApprove());
        _approve(scope);
    }

    /// @notice Resolve a signer's Frames claims through its authenticator. No claims means the signer, or the
    ///         data given for it, is not supported.
    function frameClaims(Signer memory signer, bytes memory data)
        public
        view
        returns (IFrameVerifier.Claim[] memory claims)
    {
        (, claims) = _frameClaims(signer, data);
    }

    /// @dev An authenticator that does not answer with a list, even an empty one, has no Frames support.
    function _frameClaims(Signer memory signer, bytes memory data)
        private
        view
        returns (bool answered, IFrameVerifier.Claim[] memory claims)
    {
        (bool ok, bytes memory answer) = signer.authenticator
            .staticcall(abi.encodeCall(IFrameVerifier.frameClaims, (abi.encodePacked(signer.id), data)));
        if (ok && answer.length >= 64) return (true, abi.decode(answer, (IFrameVerifier.Claim[])));
    }

    function _setInitialSigners(Signer[] memory list) internal {
        _checkSigners(list);
        _replaceSigners(list);
    }

    function _checkSigners(Signer[] memory list) internal view {
        require(list.length != 0, NoSigners());
        for (uint256 i; i < list.length; ++i) {
            Signer memory signer = list[i];
            _checkKey(signer);
            for (uint256 j; j < i; ++j) {
                require(
                    signer.authenticator != list[j].authenticator || signer.id != list[j].id,
                    DuplicateSigner(signer.authenticator, signer.id)
                );
            }
        }
    }

    /// @dev The data a signer needs to name its claims is not known here, so the claims are resolved when the
    ///      signer is used. Here its authenticator has to answer for the id. It reverts for an id that is not
    ///      its own.
    function _checkKey(Signer memory signer) internal view virtual {
        require(signer.authenticator.code.length != 0, NotAVerifier(signer.authenticator));
        (bool answered,) = _frameClaims(signer, "");
        require(answered && signer.id != 0 && signer.config == 0, InvalidKey(signer.authenticator, signer.id));
    }

    function _isSigner(Signer memory signer) internal view returns (bool) {
        Signer[] storage current = _signers();
        for (uint256 i; i < current.length; ++i) {
            Signer storage other = current[i];
            if (other.id == signer.id && other.authenticator == signer.authenticator && other.config == signer.config) {
                return true;
            }
        }
        return false;
    }

    /// @dev An uninitialized proxy has no list to rotate: its address still commits to the initial one.
    function _rotate(Signer[] calldata list, bytes[] calldata data) private {
        require(_signers().length != 0, NoSigners());
        _setFrameSigners(list, data);
    }

    function _setFrameSigners(Signer[] calldata list, bytes[] calldata data) internal {
        _checkSigners(list);
        require(data.length == list.length, InvalidData());
        bytes32 sigHash = _sigHash();
        for (uint256 i; i < list.length; ++i) {
            if (!_isSigner(list[i])) _requireClaims(list[i], data[i], sigHash);
        }
        _replaceSigners(list);
    }

    /// @dev Every claim the signer's authenticator names must hold for this transaction.
    function _requireClaims(Signer memory signer, bytes memory data, bytes32 sigHash) internal {
        IFrameVerifier.Claim[] memory claims = frameClaims(signer, data);
        require(signer.config == 0 && claims.length != 0, InvalidKey(signer.authenticator, signer.id));
        for (uint256 i; i < claims.length; ++i) {
            IFrameVerifier.Claim memory claim = claims[i];
            require(_hasClaim(claim.verifier, claim.key, sigHash), MissingClaim(i, claim.verifier, claim.key));
        }
    }

    function _txParam(uint256 param) private returns (uint256) {
        return uint256(_instruction(abi.encodePacked(uint8(1), param)));
    }

    function _frameParam(uint256 index, uint256 param) private returns (uint256) {
        return uint256(_instruction(abi.encodePacked(uint8(2), param, index)));
    }

    function _sigHash() internal returns (bytes32) {
        return bytes32(_txParam(TXPARAM_SIG_HASH));
    }

    function _hasClaim(address verifier, bytes32 key, bytes32 message) private returns (bool) {
        return _instruction(abi.encodePacked(uint8(3), uint256(uint160(verifier)), key, message)) == bytes32(uint256(1));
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

    function _instruction(bytes memory input) internal virtual returns (bytes32) {
        (bool ok, bytes memory output) = frameHelper.delegatecall(input);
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
