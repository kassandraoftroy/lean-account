// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {IPortableAccountCore, SIGNER_STORAGE} from "./interfaces/IPortableAccountCore.sol";
import {IPortableImplementation} from "./interfaces/IPortableImplementation.sol";
import {AccountKey} from "./libraries/AccountKey.sol";
import {Claim} from "./libraries/FrameClaims.sol";

abstract contract PortableAccountCore is IPortableAccountCore {
    address internal immutable IMPLEMENTATION = address(this);

    modifier onlySelf() {
        require(msg.sender == address(this), NotSelf());
        _;
    }

    function implementation() external view returns (address) {
        return IMPLEMENTATION;
    }

    function signer() public view returns (Signer memory current) {
        Layout storage layout = _layout();
        // A key left by a previous delegation cannot initialize this wallet.
        if (address(layout.adapter) == address(0)) return current;
        (, bytes memory key) = AccountKey.read();
        return Signer(layout.adapter, Bytes.slice(key, key.length - layout.keyLength));
    }

    /// @inheritdoc IPortableAccountCore
    function updateNonce() public view returns (uint256) {
        return _layout().updateNonce;
    }

    function _layout() internal pure returns (Layout storage layout) {
        assembly ("memory-safe") {
            layout.slot := SIGNER_STORAGE
        }
    }

    function _requireUninitialized() internal view {
        require(address(this) != IMPLEMENTATION && address(_layout().adapter) == address(0), AlreadyInitialized());
    }

    /// @dev Store the same claim the caller checked. The ERC-7913 adapter and
    /// original length let signer() undo any left-padding without a second copy.
    function _replaceSigner(Signer memory next, Claim memory claim) internal {
        Signer memory previous = signer();
        if (address(previous.verifier) != address(0)) {
            ++_layout().updateNonce;
            emit SignerRemoved(previous.verifier, previous.key);
        }
        AccountKey.store(claim);
        _installAdapter(next, claim.messageLength);
    }

    /// @dev A keyed account can activate a wallet without rewriting the native key.
    function _installAdapter(Signer memory next, uint8 messageLength) internal {
        Layout storage layout = _layout();
        layout.adapter = next.verifier;
        // forge-lint: disable-next-line(unsafe-typecast): a reversible key fits in the 64-byte claim.
        layout.keyLength = uint8(next.key.length);
        layout.messageLength = messageLength;
        emit SignerAdded(next.verifier, next.key);
    }

    function _authorizeMigration() internal virtual;

    /// @inheritdoc IPortableAccountCore
    function migrate(address target, bytes calldata initData) external {
        _authorizeMigration();
        _migrate(target, initData);
    }

    /// @dev The caller must authorize the entire operation under the original signer policy.
    ///      An explicit rotation may have already installed a new key for the destination.
    function _migrate(address target, bytes calldata initData) internal virtual {
        require(ERC1967Utils.getImplementation() == IMPLEMENTATION, NotPortableAccount());
        _prepareMigration(target, initData);
        ERC1967Utils.upgradeToAndCall(target, "");
    }

    /// @dev Check and configure the destination while the current implementation is still active.
    function _prepareMigration(address target, bytes calldata initData) internal {
        // Reject delegation designators without loading the entire destination runtime into memory.
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(target, 0, 0, 1)
            prefix := byte(0, mload(0))
        }
        require(target.code.length != 0 && prefix != 0xef, InvalidImplementation(target));

        Signer memory current = signer();
        require(address(current.verifier) != address(0), NoSigner());
        try IPortableImplementation(target).checkSigner(current) returns (bytes32 layoutId) {
            require(layoutId == SIGNER_STORAGE, InvalidImplementation(target));
        } catch {
            revert InvalidImplementation(target);
        }

        // Consume the migration before setup can call out. Reject nested updates even if they restore the key.
        uint256 nonce = ++_layout().updateNonce;
        if (initData.length != 0) {
            bytes32 beforeSetup = _policyHash();
            Address.functionDelegateCall(target, initData);
            require(beforeSetup == _policyHash(), SignerChanged());
            require(updateNonce() == nonce, UpdateNonceChanged());
        }
        emit Migrated(target);
    }

    function _policyHash() private view returns (bytes32) {
        (address verifier, bytes memory key) = AccountKey.read();
        Layout storage layout = _layout();
        return keccak256(abi.encode(layout.adapter, layout.keyLength, layout.messageLength, verifier, key));
    }

    receive() external payable virtual {}
}
