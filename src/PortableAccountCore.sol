// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {IPACEKeystore} from "./interfaces/IPACEKeystore.sol";
import {IPortableAccountCore} from "./interfaces/IPortableAccountCore.sol";
import {IPortableImplementation} from "./interfaces/IPortableImplementation.sol";
import {AccountKey, PACE_ID, PACE_STORAGE} from "./libraries/AccountKey.sol";
import {Claim} from "./libraries/FrameClaims.sol";

abstract contract PortableAccountCore is IPortableAccountCore {
    using TransientSlot for *;

    bytes32 private constant WRITING_KEY = keccak256("leanaccount.transient.WritingKey");
    address internal immutable IMPLEMENTATION = address(this);

    modifier onlySelf() {
        require(msg.sender == address(this), NotSelf());
        _;
    }

    function implementation() external view returns (address) {
        return IMPLEMENTATION;
    }

    function signer() public view returns (Signer memory) {
        return _signerFrom(_activeKey());
    }

    function _activeKey() internal view returns (IPACEKeystore.Key memory row) {
        // An earlier delegation may have left a key. Require explicit activation in this wallet.
        if (_layout().initialized) return AccountKey.read();
    }

    function _signerFrom(IPACEKeystore.Key memory row) internal pure returns (Signer memory) {
        return Signer(row.adapter, Bytes.slice(row.key, row.key.length - row.keyLength));
    }

    function isKeyUpdateAuthorized() external view returns (bool) {
        return WRITING_KEY.asBoolean().tload();
    }

    /// @inheritdoc IPortableAccountCore
    function updateNonce() public view returns (uint256) {
        return _layout().updateNonce;
    }

    function _layout() internal pure returns (Layout storage layout) {
        assembly ("memory-safe") {
            layout.slot := PACE_STORAGE
        }
    }

    function _requireUninitialized() internal view {
        require(address(this) != IMPLEMENTATION && !_layout().initialized, AlreadyInitialized());
    }

    /// @dev An existing native registration is adopted only if it matches the proved signer.
    function _replaceSigner(Signer memory next, Claim memory claim) internal {
        Layout storage layout = _layout();
        bool first = !layout.initialized;
        if (first) {
            layout.initialized = true;
        } else {
            Signer memory previous = signer();
            ++layout.updateNonce;
            emit SignerRemoved(previous.verifier, previous.key);
        }

        // Constructors have no runtime to call back. Live wallets allow the write only here.
        bool live = address(this).code.length != 0;
        if (live) WRITING_KEY.asBoolean().tstore(true);
        AccountKey.write(next, claim, first);
        if (live) WRITING_KEY.asBoolean().tstore(false);
        emit SignerAdded(next.verifier, next.key);
    }

    function _authorizeMigration() internal virtual;

    /// @inheritdoc IPortableAccountCore
    function migrate(address target, bytes calldata initData) external {
        _authorizeMigration();
        _migrate(target, initData);
    }

    /// @dev The caller must authorize the entire operation under the original signer policy.
    ///      An explicit rotation may have already installed a new list for the destination.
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
            require(layoutId == PACE_ID, InvalidImplementation(target));
        } catch {
            revert InvalidImplementation(target);
        }

        // Consume the migration before setup can call out. Reject nested updates even if they restore the list.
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
        return keccak256(abi.encode(_activeKey()));
    }

    receive() external payable virtual {}
}
