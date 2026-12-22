// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {IPortableAccountCore} from "./interfaces/IPortableAccountCore.sol";
import {IKeyUpdateGuard} from "./interfaces/IPACEKeystore.sol";
import {IPortableImplementation} from "./interfaces/IPortableImplementation.sol";
import {AccountKey, PACE_STORAGE, PACE_ID} from "./libraries/AccountKey.sol";
import {Claim} from "./libraries/FrameClaims.sol";

abstract contract PortableAccountCore is IPortableAccountCore, IKeyUpdateGuard {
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

    function _currentSigner() internal view returns (Signer memory) {
        return _signerFrom(_activeClaim());
    }

    function _signerFrom(Claim memory claim) internal view returns (Signer memory current) {
        if (claim.verifier == address(0)) return current;
        Layout storage layout = _layout();
        return Signer(layout.adapter, Bytes.slice(claim.key, claim.key.length - layout.keyLength));
    }

    /// @dev Neither a stale wallet cache nor an external row on its own activates a wallet.
    function _activeClaim() internal view returns (Claim memory claim) {
        Layout storage layout = _layout();
        if (address(layout.adapter) == address(0)) return claim;
        (claim.verifier, claim.key) = AccountKey.read();
        claim.messageLength = layout.messageLength;
        require(AccountKey.registered(address(layout.adapter), claim), SignerChanged());
    }

    /// @dev Only the mock uses this callback. Ordinary execution cannot replace the row directly.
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
        require(address(this) != IMPLEMENTATION && address(_layout().adapter) == address(0), AlreadyInitialized());
    }

    /// @dev Constructors have no runtime to call back. Live wallets allow the write only here.
    function _replaceSigner(Signer memory next, Claim memory claim) internal {
        Signer memory previous = _currentSigner();
        bool first = address(previous.verifier) == address(0);
        if (!first) {
            ++_layout().updateNonce;
            emit SignerRemoved(previous.verifier, previous.key);
        }
        bool live = address(this).code.length != 0;
        if (live) WRITING_KEY.asBoolean().tstore(true);
        AccountKey.register(address(next.verifier), claim, first);
        if (live) WRITING_KEY.asBoolean().tstore(false);

        AccountKey.cache(claim);
        Layout storage layout = _layout();
        layout.adapter = next.verifier;
        // forge-lint: disable-next-line(unsafe-typecast): a reversible key fits in the 64-byte claim.
        layout.keyLength = uint8(next.key.length);
        layout.messageLength = claim.messageLength;
        emit SignerAdded(next.verifier, next.key);
    }

    function _authorizeMigration() internal virtual;

    /// @dev A source wallet can reject destinations that would drop outstanding commitments.
    ///      Standalone rotation never enters this hook. The reference wallet has no commitments.
    function _checkMigration(address target) internal view virtual {}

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
        _checkMigration(target);
        // Reject delegation designators without loading the entire destination runtime into memory.
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(target, 0, 0, 1)
            prefix := byte(0, mload(0))
        }
        require(target.code.length != 0 && prefix != 0xef, InvalidImplementation(target));

        Signer memory current = _currentSigner();
        require(address(current.verifier) != address(0), NoSigner());
        try IPortableImplementation(target).checkSigner(current) returns (bytes32 layoutId) {
            require(layoutId == PACE_ID, InvalidImplementation(target));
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
        Claim memory claim = _activeClaim();
        Layout storage layout = _layout();
        return keccak256(abi.encode(layout.adapter, layout.keyLength, claim));
    }

    receive() external payable virtual {}
}
