// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC7821} from "@openzeppelin/contracts/account/extensions/draft-ERC7821.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IKeystoreImplementation} from "./interfaces/IKeystoreImplementation.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";

// keccak256(abi.encode(uint256(keccak256("leanaccount.storage.KeystoreAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant KEYSTORE_STORAGE = 0x0f9f1697fd2fa3f663762a2658b1af0c863c7fe4f063e7655fca610cd4672600;

/// @notice The keystore is tx.sender, and the account accepts calls only from it.
contract KeystoreAccount is ERC7821, IERC1271, TokenCallbackHandler, IKeystoreImplementation {
    address private immutable IMPLEMENTATION = address(this);

    /// @custom:storage-location erc7201:leanaccount.storage.KeystoreAccount
    struct Layout {
        address keystore;
    }

    error NotKeystore();
    error InvalidKeystore();
    error AlreadyInitialized();
    error NotProxy();
    error NotImplementation();
    error InvalidImplementation(address implementation);
    error KeystoreChanged();

    function _layout() private pure returns (Layout storage l) {
        assembly ("memory-safe") { l.slot := KEYSTORE_STORAGE }
    }

    function initialize(address keystore_) external {
        require(address(this).code.length == 0, NotProxy());
        require(keystore() == address(0), AlreadyInitialized());
        require(keystore_ != address(0), InvalidKeystore());
        _layout().keystore = keystore_;
    }

    function keystore() public view returns (address) {
        return _layout().keystore;
    }

    function _erc7821AuthorizedExecutor(address caller, bytes32, bytes calldata) internal view override returns (bool) {
        return caller == keystore();
    }

    /// @inheritdoc IKeystoreImplementation
    function checkKeystore(address keystore_) external view returns (bytes32) {
        require(address(this) == IMPLEMENTATION, NotImplementation());
        require(keystore_ != address(0), InvalidKeystore());
        return KEYSTORE_STORAGE;
    }

    function upgradeToAndCall(address newImplementation, bytes calldata data) external payable {
        address current = keystore();
        require(msg.sender == current, NotKeystore());
        require(address(this) != IMPLEMENTATION, NotProxy());
        uint256 prefix;
        assembly ("memory-safe") {
            extcodecopy(newImplementation, 0, 0, 1)
            prefix := byte(0, mload(0))
        }
        require(newImplementation.code.length != 0 && prefix != 0xef, InvalidImplementation(newImplementation));
        try IKeystoreImplementation(newImplementation).checkKeystore(current) returns (bytes32 slot) {
            require(slot == KEYSTORE_STORAGE, InvalidImplementation(newImplementation));
        } catch {
            revert InvalidImplementation(newImplementation);
        }
        ERC1967Utils.upgradeToAndCall(newImplementation, data);
        if (data.length != 0) require(keystore() == current, KeystoreChanged());
    }

    function messageHash(bytes32 hash) public view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("KeystoreAccount"),
                keccak256("1"),
                block.chainid,
                address(this)
            )
        );
        return MessageHashUtils.toTypedDataHash(
            domain, keccak256(abi.encode(keccak256("AccountMessage(bytes32 hash)"), hash))
        );
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        bytes memory input = abi.encodeCall(IERC1271.isValidSignature, (messageHash(hash), signature));
        address target = keystore();
        bool valid;
        assembly ("memory-safe") {
            let output := mload(0x40)
            mstore(output, 0)
            let ok := staticcall(gas(), target, add(input, 32), mload(input), output, 32)
            valid := and(and(ok, eq(returndatasize(), 32)), eq(shr(224, mload(output)), 0x1626ba7e))
        }
        return valid ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }

    receive() external payable {}
}
