// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {IKeystore} from "../../src/interfaces/IKeystore.sol";

/// A different implementation can authenticate immediately with the same Keystore.
contract PaymentWallet is IAccount {
    address private immutable ENTRY_POINT;
    IKeystore public immutable keystore;
    address public immutable implementation = address(this);

    constructor(IEntryPoint entryPoint, IKeystore store) {
        ENTRY_POINT = address(entryPoint);
        keystore = store;
    }

    function updateNonce() external view returns (uint256) {
        return StorageSlot.getUint256Slot(keccak256("leanaccount.storage.UpdateNonce")).value;
    }

    function supportsExecution4337(address caller, bytes4 selector) external view returns (bool) {
        return caller == ENTRY_POINT && selector == this.pay.selector;
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 hash, uint256 missingFunds)
        external
        returns (uint256)
    {
        require(msg.sender == ENTRY_POINT);
        (bytes32 id, bytes12 config) = keystore.authenticate(address(this), hash, op.signature);
        if (id == 0 || config != 0) return 1;
        if (missingFunds != 0) LowLevelCall.callNoReturn(msg.sender, missingFunds, "");
        return 0;
    }

    function pay(address payable recipient, uint256 amount) external {
        require(msg.sender == ENTRY_POINT);
        Address.sendValue(recipient, amount);
    }

    /// Change the authenticator while retaining the ID and both row counts.
    function replaceAuthenticatorDuringSetup(bytes32 id) external {
        require(msg.sender == address(this));
        (bytes12 config,) = keystore.signer(address(this), id);
        keystore.removeSigner(id);
        keystore.addSigner(id, config, address(this));
    }

    function addSignerDuringSetup() external {
        require(msg.sender == address(this));
        keystore.addSigner(keccak256("extra"), 0, address(this));
    }
}
