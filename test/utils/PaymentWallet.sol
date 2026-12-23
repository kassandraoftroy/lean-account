// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IPortableAccount} from "../../src/interfaces/IPortableAccount.sol";
import {SIGNER_STORAGE} from "../../src/LeanAccount.sol";
import {SignerValidation} from "../../src/libraries/SignerValidation.sol";

/// Test destination with its own payment method and raw signatures. It reads the
/// inherited signer immediately and never changes implementations during validation.
contract PaymentWallet is IAccount {
    struct State {
        IPortableAccount.Signer signer;
        uint256 updateNonce;
        bytes32 keyId;
    }

    address private immutable ENTRY_POINT;

    constructor(IEntryPoint entryPoint) {
        ENTRY_POINT = address(entryPoint);
    }

    function _state() private pure returns (State storage state) {
        bytes32 slot = SIGNER_STORAGE;
        assembly ("memory-safe") {
            state.slot := slot
        }
    }

    function signer() public view returns (IPortableAccount.Signer memory) {
        return _state().signer;
    }

    function updateNonce() external view returns (uint256) {
        return _state().updateNonce;
    }

    function implementation() external view returns (address) {
        return ERC1967Utils.getImplementation();
    }

    function checkSigner(IPortableAccount.Signer calldata current) external view returns (bytes32) {
        require(SignerValidation.keyId(current) != 0);
        return SIGNER_STORAGE;
    }

    function supportsExecution4337(address caller, bytes4 selector) external view returns (bool) {
        return caller == ENTRY_POINT && selector == this.pay.selector;
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 hash, uint256 missingFunds)
        external
        returns (uint256)
    {
        require(msg.sender == ENTRY_POINT);
        if (!SignerValidation.verify(signer(), _state().keyId, hash, op.signature)) return 1;
        if (missingFunds != 0) LowLevelCall.callNoReturn(msg.sender, missingFunds, "");
        return 0;
    }

    function pay(address payable recipient, uint256 amount) external {
        require(msg.sender == ENTRY_POINT);
        Address.sendValue(recipient, amount);
    }

    /// Used to check that a migration cannot implicitly rotate the signer during setup.
    function clearSignerDuringSetup() external {
        require(msg.sender == address(this));
        delete _state().signer;
    }
}
