// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {PortableAccountCore} from "../../src/PortableAccountCore.sol";
import {SIGNER_STORAGE} from "../../src/interfaces/IPortableAccountCore.sol";
import {IPortableImplementation} from "../../src/interfaces/IPortableImplementation.sol";
import {IExecution4337} from "../../src/interfaces/IExecution4337.sol";
import {SignerValidation} from "../../src/libraries/SignerValidation.sol";

/// Test destination with its own payment method and raw signatures. It reads the
/// inherited signer immediately and never changes implementations during validation.
contract PaymentWallet is PortableAccountCore, IAccount, IPortableImplementation, IExecution4337 {
    address private immutable ENTRY_POINT;

    constructor(IEntryPoint entryPoint) {
        ENTRY_POINT = address(entryPoint);
    }

    function checkSigner(Signer calldata current) external view returns (bytes32) {
        require(current.verifier.isKey(current.key));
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
        if (!SignerValidation.verify(signer(), hash, op.signature)) return 1;
        if (missingFunds != 0) LowLevelCall.callNoReturn(msg.sender, missingFunds, "");
        return 0;
    }

    function pay(address payable recipient, uint256 amount) external {
        require(msg.sender == ENTRY_POINT);
        Address.sendValue(recipient, amount);
    }

    function _authorizeMigration() internal view override {
        require(msg.sender == ENTRY_POINT);
    }
}
