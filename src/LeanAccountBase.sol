// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {DefaultAccount} from "./libraries/DefaultAccount.sol";

/// @notice Optional EIP-7851 delegate for wallets extending the EIP-8573 Default Account.
/// @dev Put external functions on separate extension contracts. Public functions, getters
///      and receive() on the router bypass fallback and can intercept raw VERIFY data.
abstract contract LeanAccountBase {
    constructor() {
        DefaultAccount.requireAvailable();
    }

    fallback(bytes calldata data) external payable returns (bytes memory) {
        // VERIFY carries raw auth, whose first four bytes can match any selector.
        // Let the protocol dispatch all direct Frames entry point calls first.
        if (msg.sender != DefaultAccount.FRAME_ENTRY_POINT && data.length >= 4) {
            address extension = _extensionFor(msg.sig);
            if (extension != address(0)) return Address.functionDelegateCall(extension, data);
        }

        // The precompile may return empty data on success, including after APPROVE.
        (bool ok, bytes memory result) = DefaultAccount.DELEGATE.delegatecall(data);
        if (!ok) LowLevelCall.bubbleRevert(result);
        return result;
    }

    /// @dev Map added selectors to trusted, fixed implementation addresses. Return zero
    ///      for everything else. Extensions run with account authority and must check the caller.
    function _extensionFor(bytes4 selector) internal view virtual returns (address);
}
