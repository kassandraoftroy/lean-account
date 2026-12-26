// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Proxy} from "@openzeppelin/contracts/proxy/Proxy.sol";
import {DefaultAccount} from "./libraries/DefaultAccount.sol";

/// @notice Optional EIP-7851 delegate for wallets extending the EIP-8573 Default Account.
/// @dev Add wallet methods directly on the child contract. Authorize their callers and
///      leave the other Default Account selectors, especially setDelegate(address), free.
abstract contract LeanAccountBase is Proxy {
    constructor() {
        DefaultAccount.requireAvailable();
    }

    /// @dev Reserve verify() so Solidity rejects selector collisions in child wallets.
    ///      Forward the complete calldata (0xfc735e99 followed by raw auth) unchanged.
    function verify() external {
        _fallback();
    }

    receive() external payable {
        _fallback();
    }

    function _implementation() internal pure override returns (address) {
        return DefaultAccount.DELEGATE;
    }
}
