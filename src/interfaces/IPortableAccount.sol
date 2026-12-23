// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "./IAuthenticator.sol";

interface IPortableAccount {
    struct Signer {
        IAuthenticator authenticator;
        bytes key;
    }

    /// @notice Switch implementations at this address, preserving the signer. Optional setup is atomic.
    function migrate(address implementation, bytes calldata initData) external;
}
