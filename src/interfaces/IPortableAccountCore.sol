// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "./IAuthenticator.sol";
import {IKeystore} from "./IKeystore.sol";

interface IPortableAccountCore {
    /// @dev Enrollment input only. The Keystore stores an ID, config and authenticator.
    struct Signer {
        IAuthenticator authenticator;
        bytes key;
    }

    /// @notice All implementations at this address must use the same EIP-8571 Keystore.
    function keystore() external view returns (IKeystore);
}
