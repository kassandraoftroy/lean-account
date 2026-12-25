// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";

/// @dev Shared by the factory and optional extensions. EIP-8573 has not assigned
///      the precompile address. 0x8573 is a local placeholder, distinct from 0x8141.
library DefaultAccount {
    address internal constant DELEGATE = address(0x8573);
    address internal constant FRAME_ENTRY_POINT = address(0xaa);

    error DefaultAccountUnavailable();

    /// @dev The precompile has no observable code. Check for a response before installing
    ///      a delegation. The chain must still implement EIP-8573 at the pinned address.
    function requireAvailable() internal view {
        (bool ok, bytes memory result) =
            DELEGATE.staticcall(abi.encodeCall(IERC165.supportsInterface, (type(IERC165).interfaceId)));
        require(ok && result.length == 32 && abi.decode(result, (uint256)) == 1, DefaultAccountUnavailable());
    }
}
