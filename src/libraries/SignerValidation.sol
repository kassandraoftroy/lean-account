// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {IPortableAccountCore} from "../interfaces/IPortableAccountCore.sol";

library SignerValidation {
    /// @dev Accept only the ABI-encoded ERC-7913 magic value. A revert or malformed response fails validation.
    function verify(IPortableAccountCore.Signer memory signer, bytes32 hash, bytes memory proof)
        internal
        view
        returns (bool)
    {
        (bool ok, bytes memory result) = address(signer.verifier)
            .staticcall(abi.encodeCall(IERC7913SignatureVerifier.verify, (signer.key, hash, proof)));
        return signer.key.length != 0 && ok && result.length == 32
            && abi.decode(result, (bytes32)) == bytes32(IERC7913SignatureVerifier.verify.selector);
    }
}
