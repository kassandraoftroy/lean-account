// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {IPortableAccountCore} from "../interfaces/IPortableAccountCore.sol";

library SignerValidation {
    /// @dev One signer of the list signs: its index on one byte, then its proof. Zero means success, one
    ///      means failure.
    function validate(IPortableAccountCore.Signer[] memory list, bytes calldata signature, bytes32 hash)
        internal
        view
        returns (uint256)
    {
        if (signature.length == 0) return 1;
        uint256 index = uint8(signature[0]);
        return index < list.length && verifyCalldata(list[index], hash, signature[1:]) ? 0 : 1;
    }

    /// @dev The ERC-7913 key is the signer's id.
    function verify(IPortableAccountCore.Signer memory signer, bytes32 hash, bytes memory proof)
        internal
        view
        returns (bool)
    {
        return
            _ask(signer, abi.encodeCall(IERC7913SignatureVerifier.verify, (abi.encodePacked(signer.id), hash, proof)));
    }

    /// @dev The same for a proof in calldata, which goes to the authenticator without a copy in between.
    function verifyCalldata(IPortableAccountCore.Signer memory signer, bytes32 hash, bytes calldata proof)
        internal
        view
        returns (bool)
    {
        return
            _ask(signer, abi.encodeCall(IERC7913SignatureVerifier.verify, (abi.encodePacked(signer.id), hash, proof)));
    }

    /// @dev Accept only the ABI-encoded ERC-7913 magic value. A revert or malformed response fails validation.
    ///      A signer with a `config` this code does not define never signs.
    function _ask(IPortableAccountCore.Signer memory signer, bytes memory input) private view returns (bool) {
        if (signer.id == 0 || signer.config != 0) return false;
        (bool ok, bytes memory result) = signer.authenticator.staticcall(input);
        return ok && result.length == 32
            && abi.decode(result, (bytes32)) == bytes32(IERC7913SignatureVerifier.verify.selector);
    }
}
