// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "../interfaces/IVerifier.sol";
import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The leanSPHINCS adapter's runtime also commits to its EVM and native verifier addresses.
library DefaultVerifiers {
    IVerifier internal constant ECDSA = IVerifier(0xA6b86020C152cD8a5AEB81c599b3d6993E1B2c11);
    IVerifier internal constant LEAN_SPHINCS = IVerifier(0x67c3c9Cd3BcEBE23660B1cff2899E2b4557b6D87);
    address internal constant LEAN_SPHINCS_EVM = 0x7d958f195d9198f6C7baEd30e4b440Afa33aC80e;

    error UnexpectedVerifierCode(address verifier);

    /// @dev Optional wallet-side profiles. The factory has no dependency on either verifier.
    function hybridSigners(address owner, bytes18 seed, bytes18 root)
        internal
        view
        returns (Core.Signer[] memory list)
    {
        checkEcdsa();
        list = new Core.Signer[](2);
        list[0] = _checked(ECDSA, abi.encodePacked(owner));
        list[1] = _leanSphincs(seed, root);
    }

    function leanSphincsSigners(bytes18 seed, bytes18 root) internal view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _leanSphincs(seed, root);
    }

    function _leanSphincs(bytes18 seed, bytes18 root) private view returns (Core.Signer memory) {
        checkLeanSphincs();
        return _checked(LEAN_SPHINCS, abi.encodePacked(seed, root));
    }

    function _checked(IVerifier verifier, bytes memory key) private view returns (Core.Signer memory) {
        require(verifier.isKey(key), Core.InvalidKey(verifier, key));
        return Core.Signer(verifier, key);
    }

    function checkCode() internal view {
        checkEcdsa();
        checkLeanSphincs();
    }

    function checkEcdsa() internal view {
        _check(address(ECDSA), 0xe8658c3765ba630028ac4aa8bb72c29030aecc4a9c458f0e004cd431ecfb2ad2);
    }

    function checkLeanSphincs() internal view {
        _check(address(LEAN_SPHINCS), 0xc6330aa6baa01c9dce9da8407361f0bcb03b42f82985e541a32087e7c48a5075);
        _check(LEAN_SPHINCS_EVM, 0x061b0b4ddc34ba1a629a8afbffa16f20217cd825bc654a5a2b5db5699b7b4a4a);
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
