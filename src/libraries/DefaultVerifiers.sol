// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";
import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The leanSPHINCS adapter's runtime also commits to its EVM and native verifier addresses.
library DefaultVerifiers {
    IVerifier internal constant ECDSA = IVerifier(0x51B53C6C63786EF75b7f0BCcc514cb23d55FB1eD);
    IVerifier internal constant LEAN_SPHINCS = IVerifier(0x33789A0B37FB60C342da5Fa99BcAdbD222746D0A);
    address internal constant LEAN_SPHINCS_EVM = 0x3ba4F7B769d0853595Ac8F87dAAe56108693C91f;

    error UnexpectedVerifierCode(address verifier);

    /// @dev Optional profile. The factory has no dependency on either verifier.
    function leanSphincsSigner(bytes20 seed, bytes20 root) internal view returns (Core.Signer memory) {
        checkLeanSphincs();
        bytes memory key = abi.encodePacked(seed, root);
        require(LEAN_SPHINCS.isKey(key), Core.InvalidKey(LEAN_SPHINCS, key));
        return Core.Signer(LEAN_SPHINCS, key);
    }

    function checkCode() internal view {
        checkEcdsa();
        checkLeanSphincs();
    }

    function checkEcdsa() internal view {
        _check(address(ECDSA), 0x0638995a94f8f78483131d6fe3e112cd4de9e74f1130def489991d51d809e5bb);
    }

    function checkLeanSphincs() internal view {
        _check(address(LEAN_SPHINCS), 0x543ca4d476d6c1b213b6f37cc2af64bbb179588521855d70f94c474b14969e02);
        _check(LEAN_SPHINCS_EVM, LeanSphincs.RUNTIME_CODEHASH);
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
