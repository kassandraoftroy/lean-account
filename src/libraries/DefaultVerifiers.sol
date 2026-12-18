// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";
import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The leanSPHINCS adapter's runtime also commits to its EVM and native verifier addresses.
library DefaultVerifiers {
    IVerifier internal constant ECDSA = IVerifier(0xA4D8b5E9518Aa5969b713bc2d2F61aFA72857C7c);
    IVerifier internal constant LEAN_SPHINCS = IVerifier(0x8B65d154C18d2C7c6657D96aD402AEB2f4F79091);
    address internal constant LEAN_SPHINCS_EVM = 0x3ba4F7B769d0853595Ac8F87dAAe56108693C91f;

    error UnexpectedVerifierCode(address verifier);

    /// @dev Optional wallet-side profiles. The factory has no dependency on either verifier.
    function hybridSigners(address owner, bytes20 seed, bytes20 root)
        internal
        view
        returns (Core.Signer[] memory list)
    {
        checkEcdsa();
        list = new Core.Signer[](2);
        list[0] = _checked(ECDSA, abi.encodePacked(owner));
        list[1] = _leanSphincs(seed, root);
    }

    function leanSphincsSigners(bytes20 seed, bytes20 root) internal view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _leanSphincs(seed, root);
    }

    function _leanSphincs(bytes20 seed, bytes20 root) private view returns (Core.Signer memory) {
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
        _check(address(ECDSA), 0x6357c57aec6e3be35fba99a6a12f3c63694bf0aeea5ab79696af746adb2d33a3);
    }

    function checkLeanSphincs() internal view {
        _check(address(LEAN_SPHINCS), 0xc25acc3e6064a87a9fe86f69c2046e4b006290524ae7a1ccdefebe8ef74fa05d);
        _check(LEAN_SPHINCS_EVM, LeanSphincs.RUNTIME_CODEHASH);
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
