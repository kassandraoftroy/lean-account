// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {LeanAccount} from "../LeanAccount.sol";
import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IKeyId} from "../interfaces/IKeyId.sol";
import {IPortableAccount} from "../interfaces/IPortableAccount.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";
import {FrameCode} from "./FrameCode.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The hybrid authenticator commits to the two single-key authenticator addresses.
library DefaultAuthenticators {
    IAuthenticator internal constant ECDSA = IAuthenticator(0xf00Bc7CC2901cf548F7c3F1B92B1d398603b9b40);
    IAuthenticator internal constant LEAN_SPHINCS = IAuthenticator(0x6866852EDB21684F6AB5c1a77C504169385cc97a);
    IAuthenticator internal constant HYBRID = IAuthenticator(0xbA7C6DDEDD844Ec163A9Ead7D1219103DCAd4b53);
    address internal constant LEAN_SPHINCS_EVM = 0x65af858d458f0ddD3191473930570205fA8c065F;
    address internal constant FRAME_HELPER = 0xB9a833174ae41396dA27837A7204ABf21F3161Ca;

    error UnexpectedVerifierCode(address verifier);

    /// @dev Optional profile. The factory has no dependency on either verifier.
    function leanSphincsSigner(bytes20 seed, bytes20 root) internal view returns (IPortableAccount.Signer memory) {
        _checkLeanSphincs();
        bytes memory key = abi.encodePacked(seed, root);
        require(IVerifier(address(LEAN_SPHINCS)).isKey(key), LeanAccount.InvalidKey(LEAN_SPHINCS, key));
        return IPortableAccount.Signer(LEAN_SPHINCS, key);
    }

    function hybridSigner(address owner, bytes20 seed, bytes20 root)
        internal
        view
        returns (IPortableAccount.Signer memory)
    {
        checkCode();
        bytes memory key = abi.encodePacked(owner, seed, root);
        require(IKeyId(address(HYBRID)).keyId(key) != 0, LeanAccount.InvalidKey(HYBRID, key));
        return IPortableAccount.Signer(HYBRID, key);
    }

    function checkCode() internal view {
        _check(address(ECDSA), 0x16b50ff01f99a54488be126fcbae5f09f7a4d9b8b3ec0607751e20313998fdcd);
        _checkLeanSphincs();
        _check(address(HYBRID), 0x4b5459a6ee8534a9d5d52179489809ca4404916bec1577f7d8a1e63ce9a27c3a);
    }

    function _checkLeanSphincs() private view {
        _check(address(LEAN_SPHINCS), 0xd4ab6af25ee73c8aa71957170c26db91fc1f89a02ff69b70efe9bea04d70abdc);
        _check(LEAN_SPHINCS_EVM, LeanSphincs.RUNTIME_CODEHASH);
        _check(FRAME_HELPER, keccak256(FrameCode.FRAME_HELPER_RUNTIME));
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
