// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {FrameCode} from "./FrameCode.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {LeanAccount4337} from "../LeanAccount4337.sol";
import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IKeyId} from "../interfaces/IKeyId.sol";
import {IPortableAccountCore} from "../interfaces/IPortableAccountCore.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The hybrid authenticator commits to the two single-key authenticator addresses.
library DefaultAuthenticators {
    IAuthenticator internal constant ECDSA = IAuthenticator(0xDea2d6b3f9998B279fD41981F8293094B49880E6);
    IAuthenticator internal constant LEAN_SPHINCS = IAuthenticator(0xA50488c9FA95eE1d2f622B81FEB64196633C3Baa);
    IAuthenticator internal constant HYBRID = IAuthenticator(0x9BCD830559ab6D771f8700857c9A6dF2fC9fB3CC);
    address internal constant FRAME_HELPER = 0xB9a833174ae41396dA27837A7204ABf21F3161Ca;
    address internal constant LEAN_SPHINCS_EVM = 0x65af858d458f0ddD3191473930570205fA8c065F;

    error UnexpectedVerifierCode(address verifier);

    /// @dev Optional profile. The factory has no dependency on either verifier.
    function leanSphincsSigner(bytes20 seed, bytes20 root) internal view returns (IPortableAccountCore.Signer memory) {
        _checkLeanSphincs();
        bytes memory key = abi.encodePacked(seed, root);
        require(IKeyId(address(LEAN_SPHINCS)).keyId(key) != 0, LeanAccount4337.InvalidKey(LEAN_SPHINCS, key));
        return IPortableAccountCore.Signer(LEAN_SPHINCS, key);
    }

    function hybridSigner(address owner, bytes20 seed, bytes20 root)
        internal
        view
        returns (IPortableAccountCore.Signer memory)
    {
        checkCode();
        bytes memory key = abi.encodePacked(owner, seed, root);
        require(IKeyId(address(HYBRID)).keyId(key) != 0, LeanAccount4337.InvalidKey(HYBRID, key));
        return IPortableAccountCore.Signer(HYBRID, key);
    }

    function checkCode() internal view {
        _check(address(ECDSA), 0x2e9d627ebb1099dd8551b34b8605033f27a9e3bec94bb2720ea3f56cd5ca1d66);
        _checkLeanSphincs();
        _check(address(HYBRID), 0x5b20ee6d26584923b9fb62db1862ce93d28fed76c28fd2e5c7da14b92c14d4e7);
    }

    function _checkLeanSphincs() private view {
        _check(address(LEAN_SPHINCS), 0x4205449a23e905a987c3583974a99985e9ee7d56d9497b554a22f3a4fc9972cd);
        _check(LEAN_SPHINCS_EVM, LeanSphincs.RUNTIME_CODEHASH);
        _check(FRAME_HELPER, keccak256(FrameCode.FRAME_HELPER_RUNTIME));
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
