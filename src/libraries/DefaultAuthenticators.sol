// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {FrameCode} from "./FrameCode.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {LeanAccount4337} from "../LeanAccount4337.sol";
import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IKeyId} from "../interfaces/IKeyId.sol";
import {IPortableAccountCore} from "../interfaces/IPortableAccountCore.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The hybrid authenticator commits to the two single-key authenticator addresses.
library DefaultAuthenticators {
    IAuthenticator internal constant ECDSA = IAuthenticator(0x6e1287c5a4778b1Cb1abac5BD722Bd54743775dF);
    IAuthenticator internal constant LEAN_SPHINCS = IAuthenticator(0x4F21e720487c4c5Cf80E69945a423291dBb1fa05);
    IAuthenticator internal constant HYBRID = IAuthenticator(0x79cd7d5aC3640A209ea6a3DfE274538D2f250312);
    address internal constant FRAME_HELPER = 0xB9a833174ae41396dA27837A7204ABf21F3161Ca;
    address internal constant LEAN_SPHINCS_EVM = 0x65af858d458f0ddD3191473930570205fA8c065F;

    error UnexpectedVerifierCode(address verifier);

    /// @dev Optional profile. The factory has no dependency on either verifier.
    function leanSphincsSigner(bytes20 seed, bytes20 root) internal view returns (IPortableAccountCore.Signer memory) {
        _checkLeanSphincs();
        bytes memory key = abi.encodePacked(seed, root);
        require(IVerifier(address(LEAN_SPHINCS)).isKey(key), LeanAccount4337.InvalidKey(LEAN_SPHINCS, key));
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
        _check(address(ECDSA), 0x8e4ea09f09d9f6f8dec07c9591ce085fd6e760c10504f559742c7b14403906f2);
        _checkLeanSphincs();
        _check(address(HYBRID), 0xb3c09b5cf2925992dfd82e36b5d29b85dab75403084192567872b2fe6de24cbc);
    }

    function _checkLeanSphincs() private view {
        _check(address(LEAN_SPHINCS), 0x25fd99c74f86bd99ddb8a78d20e086621e2c86f0f348f8ab3f1d7d9d60d56664);
        _check(LEAN_SPHINCS_EVM, LeanSphincs.RUNTIME_CODEHASH);
        _check(FRAME_HELPER, keccak256(FrameCode.FRAME_HELPER_RUNTIME));
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
