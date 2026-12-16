// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "../interfaces/IVerifier.sol";
import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The leanSPHINCS adapter's runtime also commits to its EVM and native verifier addresses.
library DefaultVerifiers {
    IVerifier internal constant ECDSA = IVerifier(0x8A6D9307693b0eDF1F5338FD879D23b733CD8408);
    IVerifier internal constant LEAN_SPHINCS = IVerifier(0x2f15aD84cff3598fd4B4Ff4a8bEffbF110DF918a);
    address internal constant LEAN_SPHINCS_EVM = 0x385d97C2528f33Dd0b069Ef7b48201AcF932EFf5;
    IVerifier internal constant ALL_OF = IVerifier(0x83d1e77c2dDFB51B4a29ac5362953f81d7cdD07a);

    error UnexpectedVerifierCode(address verifier);

    /// @dev Optional wallet-side profiles. The factory has no dependency on any verifier.
    ///      The hybrid profile is one signer: the ECDSA key and the leanSPHINCS key together, under AllOf.
    function hybridSigners(address owner, bytes18 seed, bytes18 root)
        internal
        view
        returns (Core.Signer[] memory list)
    {
        checkAllOf();
        list = new Core.Signer[](1);
        list[0] = _checked(ALL_OF, keccak256(hybridMembers(owner, seed, root)));
    }

    /// @dev The members of the hybrid signer, which its signatures and its Frames checks carry.
    function hybridMembers(address owner, bytes18 seed, bytes18 root) internal view returns (bytes memory) {
        checkEcdsa();
        Core.Signer memory ecdsa = _checked(ECDSA, bytes32(uint256(uint160(owner))));
        Core.Signer memory leanSphincs = _leanSphincs(seed, root);
        return abi.encodePacked(ecdsa.authenticator, ecdsa.id, leanSphincs.authenticator, leanSphincs.id);
    }

    function leanSphincsSigners(bytes18 seed, bytes18 root) internal view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _leanSphincs(seed, root);
    }

    /// @dev A zero root is not a public key: it is an argument left unset.
    function _leanSphincs(bytes18 seed, bytes18 root) private view returns (Core.Signer memory) {
        checkLeanSphincs();
        return _checked(LEAN_SPHINCS, root == 0 ? bytes32(0) : keccak256(abi.encodePacked(seed, root)));
    }

    function _checked(IVerifier verifier, bytes32 id) private view returns (Core.Signer memory) {
        require(verifier.isKey(abi.encodePacked(id)), Core.InvalidKey(address(verifier), id));
        return Core.Signer(id, 0, address(verifier));
    }

    function checkCode() internal view {
        checkEcdsa();
        checkLeanSphincs();
        checkAllOf();
    }

    function checkAllOf() internal view {
        _check(address(ALL_OF), 0xc8fedfa8ba0ecb6723bb629c032c3febb3a04455697b74ea7ad2d45071e3c47d);
    }

    function checkEcdsa() internal view {
        _check(address(ECDSA), 0x596afcc16456c8f593f3fca8df6e913f5efaf137cc95922db659b715ce8cb564);
    }

    function checkLeanSphincs() internal view {
        _check(address(LEAN_SPHINCS), 0xffe2da611c009743f4f08429708e52f4329737a37b7d0f772efc32562c1f1f30);
        _check(LEAN_SPHINCS_EVM, 0x28f81569257ca8e2e8f37bf63a4c6e4e92aa00bacdadf6b932650fdc2c8e5125);
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
