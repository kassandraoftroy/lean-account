// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";
import {IFrameVerifier} from "../interfaces/IFrameVerifier.sol";
import {SignerValidation} from "../libraries/SignerValidation.sol";

/// @title AllOf
/// @notice Several keys as one key, which signs when every one of them has signed. A member is the 52 bytes
///
///             authenticator (20 bytes) || id (32 bytes)
///
///         and the key is the Keccak-256 hash of the members, in their order. The key therefore fixes which
///         keys sign and under which authenticators. The account stores only that hash, so the members travel
///         with every use. The ERC-4337 signature is
///
///             count (1 byte) || members || for each member: length (2 bytes, big-endian) || its signature
///
///         and the `data` of a Frames check is the members alone.
/// @dev    It has no storage. A member is a single key: it names exactly one Frames claim and takes no `data`.
///         No two members may name the same claim, on either path, so one proof never counts twice.
contract AllOf is IVerifier, IFrameVerifier {
    uint256 private constant MEMBER = 52;

    function isKey(bytes calldata key) public pure returns (bool) {
        // forge-lint: disable-next-line(unsafe-typecast): the key is 32 bytes
        return key.length == 32 && bytes32(key) != 0;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (signature.length == 0) return 0xffffffff;
        uint256 membersEnd = 1 + uint8(signature[0]) * MEMBER;
        if (signature.length < membersEnd || _claims(key, signature[1:membersEnd]).length == 0) return 0xffffffff;
        uint256 offset = membersEnd;
        for (uint256 member = 1; member < membersEnd; member += MEMBER) {
            if (signature.length < offset + 2) return 0xffffffff;
            uint256 end = offset + 2 + uint16(bytes2(signature[offset:offset + 2]));
            if (signature.length < end) return 0xffffffff;
            Core.Signer memory signer = Core.Signer(
                bytes32(signature[member + 20:member + MEMBER]), 0, address(bytes20(signature[member:member + 20]))
            );
            if (!SignerValidation.verifyCalldata(signer, hash, signature[offset + 2:end])) return 0xffffffff;
            offset = end;
        }
        return offset == signature.length ? this.verify.selector : bytes4(0xffffffff);
    }

    function frameClaims(bytes calldata key, bytes calldata data) external view returns (Claim[] memory) {
        require(isKey(key), UnsupportedKey());
        return _claims(key, data);
    }

    /// @dev The claim of each member, or nothing when `members` is not what the key commits to, when a member
    ///      does not answer with one claim, or when two members answer with the same one.
    function _claims(bytes calldata key, bytes calldata members) private view returns (Claim[] memory claims) {
        // forge-lint: disable-next-line(unsafe-typecast): isKey checks that the key is 32 bytes
        if (!isKey(key) || members.length == 0 || members.length % MEMBER != 0 || keccak256(members) != bytes32(key)) {
            return claims;
        }
        claims = new Claim[](members.length / MEMBER);
        for (uint256 i; i < claims.length; ++i) {
            bytes calldata member = members[i * MEMBER:(i + 1) * MEMBER];
            (bool ok, bytes memory answer) =
                address(bytes20(member[:20])).staticcall(abi.encodeCall(IFrameVerifier.frameClaims, (member[20:], "")));
            // One claim is an offset, a length of one and two words.
            if (!ok || answer.length != 128) return new Claim[](0);
            Claim[] memory one = abi.decode(answer, (Claim[]));
            if (one.length != 1) return new Claim[](0);
            for (uint256 j; j < i; ++j) {
                if (one[0].verifier == claims[j].verifier && one[0].key == claims[j].key) return new Claim[](0);
            }
            claims[i] = one[0];
        }
    }
}
