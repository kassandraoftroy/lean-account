// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {IKeyId} from "../interfaces/IKeyId.sol";
import {IVerifier} from "../interfaces/IVerifier.sol";
import {FrameCode} from "../libraries/FrameCode.sol";

/// @dev Shared by the two single-key authenticators. Composite authenticators can
///      instead combine the results of several authenticate calls.
abstract contract FrameAuthenticator is IAuthenticator, IKeyId, IVerifier {
    address public immutable frameHelper;
    uint256 private immutable KEY_LENGTH;

    constructor(address helper, uint256 keyLength) {
        KEY_LENGTH = keyLength;
        require(helper.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME));
        frameHelper = helper;
    }

    function keyId(bytes calldata key) public pure virtual returns (bytes32);
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) public view virtual returns (bytes4);

    /// @dev Key alone for a proof frame, or key || signature for an inline proof.
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32) {
        // HASCLAIM reserves the zero message for the transaction hash.
        if (hash == 0 || data.length < KEY_LENGTH) return 0;
        if (data.length == KEY_LENGTH) return _authenticate(hash, data);
        bytes calldata key = data[:KEY_LENGTH];
        return verify(key, hash, data[KEY_LENGTH:]) == this.verify.selector ? keyId(key) : bytes32(0);
    }

    function authenticateTransaction(bytes calldata data) external view returns (bytes32) {
        return _authenticate(0, data);
    }

    function _authenticate(bytes32 hash, bytes calldata key) internal view virtual returns (bytes32);

    function _hasClaim(address verifier, bytes memory claim) internal view returns (bool) {
        (bool ok, bytes memory result) =
            frameHelper.staticcall(abi.encodePacked(uint8(3), uint256(uint160(verifier)), claim));
        return ok && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }
}
