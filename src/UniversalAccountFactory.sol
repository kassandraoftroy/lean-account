// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {LeanAccount} from "./LeanAccount.sol";
import {IPortableAccountCore as Core} from "./interfaces/IPortableAccountCore.sol";
import {IUniversalAccountFactory} from "./interfaces/IUniversalAccountFactory.sol";
import {IVerifier} from "./interfaces/IVerifier.sol";

/// @notice Creates portable accounts at the same address on chains with matching deployments.
/// @dev Every proxy starts on LeanAccount. The ordered signers and wallet-selected index determine the salt.
///      The signers can choose any compatible destination without changing the address.
contract UniversalAccountFactory is IUniversalAccountFactory {
    LeanAccount public immutable initialImplementation;
    bytes32 private immutable PROXY_HASH;

    event AccountCreated(address indexed account);

    constructor(address frameHelper) {
        initialImplementation = new LeanAccount(new Core.Signer[](0), frameHelper);
        PROXY_HASH = keccak256(
            abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(initialImplementation), ""))
        );
    }

    function getAddress(Core.Signer[] calldata initial, uint256 deploymentNonce) external view returns (address) {
        bytes32 salt = _salt(initial, deploymentNonce);
        _checkOptionalKeys(initial);
        return Create2.computeAddress(salt, PROXY_HASH);
    }

    /// @notice DEFAULT deploy frame. Write only the ERC-1967 implementation slot before fee approval.
    ///         The account checks the committed list and index against its own address when supplied.
    function deploy(bytes32 salt) public returns (address account) {
        account = address(new ERC1967Proxy{salt: salt}(address(initialImplementation), ""));
        emit AccountCreated(account);
    }

    /// @notice Eager deployment for a relayer. Never call into an existing wallet.
    function create(Core.Signer[] calldata initial, uint256 deploymentNonce) external returns (address account) {
        bytes32 salt = _salt(initial, deploymentNonce);
        account = Create2.computeAddress(salt, PROXY_HASH);
        if (account.code.length == 0) _create(initial, deploymentNonce, salt);
    }

    /// @inheritdoc IUniversalAccountFactory
    function createAndMigrateWithSig(
        Core.Signer[] calldata initial,
        uint256 deploymentNonce,
        address target,
        bytes calldata initData,
        uint256 deadline,
        bytes calldata signatures
    ) external returns (address account) {
        account = _createFresh(initial, deploymentNonce);
        LeanAccount(payable(account)).migrateSigned(target, initData, deadline, signatures);
    }

    /// @inheritdoc IUniversalAccountFactory
    function createAndMigrateWithClaim(
        Core.Signer[] calldata initial,
        uint256 deploymentNonce,
        address target,
        bytes calldata initData,
        uint256 deadline
    ) external returns (address account) {
        account = _createFresh(initial, deploymentNonce);
        LeanAccount(payable(account)).migrateWithClaim(target, initData, deadline);
    }

    function _createFresh(Core.Signer[] calldata initial, uint256 deploymentNonce) private returns (address) {
        bytes32 salt = _salt(initial, deploymentNonce);
        require(Create2.computeAddress(salt, PROXY_HASH).code.length == 0, Core.AlreadyInitialized());
        return _create(initial, deploymentNonce, salt);
    }

    function _create(Core.Signer[] calldata initial, uint256 deploymentNonce, bytes32 salt)
        private
        returns (address account)
    {
        account = deploy(salt);
        LeanAccount(payable(account)).initializeProxy(initial, deploymentNonce);
    }

    /// @dev `isKey` is an optional extension. Reject only a successful, 32-byte zero response. Forward the
    ///      caller-supplied gas so a fork repricing does not silently disable the probe. Missing methods, reverts
    ///      and malformed responses are ignored so plain ERC-7913 verifiers remain supported.
    function _checkOptionalKeys(Core.Signer[] calldata initial) private view {
        for (uint256 i; i < initial.length; ++i) {
            Core.Signer calldata signer = initial[i];
            (bool ok, bytes memory answer) =
                address(signer.verifier).staticcall(abi.encodeCall(IVerifier.isKey, (signer.key)));
            if (!ok || answer.length != 32) continue;
            uint256 value;
            assembly ("memory-safe") {
                value := mload(add(answer, 0x20))
            }
            require(value != 0, Core.InvalidKey(signer.verifier, signer.key));
        }
    }

    function _salt(Core.Signer[] calldata initial, uint256 deploymentNonce) private view returns (bytes32) {
        require(initial.length != 0, Core.NoSigners());
        for (uint256 i; i < initial.length; ++i) {
            Core.Signer calldata signer = initial[i];
            require(address(signer.verifier).code.length != 0, Core.NotAVerifier(signer.verifier));
            require(signer.key.length != 0, Core.InvalidKey(signer.verifier, signer.key));
            bytes32 keyHash = keccak256(signer.key);
            for (uint256 j; j < i; ++j) {
                require(
                    address(signer.verifier) != address(initial[j].verifier) || keyHash != keccak256(initial[j].key),
                    Core.DuplicateSigner(signer.verifier, signer.key)
                );
            }
        }
        return keccak256(abi.encode(initial, deploymentNonce));
    }
}
