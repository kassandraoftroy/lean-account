// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {LeanAccount} from "./LeanAccount.sol";
import {IPortableAccountCore as Core} from "./interfaces/IPortableAccountCore.sol";

/// @notice Creates portable accounts at the same address on chains with matching deployments.
/// @dev Every proxy starts on LeanAccount. The ordered signer list determines the salt.
///      Any one signer can choose any compatible destination without changing the address.
contract UniversalAccountFactory {
    LeanAccount public immutable initialImplementation;
    bytes32 private immutable PROXY_HASH;

    event AccountCreated(address indexed account);

    constructor(address frameHelper) {
        initialImplementation = new LeanAccount(new Core.Signer[](0), frameHelper);
        PROXY_HASH = keccak256(
            abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(initialImplementation), ""))
        );
    }

    function getAddress(Core.Signer[] calldata initial) external view returns (address) {
        return Create2.computeAddress(_salt(initial), PROXY_HASH);
    }

    /// @notice DEFAULT deploy frame. Write only the ERC-1967 implementation slot before fee approval.
    ///         The account checks the committed list against its own address when supplied.
    function deploy(bytes32 salt) public returns (address account) {
        account = address(new ERC1967Proxy{salt: salt}(address(initialImplementation), ""));
        emit AccountCreated(account);
    }

    /// @notice Eager deployment for a relayer. Never call into an existing wallet.
    function create(Core.Signer[] calldata initial) external returns (address account) {
        bytes32 salt = _salt(initial);
        account = Create2.computeAddress(salt, PROXY_HASH);
        if (account.code.length == 0) _create(initial, salt);
    }

    /// @notice Deploy and install in one call. An existing account can receive the same proofs directly.
    function createAndMigrate(
        Core.Signer[] calldata initial,
        address target,
        bytes calldata initData,
        uint256 deadline,
        bytes calldata signature
    ) external returns (address account) {
        bytes32 salt = _salt(initial);
        require(Create2.computeAddress(salt, PROXY_HASH).code.length == 0, Core.AlreadyInitialized());
        account = _create(initial, salt);
        LeanAccount(payable(account)).migrateSigned(target, initData, deadline, signature);
    }

    function _create(Core.Signer[] calldata initial, bytes32 salt) private returns (address account) {
        account = deploy(salt);
        LeanAccount(payable(account)).initializeProxy(initial);
    }

    function _salt(Core.Signer[] calldata initial) private view returns (bytes32) {
        require(initial.length != 0, Core.NoSigners());
        for (uint256 i; i < initial.length; ++i) {
            Core.Signer calldata signer = initial[i];
            require(signer.authenticator.code.length != 0, Core.NotAVerifier(signer.authenticator));
            require(signer.id != 0, Core.InvalidKey(signer.authenticator, signer.id));
            for (uint256 j; j < i; ++j) {
                require(
                    signer.authenticator != initial[j].authenticator || signer.id != initial[j].id,
                    Core.DuplicateSigner(signer.authenticator, signer.id)
                );
            }
        }
        return keccak256(abi.encode(initial));
    }
}
