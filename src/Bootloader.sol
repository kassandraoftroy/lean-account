// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IPortableAccountCore as Core} from "./interfaces/IPortableAccountCore.sol";
import {IUniversalAccountFactory} from "./interfaces/IUniversalAccountFactory.sol";
import {LeanAccount} from "./LeanAccount.sol";
import {FrameClaims, Claim} from "./libraries/FrameClaims.sol";
import {AccountKey} from "./libraries/AccountKey.sol";

/// @notice Creation code only. Neither route leaves a bootloader installed at the address.
contract Bootloader {
    error WrongFrameSender();
    error UnknownFrameDeployment();
    error MissingNativeClaim();
    error NativeUnavailable();
    error FrameInstructionFailed();

    constructor(Core.Signer memory initial) {
        IUniversalAccountFactory factory = IUniversalAccountFactory(msg.sender);
        if (factory.isFrameTransaction()) {
            address helper = factory.frameHelper();
            Claim memory claim = _authorizeFrame(helper, initial);
            // FRAMEDATALOAD reads the original signed deployment call even inside CREATE2.
            bytes32 index = _read(helper, abi.encodePacked(uint8(1), uint256(0x0a)));
            bytes4 selector = bytes4(_read(helper, abi.encodePacked(uint8(6), uint256(0), index)));
            if (selector == IUniversalAccountFactory.createNative.selector) {
                _installNative(factory.nativeDelegate(), helper, initial, claim);
                // EIP-7851 deposits the pending delegation only for empty initcode output.
                assembly ("memory-safe") {
                    return(0, 0)
                }
            }
            require(selector == IUniversalAccountFactory.createProxy.selector, UnknownFrameDeployment());
        }

        address implementation = factory.implementation();
        ERC1967Utils.upgradeToAndCall(implementation, abi.encodeCall(LeanAccount.initialize4337, (initial)));
        bytes memory proxy = type(ERC1967Proxy).runtimeCode;
        assembly ("memory-safe") {
            return(add(proxy, 32), mload(proxy))
        }
    }

    function _authorizeFrame(address helper, Core.Signer memory initial) private view returns (Claim memory claim) {
        bytes32 sender = _read(helper, abi.encodePacked(uint8(1), uint256(0x02)));
        require(sender == bytes32(uint256(uint160(address(this)))), WrongFrameSender());
        claim = FrameClaims.resolve(initial);
        require(_read(helper, FrameClaims.query(claim, bytes32(0))) == bytes32(uint256(1)), MissingNativeClaim());
    }

    function _installNative(address delegate, address helper, Core.Signer memory initial, Claim memory claim) private {
        require(delegate != address(0), NativeUnavailable());
        // Option 2 reads only the external row. Its VERIFY frame supplies the public key data.
        AccountKey.register(address(initial.verifier), claim, true);
        // Delegatecall keeps the storage/address context of this creation.
        (bool ok, bytes memory result) = helper.delegatecall(abi.encodePacked(uint8(5), uint256(uint160(delegate))));
        require(ok && result.length == 0, FrameInstructionFailed());
    }

    function _read(address helper, bytes memory input) private view returns (bytes32) {
        (bool ok, bytes memory result) = helper.staticcall(input);
        require(ok && result.length == 32, FrameInstructionFailed());
        return abi.decode(result, (bytes32));
    }
}
