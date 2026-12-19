// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IPortableAccountCore as Core} from "./interfaces/IPortableAccountCore.sol";
import {IUniversalAccountFactory} from "./interfaces/IUniversalAccountFactory.sol";
import {LeanAccountWith4337} from "./LeanAccountWith4337.sol";
import {FrameClaims, Claim} from "./libraries/FrameClaims.sol";
import {AccountKey} from "./libraries/AccountKey.sol";

// Provisional address from ethereum/EIPs#12975.
address constant DEFAULT_ACCOUNT = address(0x8141);

/// @notice Creation code only. Neither route leaves a bootloader installed at the address.
contract Bootloader {
    error WrongFrameSender();
    error UnknownFrameDeployment();
    error MissingNativeClaim();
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
                _installNative(helper, claim);
                // EIP-7851 deposits the pending delegation only for empty initcode output.
                assembly ("memory-safe") {
                    return(0, 0)
                }
            }
            require(selector == IUniversalAccountFactory.createProxyWithFrame.selector, UnknownFrameDeployment());
        }

        address implementation = factory.implementation4337();
        ERC1967Utils.upgradeToAndCall(implementation, abi.encodeCall(LeanAccountWith4337.initialize4337, (initial)));
        bytes memory proxy = type(ERC1967Proxy).runtimeCode;
        assembly ("memory-safe") {
            return(add(proxy, 32), mload(proxy))
        }
    }

    function _authorizeFrame(address helper, Core.Signer memory initial) private view returns (Claim memory claim) {
        bytes32 sender = _read(helper, abi.encodePacked(uint8(1), uint256(0x02)));
        require(sender == bytes32(uint256(uint160(address(this)))), WrongFrameSender());
        claim = FrameClaims.resolve(initial.verifier, initial.key);
        require(_read(helper, FrameClaims.query(claim, bytes32(0))) == bytes32(uint256(1)), MissingNativeClaim());
    }

    function _installNative(address helper, Claim memory claim) private {
        AccountKey.store(claim);
        // Delegatecall keeps the storage/address context of this creation.
        (bool ok, bytes memory result) =
            helper.delegatecall(abi.encodePacked(uint8(5), uint256(uint160(DEFAULT_ACCOUNT))));
        require(ok && result.length == 0, FrameInstructionFailed());
    }

    function _read(address helper, bytes memory input) private view returns (bytes32) {
        (bool ok, bytes memory result) = helper.staticcall(input);
        require(ok && result.length == 32, FrameInstructionFailed());
        return abi.decode(result, (bytes32));
    }
}
