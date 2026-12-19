// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IPortableAccountCore as Core} from "./interfaces/IPortableAccountCore.sol";
import {IUniversalAccountFactory} from "./interfaces/IUniversalAccountFactory.sol";
import {LeanAccountWith4337} from "./LeanAccountWith4337.sol";
import {FrameClaims, Claim} from "./libraries/FrameClaims.sol";

// Provisional constants from ethereum/EIPs#12975.
address constant DEFAULT_ACCOUNT = address(0x8141);
bytes32 constant KEY_SLOT = 0x4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500;

/// @notice Creation code only. Neither route leaves a bootloader installed at the address.
contract Bootloader {
    error SingleNativeKeyRequired();
    error WrongFrameSender();
    error MissingNativeClaim();
    error FrameInstructionFailed();

    constructor(Core.Signer[] memory initial) {
        (address implementation, address helper) = IUniversalAccountFactory(msg.sender).bootContext();
        if (implementation != address(0)) {
            ERC1967Utils.upgradeToAndCall(implementation, abi.encodeCall(LeanAccountWith4337.initialize4337, (initial)));
            bytes memory proxy = type(ERC1967Proxy).runtimeCode;
            assembly ("memory-safe") {
                return(add(proxy, 32), mload(proxy))
            }
        }

        // The native account checks one key. Never reduce an all-of list to its first member.
        require(initial.length == 1, SingleNativeKeyRequired());
        bytes32 sender = _read(helper, abi.encodePacked(uint8(1), uint256(0x02)));
        require(sender == bytes32(uint256(uint160(address(this)))), WrongFrameSender());
        Claim memory claim = FrameClaims.resolve(initial[0].verifier, initial[0].key);
        require(_read(helper, FrameClaims.query(claim, bytes32(0))) == bytes32(uint256(1)), MissingNativeClaim());
        _storeKey(claim);

        // Delegatecall keeps the storage/address context of this creation. 7851 requires
        // empty return data from initcode to deposit the pending delegation indicator.
        (bool ok, bytes memory result) =
            helper.delegatecall(abi.encodePacked(uint8(5), uint256(uint160(DEFAULT_ACCOUNT))));
        require(ok && result.length == 0, FrameInstructionFailed());
        assembly ("memory-safe") {
            return(0, 0)
        }
    }

    function _read(address helper, bytes memory input) private view returns (bytes32) {
        (bool ok, bytes memory result) = helper.staticcall(input);
        require(ok && result.length == 32, FrameInstructionFailed());
        return abi.decode(result, (bytes32));
    }

    function _storeKey(Claim memory claim) private {
        // verifier || key length || key, right-padded to two or three storage words.
        // forge-lint: disable-next-line(unsafe-typecast): resolve bounds keys to 32..64 bytes.
        bytes memory row = abi.encodePacked(claim.verifier, uint8(claim.key.length), claim.key, bytes32(0));
        assembly ("memory-safe") {
            sstore(KEY_SLOT, mload(add(row, 32)))
            sstore(add(KEY_SLOT, 1), mload(add(row, 64)))
            if gt(mload(row), 96) { sstore(add(KEY_SLOT, 2), mload(add(row, 96))) }
        }
    }
}
