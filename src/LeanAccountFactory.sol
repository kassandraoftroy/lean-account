// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {IPortableAccount} from "./interfaces/IPortableAccount.sol";
import {LeanAccount} from "./LeanAccount.sol";

/// @notice Both transports create the same initialized proxy. Neither selects its implementation.
contract LeanAccountFactory {
    LeanAccount public immutable implementation;
    address private immutable SENDER_CREATOR;
    address private immutable FRAME_HELPER;

    event AccountCreated(address indexed account);
    error NotSenderCreator();
    error NotFrameEntryPoint();
    error WrongFrameSender();

    constructor(LeanAccount implementation_) {
        implementation = implementation_;
        SENDER_CREATOR = implementation_.senderCreator();
        FRAME_HELPER = implementation_.frameHelper();
    }

    /// @notice Check the initial key before returning a counterfactual funding address.
    function getAddress(IPortableAccount.Signer calldata initial, uint256 index) external view returns (address) {
        implementation.checkSigner(initial);
        return Create2.computeAddress(bytes32(index), keccak256(_initCode(initial)));
    }

    /// @notice ERC-4337 initCode after the factory address. EntryPoint validates the new account.
    function createAccount(IPortableAccount.Signer calldata initial, uint256 index) external returns (LeanAccount) {
        require(msg.sender == SENDER_CREATOR, NotSenderCreator());
        return _create(initial, index);
    }

    /// @notice DEFAULT frame before the predicted sender's VERIFY frame.
    function createFrameAccount(IPortableAccount.Signer calldata initial, uint256 index)
        external
        returns (LeanAccount account)
    {
        require(msg.sender == address(0xaa), NotFrameEntryPoint());
        // FrameHelper instruction 1, TXPARAM_SENDER (0x02).
        (bool ok, bytes memory result) = FRAME_HELPER.staticcall(abi.encodePacked(uint8(1), uint256(2)));
        require(ok && result.length == 32, WrongFrameSender());
        account = _create(initial, index);
        require(abi.decode(result, (address)) == address(account), WrongFrameSender());
    }

    function _create(IPortableAccount.Signer calldata initial, uint256 index) private returns (LeanAccount) {
        bytes memory code = _initCode(initial);
        address predicted = Create2.computeAddress(bytes32(index), keccak256(code));
        if (predicted.code.length == 0) {
            address account = Create2.deploy(0, bytes32(index), code);
            emit AccountCreated(account);
        }
        return LeanAccount(payable(predicted));
    }

    function _initCode(IPortableAccount.Signer calldata initial) private view returns (bytes memory) {
        bytes memory init = abi.encodeCall(LeanAccount.initialize4337, (initial));
        return abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(implementation), init));
    }
}
