// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {KeystoreAccount} from "./KeystoreAccount.sol";

contract KeystoreAccountFactory {
    KeystoreAccount public immutable implementation;

    event AccountCreated(address indexed account, address indexed keystore, uint256 index);

    constructor() {
        implementation = new KeystoreAccount();
    }

    function getAddress(address keystore, uint256 index) public view returns (address) {
        return Create2.computeAddress(_salt(keystore, index), keccak256(_initCode(keystore)));
    }

    function create(address keystore, uint256 index) external returns (address account) {
        require(keystore != address(0), KeystoreAccount.InvalidKeystore());
        account = getAddress(keystore, index);
        if (account.code.length == 0) {
            account = address(
                new ERC1967Proxy{salt: _salt(keystore, index)}(
                    address(implementation), abi.encodeCall(KeystoreAccount.initialize, (keystore))
                )
            );
            emit AccountCreated(account, keystore, index);
        }
    }

    function _salt(address keystore, uint256 index) private pure returns (bytes32) {
        return keccak256(abi.encode(keystore, index));
    }

    function _initCode(address keystore) private view returns (bytes memory) {
        return abi.encodePacked(
            type(ERC1967Proxy).creationCode,
            abi.encode(address(implementation), abi.encodeCall(KeystoreAccount.initialize, (keystore)))
        );
    }
}
