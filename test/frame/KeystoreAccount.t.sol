// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {KeystoreAccount} from "../../src/KeystoreAccount.sol";
import {KeystoreAccountFactory} from "../../src/KeystoreAccountFactory.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";

import {IPortableAccountCore as Core} from "../../src/interfaces/IPortableAccountCore.sol";
import {ModeledFrameHelper} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

contract KeystoreAccountFrameTest is FrameSetup {
    function test_senderFrameClaimsAndRotation() public {
        Core.Signer[] memory list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, aliceBytes);
        LeanAccount store = LeanAccount(payable(factory.create(list, 0)));
        KeystoreAccountFactory accounts = new KeystoreAccountFactory();
        KeystoreAccount account = KeystoreAccount(payable(accounts.create(address(store), 0)));
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        vm.deal(address(account), 2 ether);
        bytes memory callData = _singleCall(recipient, 1 ether, "");
        _proveEcdsa(aliceKey, 0, _begin(address(store)));
        _verify(address(store), APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(address(account), 0, callData));
        emit log_named_uint("sender frame call gas", vm.lastCallGas().gasTotalUsed);
        assertEq(recipient.balance, 1 ether);

        _proveEcdsa(aliceKey, 0, _begin(address(store)));
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        _proveEcdsa(bobKey, 0, model.sigHash());
        _verify(address(store), APPROVE_EXECUTION_AND_PAYMENT);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(bob));
        assertTrue(_senderFrame(address(store), 0, abi.encodeCall(LeanAccountBase.setSigners, (list))));
        _proveEcdsa(aliceKey, 0, _begin(address(store)));
        _verifyReverts(
            address(store), APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, keccak256(abi.encode(bob)))
        );
        _proveEcdsa(bobKey, 0, _begin(address(store)));
        _verify(address(store), APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(address(account), 0, callData));
        assertEq(recipient.balance, 2 ether);
    }

    function test_wrongSenderAndMessageClaims() public {
        Core.Signer[] memory list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, aliceBytes);
        LeanAccount store = LeanAccount(payable(factory.create(list, 0)));
        KeystoreAccount account = KeystoreAccount(payable(new KeystoreAccountFactory().create(address(store), 0)));
        vm.etch(frameHelper, address(new ModeledFrameHelper(model)).code);
        LeanAccount stranger = LeanAccount(payable(factory.create(list, 1)));
        _proveEcdsa(aliceKey, 0, _begin(address(stranger)));
        _verify(address(stranger), APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(address(account), 0, _singleCall(recipient, 0, "")));
        bytes32 hash = keccak256("message");
        bytes32 nested = store.messageHash(account.messageHash(hash));
        _begin(bundler);
        bytes32 unnested = store.messageHash(hash);
        _proveEcdsa(aliceKey, unnested, unnested);
        assertEq(account.isValidSignature(hash, hex"01"), bytes4(0xffffffff));
        _proveEcdsa(aliceKey, nested, nested);
        assertEq(account.isValidSignature(hash, hex"01"), IERC1271.isValidSignature.selector);
    }
}
