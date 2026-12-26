// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IKeystore} from "../../src/interfaces/IKeystore.sol";
import {IPortableAccountFrames} from "../../src/interfaces/IPortableAccountFrames.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {DefaultAccount} from "../../src/libraries/DefaultAccount.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {FrameSetup} from "./FrameSetup.sol";

contract WalletProbe is LeanAccountBase {
    address public immutable caller = msg.sender;

    error Unauthorized(address caller);

    function inspect(bytes calldata payload) external payable returns (bytes[] memory result) {
        require(msg.sender == caller, Unauthorized(msg.sender));
        result = new bytes[](2);
        result[0] = abi.encode(address(this), msg.sender, msg.value);
        result[1] = payload;
    }
}

/// Model the EIP-8573 VERIFY lookup. Foundry has no frame mode or protocol APPROVE.
/// Echo selected calls to inspect their context and the exact calldata forwarded.
contract DefaultAccountProbe {
    IKeystore private immutable STORE;

    error InvalidAuthorization();

    constructor(IKeystore store) {
        STORE = store;
    }

    fallback(bytes calldata data) external payable returns (bytes memory) {
        if (msg.sig == 0xfc735e99) {
            require(msg.sender == DefaultAccount.FRAME_ENTRY_POINT, InvalidAuthorization());
            (bytes32 id, bytes12 config) = STORE.authenticateTransaction(address(this), data[4:]);
            require(id != 0 && config == 0, InvalidAuthorization());
            return "";
        }
        if (msg.sig == IERC165.supportsInterface.selector) return abi.encode(true);
        if (
            data.length == 0 || msg.sig == IERC1271.isValidSignature.selector
                || msg.sig == IPortableAccountFrames.setDelegate.selector
        ) {
            return abi.encode(address(this), msg.sender, msg.value, data);
        }
        revert();
    }
}

contract LeanAccountBaseTest is FrameSetup {
    WalletProbe wallet;
    bytes auth;

    function setUp() public override {
        super.setUp();
        vm.etch(DefaultAccount.DELEGATE, address(new DefaultAccountProbe(keystore)).code);
        wallet = new WalletProbe();
        // The raw auth starts with the selector of a real wallet method.
        address authenticator = address(bytes20(WalletProbe.inspect.selector));
        vm.etch(authenticator, address(frameEcdsa).code);
        auth = abi.encodePacked(authenticator, aliceBytes);
        vm.prank(address(wallet));
        keystore.addSigner(aliceKeyId, 0, authenticator);
    }

    function test_walletMethodsAndGettersRunDirectly() public {
        vm.expectCall(DefaultAccount.DELEGATE, bytes(""), 0);
        assertEq(wallet.caller(), address(this));
        bytes[] memory result = wallet.inspect{value: 1}(auth);
        assertEq(result.length, 2);
        assertEq(result[0], abi.encode(address(wallet), address(this), uint256(1)));
        assertEq(result[1], auth);
    }

    function test_walletRevertDoesNotRetryDefaultAccount() public {
        vm.expectCall(DefaultAccount.DELEGATE, bytes(""), 0);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(WalletProbe.Unauthorized.selector, alice));
        wallet.inspect(auth);
    }

    function test_verifyForwardsSelectorAndRawAuthEvenWhenAuthMatchesWalletMethod() public {
        assertEq(LeanAccountBase.verify.selector, bytes4(0xfc735e99));
        assertEq(bytes4(auth), WalletProbe.inspect.selector);
        bytes memory data = bytes.concat(LeanAccountBase.verify.selector, auth);
        _proveEcdsa(aliceKey, 0, _begin(address(wallet)));
        vm.expectCall(DefaultAccount.DELEGATE, data);
        vm.expectCall(address(keystore), abi.encodeCall(IKeystore.authenticateTransaction, (address(wallet), auth)));
        vm.prank(FRAME_ENTRY_POINT);
        (bool ok, bytes memory result) = address(wallet).staticcall(data);
        assertTrue(ok);
        assertEq(result.length, 0);
    }

    function test_verifyLeanSphincsRequiresSelectorBeforeAuth() public {
        LeanSphincsSigner.Key memory key = _key("extended wallet");
        bytes memory pk = _publicKey(key);
        bytes memory pqAuth = abi.encodePacked(framePq, pk);
        vm.prank(address(wallet));
        keystore.addSigner(keccak256(pk), 0, address(framePq));
        _proveLeanSphincs(key, 0, _begin(address(wallet)));

        vm.prank(FRAME_ENTRY_POINT);
        (bool ok,) = address(wallet).staticcall(pqAuth);
        assertFalse(ok);
        vm.prank(FRAME_ENTRY_POINT);
        (ok,) = address(wallet).staticcall(bytes.concat(LeanAccountBase.verify.selector, pqAuth));
        assertTrue(ok);
    }

    function test_verifyBubblesMissingProof() public {
        _begin(address(wallet));
        vm.prank(FRAME_ENTRY_POINT);
        (bool ok, bytes memory result) = address(wallet).staticcall(bytes.concat(LeanAccountBase.verify.selector, auth));
        assertFalse(ok);
        assertEq(result, abi.encodeWithSelector(DefaultAccountProbe.InvalidAuthorization.selector));
    }

    function test_verifyRequiresFrameContextEvenWithProof() public {
        _proveEcdsa(aliceKey, 0, _begin(address(wallet)));
        (bool ok, bytes memory result) = address(wallet).staticcall(bytes.concat(LeanAccountBase.verify.selector, auth));
        assertFalse(ok);
        assertEq(result, abi.encodeWithSelector(DefaultAccountProbe.InvalidAuthorization.selector));
    }

    function test_verifyRejectsAbiEncodedAuth() public {
        _proveEcdsa(aliceKey, 0, _begin(address(wallet)));
        vm.prank(FRAME_ENTRY_POINT);
        (bool ok,) = address(wallet).staticcall(abi.encodeWithSelector(LeanAccountBase.verify.selector, auth));
        assertFalse(ok);
    }

    function test_defaultReceivesOriginalAccountCallerValueAndCalldata() public {
        bytes memory data = abi.encodeCall(IERC1271.isValidSignature, (bytes32(uint256(1)), auth));
        (bool ok, bytes memory result) = address(wallet).staticcall(data);
        assertTrue(ok);
        assertEq(result, abi.encode(address(wallet), address(this), uint256(0), data));
        (ok, result) = address(wallet).call{value: 1}("");
        assertTrue(ok);
        assertEq(result, abi.encode(address(wallet), address(this), uint256(1), bytes("")));
    }

    function test_setDelegateSelfCallStillReachesDefaultAccount() public {
        bytes memory data = abi.encodeCall(IPortableAccountFrames.setDelegate, (DefaultAccount.DELEGATE));
        vm.prank(address(wallet));
        (bool ok, bytes memory result) = address(wallet).call(data);
        assertTrue(ok);
        assertEq(result, abi.encode(address(wallet), address(wallet), uint256(0), data));
    }

    function test_cannotDeployWalletWithoutThePrecompile() public {
        vm.etch(DefaultAccount.DELEGATE, "");
        vm.expectRevert(DefaultAccount.DefaultAccountUnavailable.selector);
        new WalletProbe();
    }
}
