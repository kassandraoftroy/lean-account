// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {IKeystore} from "../../src/interfaces/IKeystore.sol";
import {LeanAccountBase} from "../../src/LeanAccountBase.sol";
import {DefaultAccount} from "../../src/libraries/DefaultAccount.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// Test only. The extension has a normal Solidity ABI, including a function the router omits.
contract ExtensionProbe {
    address private immutable CALLER = msg.sender;

    error Unauthorized(address caller);

    function inspect(bytes calldata payload) external payable returns (bytes[] memory result) {
        require(msg.sender == CALLER, Unauthorized(msg.sender));
        result = new bytes[](2);
        result[0] = abi.encode(address(this), msg.sender, msg.value);
        result[1] = payload;
    }

    function unregistered() external pure {
        revert();
    }
}

contract DispatchHarness is LeanAccountBase {
    address private immutable EXTENSION;

    constructor(address extension) {
        EXTENSION = extension;
    }

    function _extensionFor(bytes4 selector) internal view override returns (address) {
        return selector == ExtensionProbe.inspect.selector ? EXTENSION : address(0);
    }
}

/// Model the precompile's Keystore lookup for VERIFY. Foundry has no protocol APPROVE.
contract DefaultAccountProbe {
    IKeystore private immutable STORE;

    error InvalidAuthorization();

    constructor(IKeystore store) {
        STORE = store;
    }

    fallback(bytes calldata data) external payable returns (bytes memory) {
        if (msg.sender == DefaultAccount.FRAME_ENTRY_POINT) {
            (bytes32 id, bytes12 config) = STORE.authenticateTransaction(address(this), data);
            require(id != 0 && config == 0, InvalidAuthorization());
            return "";
        }
        if (msg.sig == IERC165.supportsInterface.selector) return abi.encode(true);
        return abi.encode(address(this), msg.sender, msg.value, data);
    }
}

contract LeanAccountBaseTest is FrameSetup {
    address wallet;
    address extension;
    bytes auth;

    function setUp() public override {
        super.setUp();
        vm.etch(DefaultAccount.DELEGATE, address(new DefaultAccountProbe(keystore)).code);
        extension = address(new ExtensionProbe());
        wallet = address(new DispatchHarness(extension));
        // Put the ECDSA authenticator at an address whose prefix matches the registered selector.
        address authenticator = address(bytes20(ExtensionProbe.inspect.selector));
        vm.etch(authenticator, address(frameEcdsa).code);
        auth = abi.encodePacked(authenticator, aliceBytes);
        vm.prank(wallet);
        keystore.addSigner(aliceKeyId, 0, authenticator);
    }

    function test_registeredSelectorForwardsTypedCallAndDynamicResult() public {
        vm.expectCall(DefaultAccount.DELEGATE, bytes(""), 0);
        bytes[] memory result = ExtensionProbe(wallet).inspect{value: 1}(auth);
        assertEq(result.length, 2);
        assertEq(result[0], abi.encode(wallet, address(this), uint256(1)));
        assertEq(result[1], auth);
    }

    function test_extensionRevertDoesNotRetryDefaultAccount() public {
        vm.expectCall(DefaultAccount.DELEGATE, bytes(""), 0);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(ExtensionProbe.Unauthorized.selector, alice));
        ExtensionProbe(wallet).inspect(auth);
    }

    function test_missingExtensionCodeReverts() public {
        vm.etch(extension, "");
        vm.expectRevert(abi.encodeWithSelector(Address.AddressEmptyCode.selector, extension));
        ExtensionProbe(wallet).inspect(auth);
    }

    function test_unregisteredExtensionFunctionGoesToDefaultAccount() public {
        bytes memory data = abi.encodeCall(ExtensionProbe.unregistered, ());
        vm.expectCall(extension, bytes(""), 0);
        (bool ok, bytes memory result) = wallet.staticcall(data);
        assertTrue(ok);
        assertEq(result, abi.encode(wallet, address(this), uint256(0), data));
    }

    function test_verifyTakesPriorityOverAnIdenticalExtensionSelector() public {
        assertEq(bytes4(auth), ExtensionProbe.inspect.selector);
        vm.expectCall(extension, bytes(""), 0);
        _proveEcdsa(aliceKey, 0, _begin(wallet));
        vm.prank(FRAME_ENTRY_POINT);
        (bool ok, bytes memory result) = wallet.staticcall(auth);
        assertTrue(ok);
        assertEq(result.length, 0);

        _begin(wallet);
        vm.prank(FRAME_ENTRY_POINT);
        (ok, result) = wallet.staticcall(auth);
        assertFalse(ok);
        assertEq(result, abi.encodeWithSelector(DefaultAccountProbe.InvalidAuthorization.selector));
    }

    function test_defaultReceivesOriginalAccountCallerValueAndCalldata() public {
        bytes memory data = abi.encodeCall(IERC1271.isValidSignature, (bytes32(uint256(1)), auth));
        (bool ok, bytes memory result) = wallet.staticcall(data);
        assertTrue(ok);
        assertEq(result, abi.encode(wallet, address(this), uint256(0), data));
        (ok, result) = wallet.call{value: 1}("");
        assertTrue(ok);
        assertEq(result, abi.encode(wallet, address(this), uint256(1), bytes("")));
    }

    function test_cannotDeployExtensionWithoutThePrecompile() public {
        vm.etch(DefaultAccount.DELEGATE, "");
        vm.expectRevert(DefaultAccount.DefaultAccountUnavailable.selector);
        new DispatchHarness(extension);
    }
}
