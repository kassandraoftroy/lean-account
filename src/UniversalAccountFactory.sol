// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Bootloader} from "./Bootloader.sol";
import {LeanAccount} from "./LeanAccount.sol";
import {IPortableAccountCore as Core} from "./interfaces/IPortableAccountCore.sol";
import {IUniversalAccountFactory} from "./interfaces/IUniversalAccountFactory.sol";
import {FrameCode} from "./libraries/FrameCode.sol";

/// @notice One address, activated by a signed UserOperation or a native Frame transaction.
/// @dev No public raw CREATE2 path. The same factory can be deployed before the 4337 implementation exists.
contract UniversalAccountFactory is IUniversalAccountFactory {
    address public immutable implementation;
    address public immutable frameHelper;

    error NotSenderCreator();
    error NotFrameEntryPoint();
    error InvalidHelper();
    error WrongDelegation();
    error UnexpectedAccountCode();

    event AccountCreated(address indexed account);

    constructor(LeanAccount implementation_, address helper) {
        // The predicted implementation may have no code on a native-only chain.
        require(address(implementation_) != address(0), Core.InvalidImplementation(address(0)));
        require(helper.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME), InvalidHelper());
        implementation = address(implementation_);
        frameHelper = helper;
    }

    function getAddress(Core.Signer calldata initial, uint256 deploymentNonce) public view returns (address) {
        require(address(initial.verifier).code.length != 0, Core.NotAVerifier(initial.verifier));
        require(initial.key.length != 0, Core.InvalidKey(initial.verifier, initial.key));
        bytes32 hash = keccak256(abi.encodePacked(type(Bootloader).creationCode, abi.encode(initial)));
        return Create2.computeAddress(bytes32(deploymentNonce), hash);
    }

    /// @dev HYPOTHETICAL. EIP-8141 does not define this predicate. This build supports
    ///      non-Frames transactions only. The test harness supplies the assumed context.
    function isFrameTransaction() public view virtual returns (bool) {
        return false;
    }

    /// @dev EIPs#12993 leaves this address unassigned. Only the test model supplies it.
    function nativeDelegate() public view virtual returns (address) {
        return address(0);
    }

    /// @dev A signed deployment frame or a UserOperation selects the same initial LeanAccount.
    function createProxy(Core.Signer calldata initial, uint256 deploymentNonce) external returns (address account) {
        if (isFrameTransaction()) {
            require(msg.sender == address(0xaa), NotFrameEntryPoint());
            account = _deploy(initial, deploymentNonce);
        } else {
            // EntryPoint validates the signature over initCode and the first action after creation.
            require(msg.sender == LeanAccount(payable(implementation)).senderCreator(), NotSenderCreator());
            account = getAddress(initial, deploymentNonce);
            if (account.code.length == 0) account = _deploy(initial, deploymentNonce);
        }
        require(account.codehash == keccak256(type(ERC1967Proxy).runtimeCode), UnexpectedAccountCode());
    }

    function createNative(Core.Signer calldata initial, uint256 deploymentNonce) external returns (address account) {
        require(msg.sender == address(0xaa) && isFrameTransaction(), NotFrameEntryPoint());
        account = _deploy(initial, deploymentNonce);
        // EIP-7851 deposits the indicator at creation, before CREATE2 returns.
        require(
            _depositedCodeHash(account) == keccak256(abi.encodePacked(hex"ef0101", nativeDelegate())), WrongDelegation()
        );
    }

    function _depositedCodeHash(address account) internal view virtual returns (bytes32) {
        return account.codehash;
    }

    function _deploy(Core.Signer calldata initial, uint256 deploymentNonce) private returns (address account) {
        account = address(new Bootloader{salt: bytes32(deploymentNonce)}(initial));
        emit AccountCreated(account);
    }
}
