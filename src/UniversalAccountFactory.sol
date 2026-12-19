// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Bootloader} from "./Bootloader.sol";
import {LeanAccountWith4337} from "./LeanAccountWith4337.sol";
import {IPortableAccountCore as Core} from "./interfaces/IPortableAccountCore.sol";
import {IUniversalAccountFactory} from "./interfaces/IUniversalAccountFactory.sol";
import {FrameCode} from "./libraries/FrameCode.sol";

/// @notice One address, activated by a signed UserOperation or a native Frame transaction.
/// @dev No public raw CREATE2 path. The same factory can be deployed before the 4337 implementation exists.
contract UniversalAccountFactory is IUniversalAccountFactory {
    address public immutable implementation4337;
    address public immutable frameHelper;

    error Nested4337Deployment();
    error NotSenderCreator();
    error NotFrameEntryPoint();
    error InvalidHelper();
    error WrongDelegation();
    error UnexpectedAccountCode();

    event AccountCreated(address indexed account);

    constructor(LeanAccountWith4337 implementation_, address helper) {
        // The predicted implementation may have no code on a native-only chain.
        require(address(implementation_) != address(0), Core.InvalidImplementation(address(0)));
        require(helper.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME), InvalidHelper());
        implementation4337 = address(implementation_);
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

    /// @dev The native target is unassigned in forshtat/EIPs#11. Only the test model supplies it.
    function nativeDelegate() public view virtual returns (address) {
        return address(0);
    }

    /// @dev Only SenderCreator can use this path. EntryPoint then validates the signature covering
    ///      initCode and the first action. Failed validation rolls back creation.
    function create4337(Core.Signer calldata initial, uint256 deploymentNonce) external returns (address account) {
        require(!isFrameTransaction(), Nested4337Deployment());
        require(msg.sender == LeanAccountWith4337(payable(implementation4337)).senderCreator(), NotSenderCreator());
        account = getAddress(initial, deploymentNonce);
        if (account.code.length == 0) return _deploy(initial, deploymentNonce);
        require(account.codehash == keccak256(type(ERC1967Proxy).runtimeCode), UnexpectedAccountCode());
    }

    /// @dev Both Frame routes use identical initcode. The constructor reads the signed selector.
    function createProxyWithFrame(Core.Signer calldata initial, uint256 deploymentNonce)
        external
        returns (address account)
    {
        account = _deployFromFrame(initial, deploymentNonce);
        require(account.codehash == keccak256(type(ERC1967Proxy).runtimeCode), UnexpectedAccountCode());
    }

    function createNative(Core.Signer calldata initial, uint256 deploymentNonce) external returns (address account) {
        account = _deployFromFrame(initial, deploymentNonce);
        // EIP-7851 deposits the indicator at creation, before CREATE2 returns.
        require(
            _depositedCodeHash(account) == keccak256(abi.encodePacked(hex"ef0101", nativeDelegate())), WrongDelegation()
        );
    }

    function _deployFromFrame(Core.Signer calldata initial, uint256 deploymentNonce) private returns (address) {
        require(msg.sender == address(0xaa) && isFrameTransaction(), NotFrameEntryPoint());
        return _deploy(initial, deploymentNonce);
    }

    function _depositedCodeHash(address account) internal view virtual returns (bytes32) {
        return account.codehash;
    }

    function _deploy(Core.Signer calldata initial, uint256 deploymentNonce) private returns (address account) {
        account = address(new Bootloader{salt: bytes32(deploymentNonce)}(initial));
        emit AccountCreated(account);
    }
}
