// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {SignerValidation} from "./libraries/SignerValidation.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Bootloader, DEFAULT_ACCOUNT} from "./Bootloader.sol";
import {LeanAccountWith4337} from "./LeanAccountWith4337.sol";
import {IPortableAccountCore as Core} from "./interfaces/IPortableAccountCore.sol";
import {IUniversalAccountFactory} from "./interfaces/IUniversalAccountFactory.sol";
import {FrameCode} from "./libraries/FrameCode.sol";

/// @notice The owner authorizes the route with the deployment UserOperation or the Frame transaction.
/// @dev No public raw CREATE2 path. The same factory can be deployed before the 4337 implementation exists.
contract UniversalAccountFactory is IUniversalAccountFactory {
    LeanAccountWith4337 public immutable implementation4337;
    address public immutable frameHelper;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant DEPLOY_TYPEHASH =
        keccak256("Deploy4337(address account,address implementation,uint256 deadline)");

    // EIP-1153 passes one bit to the constructor without changing the address. It is scoped
    // to the predicted sender and cleared before the next UserOperation in the bundle.
    address private transient creating4337;

    error InvalidAuthorization();
    error NotSenderCreator();
    error NotFrameEntryPoint();
    error InvalidHelper();
    error WrongDelegation();
    error UnexpectedAccountCode();

    event AccountCreated(address indexed account);

    constructor(LeanAccountWith4337 implementation_, address helper) {
        require(helper.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME), InvalidHelper());
        implementation4337 = implementation_;
        frameHelper = helper;
    }

    function getAddress(Core.Signer[] calldata initial, uint256 deploymentNonce) public view returns (address) {
        require(initial.length != 0, Core.NoSigners());
        for (uint256 i; i < initial.length; ++i) {
            Core.Signer calldata signer = initial[i];
            require(address(signer.verifier).code.length != 0, Core.NotAVerifier(signer.verifier));
            require(signer.key.length != 0, Core.InvalidKey(signer.verifier, signer.key));
            for (uint256 j; j < i; ++j) {
                require(
                    address(signer.verifier) != address(initial[j].verifier)
                        || keccak256(signer.key) != keccak256(initial[j].key),
                    Core.DuplicateSigner(signer.verifier, signer.key)
                );
            }
        }
        bytes32 hash = keccak256(abi.encodePacked(type(Bootloader).creationCode, abi.encode(initial)));
        return Create2.computeAddress(bytes32(deploymentNonce), hash);
    }

    function bootContext() external view returns (address, address) {
        return (msg.sender == creating4337 ? address(implementation4337) : address(0), frameHelper);
    }

    function create4337(Core.Signer[] calldata initial, uint256 deploymentNonce) external returns (address account) {
        require(msg.sender == implementation4337.senderCreator(), NotSenderCreator());
        account = getAddress(initial, deploymentNonce);
        if (_isDeployedProxy(account)) return account;

        _createProxy(initial, deploymentNonce, account);
    }

    /// @dev The predicted address already commits to the initial signer list and index.
    function deploymentHash(address account, uint256 deadline) public view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                DOMAIN_TYPEHASH, keccak256("UniversalAccountFactory"), keccak256("1"), block.chainid, address(this)
            )
        );
        return MessageHashUtils.toTypedDataHash(
            domain, keccak256(abi.encode(DEPLOY_TYPEHASH, account, implementation4337, deadline))
        );
    }

    function createWithSig(
        Core.Signer[] calldata initial,
        uint256 deploymentNonce,
        uint256 deadline,
        bytes calldata signatures
    ) external returns (address account) {
        account = getAddress(initial, deploymentNonce);
        if (_isDeployedProxy(account)) return account;
        require(
            block.timestamp <= deadline
                && SignerValidation.validate(initial, signatures, deploymentHash(account, deadline)) == 0,
            InvalidAuthorization()
        );
        _createProxy(initial, deploymentNonce, account);
    }

    function _isDeployedProxy(address account) private view returns (bool) {
        if (account.code.length == 0) return false;
        require(account.codehash == keccak256(type(ERC1967Proxy).runtimeCode), UnexpectedAccountCode());
        return true;
    }

    function _createProxy(Core.Signer[] calldata initial, uint256 deploymentNonce, address account) private {
        creating4337 = account;
        address deployed = _deploy(initial, deploymentNonce);
        delete creating4337;
        assert(deployed == account);
    }

    function createNative(Core.Signer[] calldata initial, uint256 deploymentNonce) external returns (address account) {
        require(msg.sender == address(0xaa), NotFrameEntryPoint());
        account = _deploy(initial, deploymentNonce);
        // EIP-7851 deposits the indicator at creation, before CREATE2 returns.
        require(
            _depositedCodeHash(account) == keccak256(abi.encodePacked(hex"ef0101", DEFAULT_ACCOUNT)), WrongDelegation()
        );
    }

    function _depositedCodeHash(address account) internal view virtual returns (bytes32) {
        return account.codehash;
    }

    function _deploy(Core.Signer[] calldata initial, uint256 deploymentNonce) private returns (address account) {
        account = address(new Bootloader{salt: bytes32(deploymentNonce)}(initial));
        emit AccountCreated(account);
    }
}
