// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Proxy} from "@openzeppelin/contracts/proxy/Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {IPortableAccountCore} from "./interfaces/IPortableAccountCore.sol";
import {LeanAccount4337} from "./LeanAccount4337.sol";
import {FrameCode} from "./libraries/FrameCode.sol";

/// @notice Experimental cross-chain pair: ERC-4337 proxy or native default account.
/// @dev Assumes the default account reads this same Keystore and supports the enrolled
///      authenticator. The current EIP-8141 key-slot design does not meet that assumption.
contract UniversalAccountFactory {
    LeanAccount4337 public immutable implementation;
    address private immutable SENDER_CREATOR;
    address private constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 private constant MAX_INITCODE_SIZE = 49_152; // EIP-3860
    address public constant DEFAULT_ACCOUNT = address(0x8141);
    address public immutable frameHelper;

    /// @dev The constructor reads this only during CREATE2. The route stays out of the initcode.
    address public transient creationHelper;

    event AccountCreated(address indexed account);

    error UnauthorizedCaller();
    error InvalidFrameHelper();
    error WrongFrameSender();
    error AlreadyDeployed();
    error DelegationFailed();
    error InitCodeTooLarge(uint256 size);

    constructor(LeanAccount4337 implementation_, address frameHelper_) {
        implementation = implementation_;
        SENDER_CREATOR = implementation_.senderCreator();
        require(frameHelper_.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME), InvalidFrameHelper());
        frameHelper = frameHelper_;
    }

    /// @notice Check the initial key before returning a counterfactual funding address.
    function getAddress(IPortableAccountCore.Signer calldata initial, uint256 index) external view returns (address) {
        implementation.checkSigner(initial);
        return Create2.computeAddress(bytes32(index), keccak256(_initCode(initial)));
    }

    /// @notice SenderCreator requests an ERC-4337 proxy. The Frames entry point requests native delegation.
    /// @dev The caller selects the route. Both use the same calldata, salt and CREATE2 initcode.
    function createAccount(IPortableAccountCore.Signer calldata initial, uint256 index) external returns (address) {
        bool proxy = msg.sender == SENDER_CREATOR;
        require(proxy || msg.sender == FRAME_ENTRY_POINT, UnauthorizedCaller());

        bytes memory code = _initCode(initial);
        address predicted = Create2.computeAddress(bytes32(index), keccak256(code));
        if (proxy) {
            if (predicted.code.length != 0) return predicted;
            return _deploy(index, code);
        }
        return _deployDefaultAccount(predicted, index, code);
    }

    /// @dev DEFAULT frame before the predicted sender's native VERIFY frame.
    function _deployDefaultAccount(address predicted, uint256 index, bytes memory code)
        private
        returns (address account)
    {
        // FrameHelper operation 1 reads TXPARAM_SENDER (0x02). The protocol must subsequently
        // approve this sender for the transaction, including deployment, to be valid.
        (bool ok, bytes memory result) = frameHelper.staticcall(abi.encodePacked(uint8(1), uint256(2)));
        require(ok && result.length == 32 && abi.decode(result, (address)) == predicted, WrongFrameSender());
        require(predicted.code.length == 0, AlreadyDeployed());

        creationHelper = frameHelper;
        account = _deploy(index, code);
        creationHelper = address(0);
        require(
            _depositedCodeHash(account) == keccak256(abi.encodePacked(hex"ef0101", DEFAULT_ACCOUNT)), DelegationFailed()
        );
    }

    function _depositedCodeHash(address account) internal view virtual returns (bytes32) {
        return account.codehash;
    }

    function _deploy(uint256 index, bytes memory code) private returns (address account) {
        account = Create2.deploy(0, bytes32(index), code);
        emit AccountCreated(account);
    }

    function _initCode(IPortableAccountCore.Signer calldata initial) private view returns (bytes memory code) {
        code = abi.encodePacked(type(UniversalAccountDeployment).creationCode, abi.encode(implementation, initial));
        require(code.length <= MAX_INITCODE_SIZE, InitCodeTooLarge(code.length));
    }
}

/// @dev Identical initcode for both routes. The initializer registers the key from the
///      account being created. Only the proxy route stores an implementation address.
contract UniversalAccountDeployment is Proxy {
    error InvalidTransactionProof();

    constructor(LeanAccount4337 implementation, IPortableAccountCore.Signer memory initial) {
        UniversalAccountFactory factory = UniversalAccountFactory(msg.sender);
        address helper = factory.creationHelper();
        bytes memory init = abi.encodeCall(LeanAccount4337.initialize4337, (initial));
        if (helper == address(0)) {
            ERC1967Utils.upgradeToAndCall(address(implementation), init);
        } else {
            bytes32 enrolled = abi.decode(Address.functionDelegateCall(address(implementation), init), (bytes32));
            // Reuse the same PROOF frame(s) as the Default Account's subsequent VERIFY.
            bytes memory auth = abi.encodePacked(initial.authenticator, initial.key);
            (bytes32 id, bytes12 config) = implementation.keystore().authenticateTransaction(address(this), auth);
            require(id == enrolled && config == 0, InvalidTransactionProof());

            // Operation 5 executes SETSELFDELEGATE in the new account's context. EIP-7851
            // deposits the pending indicator only if initcode returns no runtime bytes.
            Address.functionDelegateCall(
                helper, abi.encodePacked(uint8(5), uint256(uint160(factory.DEFAULT_ACCOUNT())))
            );
            assembly ("memory-safe") {
                return(0, 0)
            }
        }
    }

    function _implementation() internal view override returns (address) {
        return ERC1967Utils.getImplementation();
    }
}
