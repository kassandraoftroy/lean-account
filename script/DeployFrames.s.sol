// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {MockPACEKeystore} from "../src/mocks/MockPACEKeystore.sol";
import {PACE_KEYSTORE} from "../src/libraries/AccountKey.sol";
import {FrameCode} from "../src/libraries/FrameCode.sol";
import {UniversalAccountFactory} from "../src/UniversalAccountFactory.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

abstract contract FrameDeployment is DeterministicDeploy {
    /// @dev Deterministic mock for this sketch, shared across every route.
    function deployMockKeystore() public {
        vm.startBroadcast();
        address store = _create2(type(MockPACEKeystore).creationCode);
        vm.stopBroadcast();
        require(
            store == address(PACE_KEYSTORE) && store.codehash == keccak256(type(MockPACEKeystore).runtimeCode),
            "unexpected mock PACE keystore"
        );
    }

    function _deployFrames() internal returns (address factory, address frameHelper, bytes memory walletCreation) {
        deployMockKeystore();
        vm.startBroadcast();
        frameHelper = _create2(FrameCode.FRAME_HELPER);
        walletCreation =
            abi.encodePacked(type(LeanAccountWith4337).creationCode, abi.encode(ENTRY_POINT_V09, frameHelper));
        // Pin the same address even on a native-only chain with no deployed EntryPoint.
        address predicted = vm.computeCreate2Address(0, keccak256(walletCreation), CREATE2_FACTORY);
        factory =
            _create2(abi.encodePacked(type(UniversalAccountFactory).creationCode, abi.encode(predicted, frameHelper)));
        vm.stopBroadcast();
        console.log("MockPACEKeystore       ", address(PACE_KEYSTORE));
        console.log("FrameHelper            ", frameHelper);
        console.log("UniversalAccountFactory", factory);
    }
}

/// Native activation also requires the chosen signer adapter to be deployed.
contract DeployFrames is FrameDeployment {
    function run() external returns (address factory) {
        (factory,,) = _deployFrames();
    }
}
