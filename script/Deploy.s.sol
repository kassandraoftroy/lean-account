// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountFactory} from "../src/LeanAccountFactory.sol";
import {DefaultAuthenticators} from "../src/libraries/DefaultAuthenticators.sol";
import {FrameCode} from "../src/libraries/FrameCode.sol";
import {EcdsaAuthenticator} from "../src/authenticators/EcdsaAuthenticator.sol";
import {HybridAuthenticator} from "../src/authenticators/HybridAuthenticator.sol";
import {LeanSphincsAuthenticator} from "../src/authenticators/LeanSphincsAuthenticator.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

/// Deploys or reuses the same contracts whether or not Frames and EntryPoint v0.9 are available.
///
///     forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY
contract Deploy is DeterministicDeploy {
    /// Also callable on its own with --sig "deployVerifiers()".
    function deployVerifiers() public returns (address frameHelper) {
        bytes memory initCode = vm.parseBytes(vm.readFile("lib/lean-sphincs/evm/bytecode/leansphincs_initcode.hex"));
        vm.startBroadcast();
        frameHelper = _create2(FrameCode.FRAME_HELPER);
        address ecdsa = _create2(abi.encodePacked(type(EcdsaAuthenticator).creationCode, abi.encode(frameHelper)));
        address sphincs = _create2(initCode);
        address adapter = _create2(
            abi.encodePacked(
                type(LeanSphincsAuthenticator).creationCode, abi.encode(sphincs, address(0x81a3), frameHelper)
            )
        );
        address hybrid = _create2(abi.encodePacked(type(HybridAuthenticator).creationCode, abi.encode(ecdsa, adapter)));
        vm.stopBroadcast();
        require(ecdsa == address(DefaultAuthenticators.ECDSA), "unexpected EcdsaAuthenticator address");
        require(sphincs == DefaultAuthenticators.LEAN_SPHINCS_EVM, "unexpected LeanSphincs address");
        require(adapter == address(DefaultAuthenticators.LEAN_SPHINCS), "unexpected LeanSphincsAuthenticator address");
        require(hybrid == address(DefaultAuthenticators.HYBRID), "unexpected HybridAuthenticator address");
        DefaultAuthenticators.checkCode();
    }

    function run() external returns (address factory, address frameHelper, address wallet) {
        frameHelper = deployVerifiers();
        vm.startBroadcast();
        wallet = _create2(abi.encodePacked(type(LeanAccount).creationCode, abi.encode(ENTRY_POINT_V09, frameHelper)));
        factory = _create2(abi.encodePacked(type(LeanAccountFactory).creationCode, abi.encode(wallet)));
        vm.stopBroadcast();

        console.log("EntryPoint         ", ENTRY_POINT_V09);
        console.log("LeanSphincs        ", DefaultAuthenticators.LEAN_SPHINCS_EVM);
        console.log("LeanSphincsAuthenticator", address(DefaultAuthenticators.LEAN_SPHINCS));
        console.log("EcdsaAuthenticator      ", address(DefaultAuthenticators.ECDSA));
        console.log("HybridAuthenticator     ", address(DefaultAuthenticators.HYBRID));
        console.log("FrameHelper        ", frameHelper);
        console.log("LeanAccount        ", wallet);
        console.log("LeanAccountFactory ", factory);
    }
}
