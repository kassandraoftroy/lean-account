// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {Keystore} from "../src/Keystore.sol";
import {LeanAccount4337} from "../src/LeanAccount4337.sol";
import {UniversalAccountFactory} from "../src/UniversalAccountFactory.sol";
import {DefaultAuthenticators} from "../src/libraries/DefaultAuthenticators.sol";
import {FrameCode} from "../src/libraries/FrameCode.sol";
import {HybridAuthenticator} from "../src/authenticators/HybridAuthenticator.sol";
import {FrameEcdsaAuthenticator} from "../src/authenticators/FrameEcdsaAuthenticator.sol";
import {FrameLeanSphincsAuthenticator} from "../src/authenticators/FrameLeanSphincsAuthenticator.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

/// @notice Deploy or reuse the same universal factory and authenticators across chains.
contract Deploy is DeterministicDeploy {
    /// Also callable on its own with --sig "deployVerifiers()".
    function deployVerifiers() public returns (address helper) {
        bytes memory initCode = vm.parseBytes(vm.readFile("lib/lean-sphincs/evm/bytecode/leansphincs_initcode.hex"));
        vm.startBroadcast();
        address verifier = _create2(initCode);
        helper = _create2(FrameCode.FRAME_HELPER);
        address ecdsa = _create2(abi.encodePacked(type(FrameEcdsaAuthenticator).creationCode, abi.encode(helper)));
        address pq = _create2(
            abi.encodePacked(
                type(FrameLeanSphincsAuthenticator).creationCode, abi.encode(verifier, address(0x81a3), helper)
            )
        );
        address hybrid = _create2(abi.encodePacked(type(HybridAuthenticator).creationCode, abi.encode(ecdsa, pq)));
        vm.stopBroadcast();
        require(verifier == DefaultAuthenticators.LEAN_SPHINCS_EVM, "unexpected verifier address");
        require(helper == DefaultAuthenticators.FRAME_HELPER, "unexpected helper address");
        require(ecdsa == address(DefaultAuthenticators.ECDSA), "unexpected ECDSA authenticator");
        require(pq == address(DefaultAuthenticators.LEAN_SPHINCS), "unexpected PQ authenticator");
        require(hybrid == address(DefaultAuthenticators.HYBRID), "unexpected hybrid authenticator");
        DefaultAuthenticators.checkCode();
    }

    function run() external returns (address factory, address wallet) {
        address helper = deployVerifiers();
        vm.startBroadcast();
        // Pin the reference Keystore until the draft assigns a canonical address.
        address store = _create2(type(Keystore).creationCode);
        require(store.codehash == keccak256(type(Keystore).runtimeCode), "unexpected Keystore code");
        wallet = _create2(abi.encodePacked(type(LeanAccount4337).creationCode, abi.encode(ENTRY_POINT_V09, store)));
        factory = _create2(abi.encodePacked(type(UniversalAccountFactory).creationCode, abi.encode(wallet, helper)));
        vm.stopBroadcast();

        console.log("EntryPoint                   ", ENTRY_POINT_V09);
        console.log("Keystore                     ", store);
        console.log("LeanAccount4337              ", wallet);
        console.log("LeanSphincs                  ", DefaultAuthenticators.LEAN_SPHINCS_EVM);
        console.log("FrameHelper                  ", helper);
        console.log("FrameEcdsaAuthenticator      ", address(DefaultAuthenticators.ECDSA));
        console.log("FrameLeanSphincsAuthenticator", address(DefaultAuthenticators.LEAN_SPHINCS));
        console.log("HybridAuthenticator          ", address(DefaultAuthenticators.HYBRID));
        console.log("UniversalAccountFactory      ", factory);
    }
}
