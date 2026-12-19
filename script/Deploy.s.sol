// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {DefaultVerifiers} from "../src/libraries/DefaultVerifiers.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";
import {FrameDeployment, ENTRY_POINT_V09} from "./DeployFrames.s.sol";

/// Deploys the default verifiers, UniversalAccountFactory and the Frame helper.
/// Also deploys LeanAccountWith4337 when EntryPoint v0.9 is present.
/// Reruns reuse existing deployments. No Frame instructions are needed.
///
///     forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY
contract Deploy is FrameDeployment {
    /// Also callable on its own with --sig "deployVerifiers()".
    function deployVerifiers() public {
        bytes memory initCode = vm.parseBytes(vm.readFile("lib/lean-sphincs/evm/bytecode/leansphincs_initcode.hex"));
        vm.startBroadcast();
        address ecdsa = _create2(type(EcdsaVerifier).creationCode);
        address sphincs = _create2(initCode);
        address adapter =
            _create2(abi.encodePacked(type(LeanSphincsVerifier).creationCode, abi.encode(sphincs, address(0x81a3))));
        vm.stopBroadcast();
        require(ecdsa == address(DefaultVerifiers.ECDSA), "unexpected EcdsaVerifier address");
        require(sphincs == DefaultVerifiers.LEAN_SPHINCS_EVM, "unexpected LeanSphincs address");
        require(adapter == address(DefaultVerifiers.LEAN_SPHINCS), "unexpected LeanSphincsVerifier address");
        DefaultVerifiers.checkCode();
    }

    function run() external returns (address factory, address frameHelper, address accountWith4337) {
        deployVerifiers();
        bytes memory walletCreation;
        (factory, frameHelper, walletCreation) = _deployFrames();
        if (ENTRY_POINT_V09.code.length != 0) {
            vm.startBroadcast();
            accountWith4337 = _create2(walletCreation);
            vm.stopBroadcast();
        }

        console.log("EntryPoint         ", ENTRY_POINT_V09);
        console.log("LeanSphincs        ", DefaultVerifiers.LEAN_SPHINCS_EVM);
        console.log("LeanSphincsVerifier", address(DefaultVerifiers.LEAN_SPHINCS));
        console.log("EcdsaVerifier      ", address(DefaultVerifiers.ECDSA));
        if (accountWith4337 == address(0)) console.log("Skipped LeanAccountWith4337: no EntryPoint v0.9");
        else console.log("LeanAccountWith4337", accountWith4337);
    }
}
