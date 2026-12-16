// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {DefaultVerifiers} from "../src/libraries/DefaultVerifiers.sol";
import {AllOf} from "../src/verifiers/AllOf.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";
import {FrameDeployment} from "./DeployFrames.s.sol";

address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

/// Deploys the default verifiers, UniversalAccountFactory and its LeanAccount.
/// Also deploys LeanAccountWith4337 when EntryPoint v0.9 is present.
/// Reruns reuse existing deployments. No Frame instructions are needed.
///
///     forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY
contract Deploy is FrameDeployment {
    /// Also callable on its own with --sig "deployVerifiers()".
    function deployVerifiers() public {
        vm.startBroadcast();
        address ecdsa = _create2(type(EcdsaVerifier).creationCode);
        address sphincs = _create2(type(LeanSphincs).creationCode);
        address adapter =
            _create2(abi.encodePacked(type(LeanSphincsVerifier).creationCode, abi.encode(sphincs, address(0x81a3))));
        address allOf = _create2(type(AllOf).creationCode);
        vm.stopBroadcast();
        require(ecdsa == address(DefaultVerifiers.ECDSA), "unexpected EcdsaVerifier address");
        require(sphincs == DefaultVerifiers.LEAN_SPHINCS_EVM, "unexpected LeanSphincs address");
        require(adapter == address(DefaultVerifiers.LEAN_SPHINCS), "unexpected LeanSphincsVerifier address");
        require(allOf == address(DefaultVerifiers.ALL_OF), "unexpected AllOf address");
        DefaultVerifiers.checkCode();
    }

    function run() external returns (address factory, address account, address accountWith4337) {
        deployVerifiers();
        address frameHelper;
        (factory, account, frameHelper) = _deployFrames();
        if (ENTRY_POINT_V09.code.length != 0) {
            vm.startBroadcast();
            accountWith4337 = _create2(
                abi.encodePacked(type(LeanAccountWith4337).creationCode, abi.encode(ENTRY_POINT_V09, frameHelper))
            );
            vm.stopBroadcast();
        }

        console.log("EntryPoint         ", ENTRY_POINT_V09);
        console.log("LeanSphincs        ", DefaultVerifiers.LEAN_SPHINCS_EVM);
        console.log("LeanSphincsVerifier", address(DefaultVerifiers.LEAN_SPHINCS));
        console.log("EcdsaVerifier      ", address(DefaultVerifiers.ECDSA));
        console.log("AllOf              ", address(DefaultVerifiers.ALL_OF));
        if (accountWith4337 == address(0)) console.log("Skipped LeanAccountWith4337: no EntryPoint v0.9");
        else console.log("LeanAccountWith4337", accountWith4337);
    }
}
