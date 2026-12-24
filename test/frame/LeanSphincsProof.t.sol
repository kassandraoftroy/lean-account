// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {FrameCode} from "../../src/libraries/FrameCode.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {Setup} from "../utils/Setup.sol";

/// The Frames proof adapter must agree with the upstream Geas verifier and obey the pure-context rules.
contract LeanSphincsProofTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    uint256 constant CLAIM = 2 + 40 + 40;
    uint256 constant INPUT = CLAIM + LEAN_SPHINCS_SIGNATURE;

    address leanSphincsProof;

    function setUp() public override {
        super.setUp();
        leanSphincsProof = _deploy(FrameCode.LEAN_SPHINCS_PROOF);
    }

    /// The claim contains the full public key. Only the signature follows the claim.
    function _input(bytes memory publicKey, bytes32 message, bytes memory signature)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(hex"2828", publicKey, message, bytes8(0), signature);
    }

    /// The call of a PROOF frame: the claim holds if the call succeeds.
    function _holds(bytes memory input) internal view returns (bool ok) {
        bytes memory data;
        (ok, data) = leanSphincsProof.staticcall(input);
        assertEq(data.length, 0, "it returns nothing, and reverts with nothing");
    }

    function test_acceptsASignatureAndRefusesAnythingElse() public view {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory publicKey = _publicKey(key);
        bytes32 message = keccak256("a transaction");
        bytes memory signature = key.sign(message, 0);
        bytes memory input = _input(publicKey, message, signature);
        assertEq(input.length, INPUT);
        assertTrue(_holds(input));

        // Corrupt the two length bytes, the public key, the message and the signature.
        for (uint256 at = 0; at < INPUT; at += 37) {
            assertFalse(_holds(_flipped(input, at, at % 8)), "a bit");
        }
        for (uint256 at = 0; at < CLAIM; at++) {
            assertFalse(_holds(_flipped(input, at, 7 - at % 8)), "a bit of the claim");
        }
        assertFalse(_holds(_flipped(input, INPUT - 1, 0)), "the last bit");

        // another length
        assertFalse(_holds(bytes.concat(input, hex"00")), "a byte more");
        bytes memory shorter = bytes.concat(input);
        assembly ("memory-safe") {
            mstore(shorter, sub(mload(shorter), 1))
        }
        assertFalse(_holds(shorter), "a byte less");
        assertFalse(_holds(""), "nothing");
        assertFalse(_holds(new bytes(INPUT)), "zeros");

        assertFalse(
            _holds(abi.encodePacked(hex"2729", publicKey, message, bytes8(0), signature)),
            "wrong key and message lengths"
        );
        assertFalse(
            _holds(abi.encodePacked(keccak256(publicKey), message, publicKey, signature)), "old key hash format"
        );
        assertFalse(_holds(_input(new bytes(40), message, signature)), "zero key");
        bytes memory other = _publicKey(_key("mallory"));
        assertFalse(_holds(_input(other, message, signature)), "another key");
        bytes memory swapped = abi.encodePacked(key.pkRoot, key.pkSeed);
        assertFalse(_holds(_input(swapped, message, signature)), "root || seed");

        // An explicit message includes its final eight bytes. No implicit padding in a PROOF frame.
        bytes8 tail = 0x0123456789abcdef;
        bytes memory full = key.sign(message, tail);
        assertTrue(_holds(abi.encodePacked(hex"2828", publicKey, message, tail, full)));
        assertFalse(_holds(abi.encodePacked(hex"2820", publicKey, message, full)), "short message");
        assertFalse(_holds(_input(publicKey, message, full)), "wrong tail");
        assertFalse(_holds(_input(publicKey, keccak256("another transaction"), signature)), "another message");
        assertFalse(_holds(_input(publicKey, message, key.sign(message, 0x0000000000000001))), "another end of message");
        assertFalse(_holds(_input(publicKey, message, _key("mallory").sign(message, 0))), "a signature of another key");
    }

    /// The signatures of leanSphincs's reference signer (script/kat.py).
    function test_acceptsTheReferenceSigner() public {
        string memory json = vm.readFile(KAT);
        for (uint256 i = 0; i < 3; i++) {
            string memory at = string.concat(".vectors[", vm.toString(i), "].");
            bytes memory publicKey = bytes.concat(
                vm.parseJsonBytes(json, string.concat(at, "pkSeed")),
                vm.parseJsonBytes(json, string.concat(at, "pkRoot"))
            );
            bytes32 message = vm.parseJsonBytes32(json, string.concat(at, "userOpHash"));
            bytes memory signature = vm.parseJsonBytes(json, string.concat(at, "signature"));
            bytes memory input = _input(publicKey, message, signature);
            assertTrue(_holds(input));
            emit log_named_uint("LeanSphincsProof: gas of the call", vm.lastCallGas().gasTotalUsed);
            assertFalse(_holds(_flipped(input, CLAIM + 777 * (i + 1), 3)));
        }
    }

    /// The two verifiers agree: on a signature with one bit changed anywhere, and on bytes that are no signature.
    function testFuzz_agreesWithLeanSphincs(uint256 at, uint8 bit, bytes32 message, uint256 salt) public view {
        string memory json = vm.readFile(KAT);
        bytes20 pkSeed = bytes20(vm.parseJsonBytes(json, ".vectors[0].pkSeed"));
        bytes20 pkRoot = bytes20(vm.parseJsonBytes(json, ".vectors[0].pkRoot"));
        bytes32 signed = vm.parseJsonBytes32(json, ".vectors[0].userOpHash");
        bytes memory signature = vm.parseJsonBytes(json, ".vectors[0].signature");
        bytes memory publicKey = abi.encodePacked(pkSeed, pkRoot);

        // the signature, with one bit changed or (one time in four) unchanged
        if (salt % 4 != 0) signature = _flipped(signature, bound(at, 0, signature.length - 1), bit % 8);
        bool expected = leanSphincs.verify(publicKey, abi.encodePacked(signed, bytes8(0)), signature);
        assertEq(expected, salt % 4 == 0);
        assertEq(_holds(_input(publicKey, signed, signature)), expected);

        // the signature under another message
        assertEq(
            _holds(_input(publicKey, message, signature)),
            leanSphincs.verify(publicKey, abi.encodePacked(message, bytes8(0)), signature)
        );

        // bytes of the length of a signature
        bytes memory junk;
        for (uint256 i = 0; junk.length < signature.length; i++) {
            junk = bytes.concat(junk, keccak256(abi.encode(salt, i)));
        }
        uint256 length = signature.length;
        assembly ("memory-safe") {
            mstore(junk, length)
        }
        assertEq(
            _holds(_input(publicKey, message, junk)),
            leanSphincs.verify(publicKey, abi.encodePacked(message, bytes8(0)), junk)
        );
    }

    /// The pure context of EIP-8141: a verifier that executes any of these instructions halts, and its claim
    /// does not hold. None is in the code, which has no metadata after it: every byte is an instruction or the
    /// data of a PUSH.
    function test_theCodeKeepsToThePureContext() public view {
        bytes memory code = leanSphincsProof.code;
        assertEq(code.length, 10_293, "the size of the runtime code");
        uint256[256] memory count;
        for (uint256 i = 0; i < code.length; i++) {
            uint8 op = uint8(code[i]);
            count[op]++;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
        // ADDRESS to CALLER, GASPRICE to EXTCODECOPY, EXTCODEHASH, BLOCKHASH to SLOTNUM, SLOAD, TLOAD
        for (uint256 op = 0x30; op <= 0x33; op++) {
            assertEq(count[op], 0, vm.toString(op));
        }
        for (uint256 op = 0x3a; op <= 0x3c; op++) {
            assertEq(count[op], 0, vm.toString(op));
        }
        for (uint256 op = 0x3f; op <= 0x4b; op++) {
            assertEq(count[op], 0, vm.toString(op));
        }
        assertEq(count[0x54] + count[0x5c], 0, "SLOAD, TLOAD");
        // APPROVE, TXPARAM to HASCLAIM
        assertEq(count[0xaa], 0, "APPROVE");
        for (uint256 op = 0xb0; op <= 0xb4; op++) {
            assertEq(count[op], 0, vm.toString(op));
        }
        // no call at all (STATICCALL to a precompile is allowed: it makes none), and nothing that writes
        for (uint256 op = 0xf0; op <= 0xff; op++) {
            if (op != 0xf3 && op != 0xfd) assertEq(count[op], 0, vm.toString(op));
        }
        assertEq(count[0x55] + count[0x5d], 0, "SSTORE, TSTORE");
        for (uint256 op = 0xa0; op <= 0xa4; op++) {
            assertEq(count[op], 0, "LOG");
        }
        // only instructions of Cancun: nothing a later fork could give another meaning in the pure context
        assertEq(count[0x5a], 0, "GAS");
        assertGt(count[0x20], 0, "KECCAK256");
        assertGt(count[0xfd], 0, "REVERT");
    }

    function test_theCodeIsWhatTheScriptCompiled() public view {
        // the creation code returns the runtime code that follows it
        bytes memory creation = FrameCode.LEAN_SPHINCS_PROOF;
        bytes memory runtime = leanSphincsProof.code;
        assertEq(creation.length, runtime.length + 18);
        for (uint256 i = 0; i < runtime.length; i += 97) {
            assertEq(creation[18 + i], runtime[i]);
        }
    }
}
