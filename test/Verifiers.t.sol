// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {ILeanSphincs} from "../src/interfaces/ILeanSphincs.sol";
import {SignerValidation} from "../src/libraries/SignerValidation.sol";
import {LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

/// The two verifiers of the accounts, and the code that runs in a validation.
contract VerifiersTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    bytes4 private constant VALID = IERC7913SignatureVerifier.verify.selector;
    bytes4 private constant INVALID = 0xffffffff;

    /// The order of secp256k1.
    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function test_signerValidation_checksProofButRejectsEmptyKeyEvenOnMagic() public {
        bytes32 hash = keccak256("estimate");
        bytes memory signature = new bytes(65);
        bytes memory data = abi.encodeCall(IERC7913SignatureVerifier.verify, ("", hash, signature));
        vm.expectCall(address(ecdsaVerifier), data, 1);
        vm.mockCall(address(ecdsaVerifier), data, abi.encode(VALID));
        assertFalse(SignerValidation.verify(_signer(ecdsaVerifier, ""), hash, signature));
    }

    // ------------------------------------------------------------------ ECDSA

    function test_ecdsa_isKey() public view {
        assertTrue(ecdsaVerifier.isKey(abi.encodePacked(alice)));
        assertFalse(ecdsaVerifier.isKey(abi.encodePacked(address(0))), "the zero address");
        assertFalse(ecdsaVerifier.isKey(abi.encode(alice)), "an address in a word");
        assertFalse(ecdsaVerifier.isKey(abi.encodePacked(alice, hex"00")), "21 bytes");
        assertFalse(ecdsaVerifier.isKey(abi.encodePacked(bytes19(bytes20(alice)))), "19 bytes");
        assertFalse(ecdsaVerifier.isKey(""), "nothing");
    }

    function test_ecdsa_verify() public {
        bytes memory key = abi.encodePacked(alice);
        bytes32 hash = keccak256("an operation");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(aliceKey, hash);
        bytes memory signature = abi.encodePacked(r, s, v);
        assertEq(ecdsaVerifier.verify(key, hash, signature), VALID);

        assertEq(ecdsaVerifier.verify(key, keccak256("another operation"), signature), INVALID, "another hash");
        assertEq(ecdsaVerifier.verify(abi.encodePacked(makeAddr("bob")), hash, signature), INVALID, "another key");
        assertEq(ecdsaVerifier.verify(abi.encode(alice), hash, signature), INVALID, "the key in a word");
        assertEq(ecdsaVerifier.verify("", hash, signature), INVALID, "no key");
        for (uint256 at = 0; at < 65; at++) {
            assertEq(ecdsaVerifier.verify(key, hash, _flipped(signature, at, at % 8)), INVALID, "a bit");
        }
        // the other signature of the same hash by the same key (n - s, the other v), which ecrecover takes: its s is
        // in the upper half
        bytes32 highS = bytes32(N - uint256(s));
        uint8 otherV = v == 27 ? 28 : 27;
        assertEq(ecrecover(hash, otherV, r, highS), alice);
        assertEq(ecdsaVerifier.verify(key, hash, abi.encodePacked(r, highS, otherV)), INVALID, "a high s");
        assertEq(ecdsaVerifier.verify(key, hash, abi.encodePacked(r, s, uint8(v - 27))), INVALID, "v of 0 or 1");
        assertEq(ecdsaVerifier.verify(key, hash, abi.encodePacked(r, s)), INVALID, "64 bytes");
        assertEq(ecdsaVerifier.verify(key, hash, abi.encodePacked(r, s, v, hex"00")), INVALID, "66 bytes");
        assertEq(ecdsaVerifier.verify(key, hash, ""), INVALID, "nothing");
        assertEq(ecdsaVerifier.verify(key, hash, new bytes(65)), INVALID, "zeros");
        // zeros recover to no address: not a signature under the zero address either
        assertEq(
            ecdsaVerifier.verify(abi.encodePacked(address(0)), hash, new bytes(65)), INVALID, "zeros, the zero address"
        );
    }

    function test_ecdsa_invalidKeysStillRunRecovery() public {
        bytes32 hash = keccak256("estimate");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(aliceKey, hash);
        bytes memory signature = abi.encodePacked(r, s, v);
        vm.expectCall(address(1), abi.encode(hash, v, r, s), 3);
        assertEq(ecdsaVerifier.verify(new bytes(20), hash, signature), INVALID);
        assertEq(ecdsaVerifier.verify("", hash, signature), INVALID);
        assertEq(ecdsaVerifier.verify(abi.encodePacked(alice, hex"00"), hash, signature), INVALID);
    }

    function testFuzz_ecdsa_verify(uint256 privateKey, bytes32 hash, bytes32 otherHash) public view {
        privateKey = bound(privateKey, 1, N - 1);
        vm.assume(hash != otherHash);
        bytes memory key = abi.encodePacked(vm.addr(privateKey));
        bytes memory signature = _ecdsa(privateKey, hash);
        assertTrue(ecdsaVerifier.isKey(key));
        assertEq(ecdsaVerifier.verify(key, hash, signature), VALID);
        assertEq(ecdsaVerifier.verify(key, otherHash, signature), INVALID);
    }

    // ------------------------------------------------------------------ leanSphincs

    function test_leanSphincs_isKey() public view {
        bytes18 seed = bytes18(keccak256("seed"));
        bytes18 root = bytes18(keccak256("root"));
        assertTrue(leanSphincsVerifier.isKey(abi.encodePacked(seed, root)));
        assertTrue(leanSphincsVerifier.isKey(abi.encodePacked(bytes18(0), root)), "a zero seed is a seed");
        assertFalse(leanSphincsVerifier.isKey(abi.encodePacked(seed, bytes18(0))), "a zero root");
        assertFalse(leanSphincsVerifier.isKey(abi.encodePacked(seed, bytes17(root))), "35 bytes");
        assertFalse(leanSphincsVerifier.isKey(abi.encodePacked(seed, root, hex"00")), "37 bytes");
        assertFalse(leanSphincsVerifier.isKey(abi.encode(seed, root)), "two words");
        assertFalse(leanSphincsVerifier.isKey(""), "nothing");
    }

    /// The message is the hash, then four zero bytes: what the verifier accepts is what leanSphincs accepts for
    /// (hash, 0), and a signature of the same hash with another end is refused.
    function test_leanSphincs_verify() public view {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory publicKey = _publicKey(key);
        bytes32 hash = keccak256("an operation");
        bytes memory signature = key.sign(hash, 0);
        assertEq(signature.length, LEAN_SPHINCS_SIGNATURE);
        assertTrue(leanSphincs.verify(key.pkSeed, key.pkRoot, hash, 0, signature));
        assertEq(leanSphincsVerifier.verify(publicKey, hash, signature), VALID);

        assertEq(
            leanSphincsVerifier.verify(publicKey, keccak256("another operation"), signature), INVALID, "another hash"
        );
        assertEq(
            leanSphincsVerifier.verify(publicKey, hash, key.sign(hash, 0x00000001)), INVALID, "another end of message"
        );
        assertEq(
            leanSphincsVerifier.verify(publicKey, hash, key.sign(hash, 0x80000000)), INVALID, "another end of message"
        );
        assertEq(leanSphincsVerifier.verify(_publicKey(_key("mallory")), hash, signature), INVALID, "another key");
        assertEq(
            leanSphincsVerifier.verify(abi.encodePacked(key.pkRoot, key.pkSeed), hash, signature),
            INVALID,
            "root || seed"
        );
        assertEq(
            leanSphincsVerifier.verify(abi.encodePacked(publicKey, hex"00"), hash, signature),
            INVALID,
            "37 bytes of key"
        );
        assertEq(leanSphincsVerifier.verify(abi.encodePacked(key.pkSeed), hash, signature), INVALID, "18 bytes of key");
        assertEq(leanSphincsVerifier.verify("", hash, signature), INVALID, "no key");
        assertEq(
            leanSphincsVerifier.verify(abi.encodePacked(key.pkSeed, bytes18(0)), hash, signature),
            INVALID,
            "a zero root"
        );
        for (uint256 at = 0; at < LEAN_SPHINCS_SIGNATURE; at += 53) {
            assertEq(leanSphincsVerifier.verify(publicKey, hash, _flipped(signature, at, at % 8)), INVALID, "a bit");
        }
        assertEq(leanSphincsVerifier.verify(publicKey, hash, bytes.concat(signature, hex"00")), INVALID, "a byte more");
        assertEq(leanSphincsVerifier.verify(publicKey, hash, ""), INVALID, "nothing");
        assertEq(leanSphincsVerifier.verify(publicKey, hash, new bytes(LEAN_SPHINCS_SIGNATURE)), INVALID, "zeros");
    }

    function test_leanSphincs_invalidKeysStillRunVerification() public {
        bytes32 hash = keccak256("estimate");
        bytes memory signature = new bytes(LEAN_SPHINCS_SIGNATURE);
        bytes memory data = abi.encodeCall(ILeanSphincs.verify, (0, 0, hash, 0, signature));
        vm.expectCall(address(leanSphincs), data, 3);
        // Even a successful backend result cannot authorize an invalid key.
        vm.mockCall(address(leanSphincs), data, abi.encode(true));
        assertEq(leanSphincsVerifier.verify(new bytes(36), hash, signature), INVALID);
        assertEq(leanSphincsVerifier.verify("", hash, signature), INVALID);
        assertEq(leanSphincsVerifier.verify(new bytes(37), hash, signature), INVALID);
    }

    /// The signatures of leanSphincs's reference signer (script/kat.py), each of hash || 0x00000000.
    function test_leanSphincs_verifiesTheReferenceSigner() public view {
        string memory json = vm.readFile(KAT);
        for (uint256 i = 0; i < 3; i++) {
            string memory at = string.concat(".vectors[", vm.toString(i), "].");
            bytes memory key = bytes.concat(
                vm.parseJsonBytes(json, string.concat(at, "pkSeed")),
                vm.parseJsonBytes(json, string.concat(at, "pkRoot"))
            );
            bytes32 hash = vm.parseJsonBytes32(json, string.concat(at, "userOpHash"));
            bytes memory signature = vm.parseJsonBytes(json, string.concat(at, "signature"));
            assertTrue(leanSphincsVerifier.isKey(key));
            assertEq(leanSphincsVerifier.verify(key, hash, signature), VALID);
            assertEq(leanSphincsVerifier.verify(key, hash, _flipped(signature, 777 * (i + 1), 3)), INVALID);
        }
    }

    function test_leanSphincs_needsItsVerifier() public {
        assertEq(address(LeanSphincsVerifier(address(leanSphincsVerifier)).leanSphincs()), address(leanSphincs));
        vm.expectRevert(LeanSphincsVerifier.NoLeanSphincs.selector);
        new LeanSphincsVerifier(ILeanSphincs(makeAddr("nothing")), leanSphincsProof);
    }

    // ------------------------------------------------------------------ the code

    /// The verifier is the file of the submodule lib/lean-sphincs that upstream measured (evm/gas.json), and the
    /// one yul/LeanSphincsProof.yul was generated from (script/yul.py pins this SHA-256).
    function test_leanSphincsIsUpstreams() public view {
        bytes32 hash = sha256(bytes(vm.readFile("lib/lean-sphincs/evm/src/LeanSphincs.sol")));
        assertEq(hash, 0x14f995ed9b5671a00c65781442a3e3b9907699c2b613ade9083929585a9beff0);
        string memory gas = vm.readFile("lib/lean-sphincs/evm/gas.json");
        assertEq(vm.parseJsonString(gas, ".verifier_sha256"), _hex(hash));
    }

    function _hex(bytes32 value) internal pure returns (string memory) {
        bytes memory digits = "0123456789abcdef";
        bytes memory out = new bytes(64);
        for (uint256 i = 0; i < 32; i++) {
            out[2 * i] = digits[uint8(value[i]) >> 4];
            out[2 * i + 1] = digits[uint8(value[i]) & 15];
        }
        return string(out);
    }

    /// The number of each instruction in the code at `a`, read in a line: the bytes a PUSH carries are skipped,
    /// and so is the metadata solc appends (with the INVALID before it).
    function _instructions(address a) internal view returns (uint256[256] memory count) {
        bytes memory code = a.code;
        uint256 end = code.length - 2 - ((uint256(uint8(code[code.length - 2])) << 8) | uint8(code[code.length - 1]));
        assertEq(uint8(code[end]), 0xa2, "the metadata: a CBOR map of two entries");
        assertEq(uint8(code[end - 1]), 0xfe, "INVALID before the metadata");
        for (uint256 i = 0; i < end - 1; i++) {
            uint8 op = uint8(code[i]);
            count[op]++;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
    }

    /// What the code of a validation may not do under ERC-7562 is not in the code that runs in one at all: no
    /// instruction that reads the block, the transaction's origin or price or a balance, none that creates a
    /// contract, no DELEGATECALL, CALLCODE, SELFDESTRUCT or INVALID, no transient storage in verifiers. The verifiers have no
    /// storage; the code of the accounts has the accounts'. leanSphincs calls nothing, and never asks for the
    /// gas left.
    function test_theCodeHasNoInstructionForbiddenInValidation() public view {
        // BALANCE ORIGIN GASPRICE BLOCKHASH COINBASE TIMESTAMP NUMBER PREVRANDAO GASLIMIT SELFBALANCE BASEFEE
        // BLOBHASH BLOBBASEFEE TLOAD TSTORE CREATE CALLCODE DELEGATECALL CREATE2 INVALID SELFDESTRUCT
        uint8[21] memory forbidden = [
            0x31,
            0x32,
            0x3a,
            0x40,
            0x41,
            0x42,
            0x43,
            0x44,
            0x45,
            0x47,
            0x48,
            0x49,
            0x4a,
            0x5c,
            0x5d,
            0xf0,
            0xf2,
            0xf4,
            0xf5,
            0xfe,
            0xff
        ];
        address[4] memory contracts =
            [address(implementation), address(ecdsaVerifier), address(leanSphincsVerifier), address(leanSphincs)];
        string[4] memory names = ["LeanAccountWith4337", "EcdsaVerifier", "LeanSphincsVerifier", "LeanSphincs"];
        for (uint256 c = 0; c < contracts.length; c++) {
            uint256[256] memory count = _instructions(contracts[c]);
            for (uint256 i = 0; i < forbidden.length; i++) {
                // The account uses DELEGATECALL for setup outside validation. Its transient
                // account-local pending flag follows the sender storage rules (ERC-7562 OP-070).
                if (c == 0 && (forbidden[i] == 0xf4 || forbidden[i] == 0x5c || forbidden[i] == 0x5d)) continue;
                assertEq(count[forbidden[i]], 0, string.concat(names[c], ": instruction ", vm.toString(forbidden[i])));
            }
            // SLOAD, SSTORE: the account's own signers, and nowhere else
            if (c == 0) assertGt(count[0x54] * count[0x55], 0, "the account keeps its signers");
            else assertEq(count[0x54] + count[0x55], 0, string.concat(names[c], ": storage"));
        }
        uint256[256] memory inLeanSphincs = _instructions(address(leanSphincs));
        // CALL STATICCALL GAS EXTCODESIZE EXTCODECOPY EXTCODEHASH LOG0 to LOG4
        uint8[11] memory unused = [0xf1, 0xfa, 0x5a, 0x3b, 0x3c, 0x3f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4];
        for (uint256 i = 0; i < unused.length; i++) {
            assertEq(inLeanSphincs[unused[i]], 0, string.concat("LeanSphincs: instruction ", vm.toString(unused[i])));
        }
        assertGt(inLeanSphincs[0x20], 0, "KECCAK256");
    }

    /// Account creation uses storage only on the newly created proxy.
    function test_theFactoryReadsAndWritesNoStorage() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer[] memory initial = _hybridSigners(alice, key);
        vm.record();
        factory.create(initial, 0);
        factory.create(initial, 42);
        factory.create(initial, 42);
        factory.getAddress(initial, 42);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(factory));
        assertEq(reads.length + writes.length, 0, "CREATE2 factory");
        (reads, writes) = vm.accesses(address(initialImplementation));
        assertEq(reads.length + writes.length, 0, "bootloader");
        (reads, writes) = vm.accesses(address(implementation));
        assertEq(reads.length + writes.length, 0, "the implementation");
    }
}
