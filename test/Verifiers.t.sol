// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanAccount4337} from "../src/LeanAccount4337.sol";
import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {LeanSphincsAuthenticator} from "../src/authenticators/LeanSphincsAuthenticator.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

/// The two verifiers of the accounts, and the code that runs in a validation.
contract VerifiersTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    bytes4 private constant VALID = IERC7913SignatureVerifier.verify.selector;
    bytes4 private constant INVALID = 0xffffffff;

    /// The order of secp256k1.
    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function test_authenticatorMatchesReferenceSignaturesAndRejectsZeroHash() public view {
        string memory vector = vm.readFile(KAT);
        bytes memory key = bytes.concat(
            vm.parseJsonBytes(vector, ".vectors[0].pkSeed"), vm.parseJsonBytes(vector, ".vectors[0].pkRoot")
        );
        bytes memory data = bytes.concat(key, vm.parseJsonBytes(vector, ".vectors[0].signature"));
        bytes32 hash = vm.parseJsonBytes32(vector, ".vectors[0].userOpHash");
        assertEq(data.length, 6812);
        assertEq(leanSphincsAuthenticator.authenticate(hash, data), keccak256(key));
        assertEq(leanSphincsAuthenticator.authenticate(0, data), 0);
        assertEq(leanSphincsAuthenticator.authenticate(hash, key), 0);
        assertEq(leanSphincsAuthenticator.authenticateTransaction(key), 0);
        assertEq(leanSphincsAuthenticator.authenticateTransaction(data), 0);
        assertEq(leanSphincsAuthenticator.authenticate(hash, bytes.concat(data, hex"00")), 0);
    }

    function test_emptyKeyCannotSupplyItsOwnIdentityInTheProof() public {
        bytes32 hash = keccak256("estimate");
        bytes32 id = bytes32(uint256(uint160(alice)));
        bytes memory data = bytes.concat(abi.encodePacked(alice), _ecdsa(aliceKey, hash));
        assertEq(ecdsaAuthenticator.authenticate(hash, data), id);
        LeanAccount4337 account = _create(_signer(ecdsaAuthenticator, abi.encodePacked(alice)));
        vm.prank(address(account));
        vm.expectPartialRevert(LeanAccount4337.InvalidKey.selector);
        account.setSigner4337(id, _signer(ecdsaAuthenticator, ""), data);
    }

    // ------------------------------------------------------------------ ECDSA

    function test_ecdsa_requiresAnInlineSignatureAndNonzeroHash() public view {
        bytes32 hash = keccak256("message");
        bytes memory key = abi.encodePacked(alice);
        assertEq(ecdsaAuthenticator.authenticate(hash, key), 0);
        assertEq(ecdsaAuthenticator.authenticate(0, bytes.concat(key, _ecdsa(aliceKey, 0))), 0);
        assertEq(ecdsaAuthenticator.authenticateTransaction(key), 0);
        assertEq(ecdsaAuthenticator.authenticateTransaction(bytes.concat(key, _ecdsa(aliceKey, hash))), 0);
    }

    function test_ecdsa_keyId() public view {
        assertEq(ecdsaAuthenticator.keyId(abi.encodePacked(alice)), bytes32(uint256(uint160(alice))));
        assertEq(ecdsaAuthenticator.keyId(abi.encodePacked(address(0))), 0, "the zero address");
        assertEq(ecdsaAuthenticator.keyId(abi.encode(alice)), 0, "an address in a word");
        assertEq(ecdsaAuthenticator.keyId(abi.encodePacked(alice, hex"00")), 0, "21 bytes");
        assertEq(ecdsaAuthenticator.keyId(abi.encodePacked(bytes19(bytes20(alice)))), 0, "19 bytes");
        assertEq(ecdsaAuthenticator.keyId(""), 0, "nothing");
    }

    function test_ecdsa_verify() public {
        bytes memory key = abi.encodePacked(alice);
        bytes32 hash = keccak256("an operation");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(aliceKey, hash);
        bytes memory signature = abi.encodePacked(r, s, v);
        assertEq(ecdsaAuthenticator.verify(key, hash, signature), VALID);

        assertEq(ecdsaAuthenticator.verify(key, keccak256("another operation"), signature), INVALID, "another hash");
        assertEq(ecdsaAuthenticator.verify(abi.encodePacked(makeAddr("bob")), hash, signature), INVALID, "another key");
        assertEq(ecdsaAuthenticator.verify(abi.encode(alice), hash, signature), INVALID, "the key in a word");
        assertEq(ecdsaAuthenticator.verify("", hash, signature), INVALID, "no key");
        for (uint256 at = 0; at < 65; at++) {
            assertEq(ecdsaAuthenticator.verify(key, hash, _flipped(signature, at, at % 8)), INVALID, "a bit");
        }
        // the other signature of the same hash by the same key (n - s, the other v), which ecrecover takes: its s is
        // in the upper half
        bytes32 highS = bytes32(N - uint256(s));
        uint8 otherV = v == 27 ? 28 : 27;
        assertEq(ecrecover(hash, otherV, r, highS), alice);
        assertEq(ecdsaAuthenticator.verify(key, hash, abi.encodePacked(r, highS, otherV)), INVALID, "a high s");
        assertEq(ecdsaAuthenticator.verify(key, hash, abi.encodePacked(r, s, uint8(v - 27))), INVALID, "v of 0 or 1");
        assertEq(ecdsaAuthenticator.verify(key, hash, abi.encodePacked(r, s)), INVALID, "64 bytes");
        assertEq(ecdsaAuthenticator.verify(key, hash, abi.encodePacked(r, s, v, hex"00")), INVALID, "66 bytes");
        assertEq(ecdsaAuthenticator.verify(key, hash, ""), INVALID, "nothing");
        assertEq(ecdsaAuthenticator.verify(key, hash, new bytes(65)), INVALID, "zeros");
        // zeros recover to no address: not a signature under the zero address either
        assertEq(
            ecdsaAuthenticator.verify(abi.encodePacked(address(0)), hash, new bytes(65)),
            INVALID,
            "zeros, the zero address"
        );
    }

    function test_ecdsa_invalidKeysStillRunRecovery() public {
        bytes32 hash = keccak256("estimate");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(aliceKey, hash);
        bytes memory signature = abi.encodePacked(r, s, v);
        vm.expectCall(address(1), abi.encode(hash, v, r, s), 3);
        assertEq(ecdsaAuthenticator.verify(new bytes(20), hash, signature), INVALID);
        assertEq(ecdsaAuthenticator.verify("", hash, signature), INVALID);
        assertEq(ecdsaAuthenticator.verify(abi.encodePacked(alice, hex"00"), hash, signature), INVALID);
    }

    function testFuzz_ecdsa_verify(uint256 privateKey, bytes32 hash, bytes32 otherHash) public view {
        privateKey = bound(privateKey, 1, N - 1);
        vm.assume(hash != otherHash);
        address signer = vm.addr(privateKey);
        bytes memory key = abi.encodePacked(signer);
        bytes memory signature = _ecdsa(privateKey, hash);
        assertEq(ecdsaAuthenticator.keyId(key), bytes32(uint256(uint160(signer))));
        assertEq(ecdsaAuthenticator.verify(key, hash, signature), VALID);
        assertEq(ecdsaAuthenticator.verify(key, otherHash, signature), INVALID);
    }

    // ------------------------------------------------------------------ leanSphincs

    function test_leanSphincs_keyId() public view {
        bytes20 seed = bytes20(keccak256("seed"));
        bytes20 root = bytes20(keccak256("root"));
        bytes memory key = abi.encodePacked(seed, root);
        bytes memory zeroSeedKey = abi.encodePacked(bytes20(0), root);
        assertEq(leanSphincsAuthenticator.keyId(key), keccak256(key));
        assertEq(leanSphincsAuthenticator.keyId(zeroSeedKey), keccak256(zeroSeedKey), "a zero seed is a seed");
        assertEq(leanSphincsAuthenticator.keyId(abi.encodePacked(seed, bytes20(0))), 0, "a zero root");
        assertEq(leanSphincsAuthenticator.keyId(abi.encodePacked(seed, bytes19(root))), 0, "39 bytes");
        assertEq(leanSphincsAuthenticator.keyId(abi.encodePacked(seed, root, hex"00")), 0, "41 bytes");
        assertEq(
            leanSphincsAuthenticator.keyId(abi.encodePacked(bytes18(seed), bytes18(root))), 0, "legacy 36-byte key"
        );
        assertEq(leanSphincsAuthenticator.keyId(abi.encode(seed, root)), 0, "two words");
        assertEq(leanSphincsAuthenticator.keyId(""), 0, "nothing");
    }

    /// The message is the hash, then eight zero bytes: what the verifier accepts is what leanSphincs accepts for
    /// (hash, 0), and a signature of the same hash with another end is refused.
    function test_leanSphincs_verify() public view {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory publicKey = _publicKey(key);
        bytes32 hash = keccak256("an operation");
        bytes memory signature = key.sign(hash, 0);
        assertEq(signature.length, LEAN_SPHINCS_SIGNATURE);
        assertTrue(leanSphincs.verify(publicKey, abi.encodePacked(hash, bytes8(0)), signature));
        assertEq(leanSphincsAuthenticator.verify(publicKey, hash, signature), VALID);

        assertEq(
            leanSphincsAuthenticator.verify(publicKey, keccak256("another operation"), signature),
            INVALID,
            "another hash"
        );
        assertEq(
            leanSphincsAuthenticator.verify(publicKey, hash, key.sign(hash, 0x0000000000000001)),
            INVALID,
            "another end of message"
        );
        assertEq(
            leanSphincsAuthenticator.verify(publicKey, hash, key.sign(hash, 0x8000000000000000)),
            INVALID,
            "another end of message"
        );
        assertEq(leanSphincsAuthenticator.verify(_publicKey(_key("mallory")), hash, signature), INVALID, "another key");
        assertEq(
            leanSphincsAuthenticator.verify(abi.encodePacked(key.pkRoot, key.pkSeed), hash, signature),
            INVALID,
            "root || seed"
        );
        assertEq(
            leanSphincsAuthenticator.verify(abi.encodePacked(publicKey, hex"00"), hash, signature),
            INVALID,
            "41 bytes of key"
        );
        assertEq(
            leanSphincsAuthenticator.verify(abi.encodePacked(key.pkSeed), hash, signature), INVALID, "20 bytes of key"
        );
        assertEq(leanSphincsAuthenticator.verify("", hash, signature), INVALID, "no key");
        assertEq(
            leanSphincsAuthenticator.verify(abi.encodePacked(key.pkSeed, bytes20(0)), hash, signature),
            INVALID,
            "a zero root"
        );
        for (uint256 at = 0; at < LEAN_SPHINCS_SIGNATURE; at += 53) {
            assertEq(
                leanSphincsAuthenticator.verify(publicKey, hash, _flipped(signature, at, at % 8)), INVALID, "a bit"
            );
        }
        assertEq(
            leanSphincsAuthenticator.verify(publicKey, hash, bytes.concat(signature, hex"00")), INVALID, "a byte more"
        );
        assertEq(leanSphincsAuthenticator.verify(publicKey, hash, ""), INVALID, "nothing");
        assertEq(leanSphincsAuthenticator.verify(publicKey, hash, new bytes(LEAN_SPHINCS_SIGNATURE)), INVALID, "zeros");
    }

    function test_leanSphincs_invalidKeysStillRunVerification() public {
        bytes32 hash = keccak256("estimate");
        bytes memory signature = _dummyLeanSphincsSignature();
        bytes memory data =
            abi.encodeCall(ILeanSphincs.verify, (new bytes(40), abi.encodePacked(hash, bytes8(0)), signature));
        vm.expectCall(address(leanSphincs), data, 3);
        // Even a successful backend result cannot authorize an invalid key.
        vm.mockCall(address(leanSphincs), data, abi.encode(true));
        assertEq(leanSphincsAuthenticator.verify(new bytes(40), hash, signature), INVALID);
        assertEq(leanSphincsAuthenticator.verify("", hash, signature), INVALID);
        assertEq(leanSphincsAuthenticator.verify(new bytes(41), hash, signature), INVALID);
    }

    /// The signatures of leanSphincs's reference signer (script/kat.py), each of hash || 0x0000000000000000.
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
            assertEq(leanSphincsAuthenticator.keyId(key), keccak256(key));
            assertEq(leanSphincsAuthenticator.verify(key, hash, signature), VALID);
            assertEq(leanSphincsAuthenticator.verify(key, hash, _flipped(signature, 777 * (i + 1), 3)), INVALID);
        }
    }

    function test_leanSphincs_needsItsVerifier() public {
        assertEq(address(leanSphincsAuthenticator.leanSphincs()), address(leanSphincs));
        vm.expectRevert(LeanSphincsAuthenticator.NoLeanSphincs.selector);
        new LeanSphincsAuthenticator(ILeanSphincs(makeAddr("nothing")));
        vm.expectRevert(LeanSphincsAuthenticator.NoLeanSphincs.selector);
        new LeanSphincsAuthenticator(ILeanSphincs(address(ecdsaAuthenticator)));
    }

    // ------------------------------------------------------------------ the code

    function test_leanSphincsIsUpstreams() public view {
        bytes memory code = vm.parseBytes(vm.readFile("lib/lean-sphincs/evm/bytecode/leansphincs.hex"));
        assertEq(address(leanSphincs).codehash, LeanSphincs.RUNTIME_CODEHASH);
        assertEq(address(leanSphincs).code, code);
    }

    /// Skip PUSH data and Solidity metadata. The upstream Geas verifier has no metadata.
    function _instructions(address a) internal view returns (uint256[256] memory count) {
        bytes memory code = a.code;
        uint256 end = code.length;
        if (a != address(leanSphincs)) {
            end -= 2 + ((uint256(uint8(code[end - 2])) << 8) | uint8(code[end - 1]));
            assertEq(uint8(code[end]), 0xa2, "the metadata: a CBOR map of two entries");
            assertEq(uint8(code[--end]), 0xfe, "INVALID before the metadata");
        }
        for (uint256 i = 0; i < end; i++) {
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
        address[5] memory contracts = [
            address(implementation),
            address(ecdsaAuthenticator),
            address(leanSphincsAuthenticator),
            address(leanSphincs),
            address(keystore)
        ];
        string[5] memory names =
            ["LeanAccount4337", "EcdsaAuthenticator", "LeanSphincsAuthenticator", "LeanSphincs", "Keystore"];
        for (uint256 c = 0; c < contracts.length; c++) {
            uint256[256] memory count = _instructions(contracts[c]);
            for (uint256 i = 0; i < forbidden.length; i++) {
                // The account uses DELEGATECALL for setup outside validation. Its transient
                // account-local pending flag follows the sender storage rules (ERC-7562 OP-070).
                if (c == 0 && (forbidden[i] == 0xf4 || forbidden[i] == 0x5c || forbidden[i] == 0x5d)) continue;
                assertEq(count[forbidden[i]], 0, string.concat(names[c], ": instruction ", vm.toString(forbidden[i])));
            }
            // Persistent state only for wallet upgrades and the external Keystore.
            if (c == 0 || c == 4) assertGt(count[0x54] * count[0x55], 0, names[c]);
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

    /// The factory owns no accounts or keys.
    function test_theFactoryReadsAndWritesNoPersistentStorage() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        IPortableAccountCore.Signer memory initial = _leanSphincsSigner(key.pkSeed, key.pkRoot);
        vm.startPrank(address(entryPoint.senderCreator()));
        vm.record();
        for (uint256 i; i < 2; ++i) {
            assertEq(factory.createAccount(initial, i), factory.getAddress(initial, i));
        }
        vm.stopPrank();
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(factory));
        assertEq(reads.length + writes.length, 0, "CREATE2 factory");
        (reads, writes) = vm.accesses(address(implementation));
        assertEq(reads.length + writes.length, 0, "the implementation");
    }
}
