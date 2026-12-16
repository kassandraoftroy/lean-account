// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "../src/interfaces/IPortableAccountCore.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {IFrameVerifier} from "../src/interfaces/IFrameVerifier.sol";
import {ILeanSphincs} from "../src/interfaces/ILeanSphincs.sol";
import {LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

/// The verifiers of the accounts, and the code that runs in a validation.
contract VerifiersTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    bytes4 private constant VALID = IERC7913SignatureVerifier.verify.selector;
    bytes4 private constant INVALID = 0xffffffff;

    /// The order of secp256k1.
    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    // ------------------------------------------------------------------ ECDSA

    function test_ecdsa_isKey() public view {
        assertTrue(ecdsaVerifier.isKey(abi.encode(alice)));
        assertFalse(ecdsaVerifier.isKey(abi.encode(address(0))), "the zero address");
        assertFalse(ecdsaVerifier.isKey(abi.encodePacked(alice)), "an address of 20 bytes");
        assertFalse(ecdsaVerifier.isKey(abi.encodePacked(alice, bytes12(0))), "an address at the start of a word");
        assertFalse(ecdsaVerifier.isKey(abi.encodePacked(bytes12(uint96(1)), alice)), "more than an address");
        assertFalse(ecdsaVerifier.isKey(abi.encodePacked(abi.encode(alice), hex"00")), "33 bytes");
        assertFalse(ecdsaVerifier.isKey(""), "nothing");
    }

    function test_ecdsa_verify() public {
        bytes memory key = abi.encode(alice);
        bytes32 hash = keccak256("an operation");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(aliceKey, hash);
        bytes memory signature = abi.encodePacked(r, s, v);
        assertEq(ecdsaVerifier.verify(key, hash, signature), VALID);

        assertEq(ecdsaVerifier.verify(key, keccak256("another operation"), signature), INVALID, "another hash");
        assertEq(ecdsaVerifier.verify(abi.encode(makeAddr("bob")), hash, signature), INVALID, "another key");
        assertEq(ecdsaVerifier.verify(abi.encodePacked(alice), hash, signature), INVALID, "the key of 20 bytes");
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
        assertEq(ecdsaVerifier.verify(abi.encode(address(0)), hash, new bytes(65)), INVALID, "zeros, the zero address");
    }

    function testFuzz_ecdsa_verify(uint256 privateKey, bytes32 hash, bytes32 otherHash) public view {
        privateKey = bound(privateKey, 1, N - 1);
        vm.assume(hash != otherHash);
        bytes memory key = abi.encode(vm.addr(privateKey));
        bytes memory signature = _ecdsa(privateKey, hash);
        assertTrue(ecdsaVerifier.isKey(key));
        assertEq(ecdsaVerifier.verify(key, hash, signature), VALID);
        assertEq(ecdsaVerifier.verify(key, otherHash, signature), INVALID);
    }

    // ------------------------------------------------------------------ leanSphincs

    /// The key is the hash of the public key, so any word but zero is one.
    function test_leanSphincs_isKey() public view {
        bytes memory publicKey = abi.encodePacked(bytes18(keccak256("seed")), bytes18(keccak256("root")));
        assertTrue(leanSphincsVerifier.isKey(abi.encodePacked(keccak256(publicKey))));
        assertFalse(leanSphincsVerifier.isKey(abi.encodePacked(bytes32(0))), "zero");
        assertFalse(leanSphincsVerifier.isKey(publicKey), "the public key itself");
        assertFalse(leanSphincsVerifier.isKey(abi.encodePacked(keccak256(publicKey), hex"00")), "33 bytes");
        assertFalse(leanSphincsVerifier.isKey(""), "nothing");
    }

    /// The signature starts with the public key the key commits to. The message is the hash, then four zero
    /// bytes: what the verifier accepts is what leanSphincs accepts for (hash, 0), and a signature of the same
    /// hash with another end is refused.
    function test_leanSphincs_verify() public view {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory publicKey = _publicKey(key);
        bytes memory id = abi.encodePacked(keccak256(publicKey));
        bytes32 hash = keccak256("an operation");
        bytes memory signature = key.sign(hash, 0);
        bytes memory proof = bytes.concat(publicKey, signature);
        assertEq(signature.length, LEAN_SPHINCS_SIGNATURE);
        assertTrue(leanSphincs.verify(key.pkSeed, key.pkRoot, hash, 0, signature));
        assertEq(leanSphincsVerifier.verify(id, hash, proof), VALID);

        assertEq(leanSphincsVerifier.verify(id, keccak256("another operation"), proof), INVALID, "another hash");
        assertEq(
            leanSphincsVerifier.verify(id, hash, bytes.concat(publicKey, key.sign(hash, 0x00000001))),
            INVALID,
            "another end of message"
        );
        assertEq(
            leanSphincsVerifier.verify(id, hash, bytes.concat(publicKey, key.sign(hash, 0x80000000))),
            INVALID,
            "another end of message"
        );
        bytes memory mallory = _publicKey(_key("mallory"));
        assertEq(leanSphincsVerifier.verify(abi.encodePacked(keccak256(mallory)), hash, proof), INVALID, "another key");
        assertEq(
            leanSphincsVerifier.verify(abi.encodePacked(keccak256(mallory)), hash, bytes.concat(mallory, signature)),
            INVALID,
            "another key with its public key"
        );
        assertEq(leanSphincsVerifier.verify(id, hash, bytes.concat(mallory, signature)), INVALID, "another public key");
        bytes memory swapped = abi.encodePacked(key.pkRoot, key.pkSeed);
        assertEq(
            leanSphincsVerifier.verify(abi.encodePacked(keccak256(swapped)), hash, bytes.concat(swapped, signature)),
            INVALID,
            "root || seed"
        );
        assertEq(leanSphincsVerifier.verify(publicKey, hash, proof), INVALID, "the public key as the key");
        assertEq(leanSphincsVerifier.verify("", hash, proof), INVALID, "no key");
        bytes memory unset = abi.encodePacked(key.pkSeed, bytes18(0));
        assertEq(
            leanSphincsVerifier.verify(abi.encodePacked(keccak256(unset)), hash, bytes.concat(unset, signature)),
            INVALID,
            "a zero root"
        );
        assertEq(leanSphincsVerifier.verify(id, hash, signature), INVALID, "no public key before the signature");
        for (uint256 at = 0; at < proof.length; at += 53) {
            assertEq(leanSphincsVerifier.verify(id, hash, _flipped(proof, at, at % 8)), INVALID, "a bit");
        }
        assertEq(leanSphincsVerifier.verify(id, hash, bytes.concat(proof, hex"00")), INVALID, "a byte more");
        assertEq(leanSphincsVerifier.verify(id, hash, ""), INVALID, "nothing");
        assertEq(leanSphincsVerifier.verify(id, hash, publicKey), INVALID, "the public key alone");
        assertEq(
            leanSphincsVerifier.verify(id, hash, bytes.concat(publicKey, new bytes(LEAN_SPHINCS_SIGNATURE))),
            INVALID,
            "zeros"
        );
    }

    /// The signatures of leanSphincs's reference signer (script/kat.py), each of hash || 0x00000000.
    function test_leanSphincs_verifiesTheReferenceSigner() public view {
        string memory json = vm.readFile(KAT);
        for (uint256 i = 0; i < 3; i++) {
            string memory at = string.concat(".vectors[", vm.toString(i), "].");
            bytes memory publicKey = bytes.concat(
                vm.parseJsonBytes(json, string.concat(at, "pkSeed")),
                vm.parseJsonBytes(json, string.concat(at, "pkRoot"))
            );
            bytes memory key = abi.encodePacked(keccak256(publicKey));
            bytes32 hash = vm.parseJsonBytes32(json, string.concat(at, "userOpHash"));
            bytes memory proof = bytes.concat(publicKey, vm.parseJsonBytes(json, string.concat(at, "signature")));
            assertTrue(leanSphincsVerifier.isKey(key));
            assertEq(leanSphincsVerifier.verify(key, hash, proof), VALID);
            assertEq(leanSphincsVerifier.verify(key, hash, _flipped(proof, 36 + 777 * (i + 1), 3)), INVALID);
        }
    }

    function test_leanSphincs_needsItsVerifier() public {
        assertEq(address(LeanSphincsVerifier(address(leanSphincsVerifier)).leanSphincs()), address(leanSphincs));
        vm.expectRevert(LeanSphincsVerifier.NoLeanSphincs.selector);
        new LeanSphincsVerifier(ILeanSphincs(makeAddr("nothing")), leanSphincsProof);
    }

    // ------------------------------------------------------------------ AllOf

    function test_allOf_isKey() public view {
        assertTrue(allOf.isKey(abi.encodePacked(keccak256("members"))));
        assertFalse(allOf.isKey(abi.encodePacked(bytes32(0))), "zero");
        assertFalse(allOf.isKey(abi.encodePacked(keccak256("members"), hex"00")), "33 bytes");
        assertFalse(allOf.isKey(""), "nothing");
    }

    /// The key is the hash of the members, and it signs when each member has signed, in their order.
    function test_allOf_verify() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        bytes32 hash = keccak256("an operation");
        bytes memory members = _members(alice, key);
        bytes memory id = abi.encodePacked(keccak256(members));
        bytes memory ecdsa = _ecdsa(aliceKey, hash);
        bytes memory sphincs = _sphincs(key, hash);
        bytes memory signature = _allOf(members, _pack(ecdsa, sphincs));
        assertEq(allOf.verify(id, hash, signature), VALID);

        assertEq(allOf.verify(id, keccak256("another operation"), signature), INVALID, "another hash");
        assertEq(allOf.verify(id, hash, _allOf(members, _pack(ecdsa))), INVALID, "one signature of two");
        assertEq(allOf.verify(id, hash, _allOf(members, _pack(sphincs))), INVALID, "the other signature of two");
        assertEq(allOf.verify(id, hash, _allOf(members, _pack(sphincs, ecdsa))), INVALID, "the other order");
        assertEq(allOf.verify(id, hash, _allOf(members, _pack(ecdsa, sphincs, ecdsa))), INVALID, "a signature more");
        assertEq(allOf.verify(id, hash, bytes.concat(signature, hex"00")), INVALID, "a byte more");
        assertEq(
            allOf.verify(id, hash, _allOf(members, _pack(_ecdsa(bobKey, hash), sphincs))), INVALID, "another ECDSA key"
        );
        // Members the key does not commit to, with signatures of theirs.
        assertEq(
            allOf.verify(id, hash, _allOf(_members(bob, key), _pack(_ecdsa(bobKey, hash), sphincs))),
            INVALID,
            "other members"
        );
        bytes memory one = _member(ecdsaVerifier, abi.encodePacked(alice));
        assertEq(allOf.verify(id, hash, _allOf(one, _pack(ecdsa))), INVALID, "one member of two");
        assertEq(allOf.verify(abi.encodePacked(keccak256(one)), hash, _allOf(one, _pack(ecdsa))), VALID, "one member");
        assertEq(
            allOf.verify(id, hash, abi.encodePacked(uint8(3), members, _pack(ecdsa, sphincs))), INVALID, "a wrong count"
        );
        assertEq(allOf.verify(id, hash, ""), INVALID, "nothing");
        assertEq(allOf.verify(abi.encodePacked(keccak256("")), hash, hex"00"), INVALID, "no members");
        assertEq(allOf.verify(members, hash, signature), INVALID, "the members as the key");
    }

    /// The claims of the members, in their order, when `data` is the members the key commits to.
    function test_allOf_frameClaims() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory members = _members(alice, key);
        bytes memory id = abi.encodePacked(keccak256(members));
        IFrameVerifier frames = IFrameVerifier(address(allOf));
        IFrameVerifier.Claim[] memory claims = frames.frameClaims(id, members);
        assertEq(claims.length, 2);
        assertEq(claims[0].verifier, SECP256K1_VERIFIER);
        assertEq(claims[0].key, bytes32(uint256(uint160(alice))));
        assertEq(claims[1].verifier, leanSphincsProof);
        assertEq(claims[1].key, keccak256(_publicKey(key)));

        assertEq(frames.frameClaims(id, "").length, 0, "no members");
        assertEq(frames.frameClaims(id, _members(makeAddr("bob"), key)).length, 0, "other members");
        assertEq(frames.frameClaims(id, bytes.concat(members, hex"00")).length, 0, "a byte more");
        // A member that is several keys would need data of its own, which a member does not have.
        bytes memory nested = abi.encodePacked(address(allOf), keccak256(members));
        assertEq(frames.frameClaims(abi.encodePacked(keccak256(nested)), nested).length, 0, "a member of several keys");
        bytes memory noCode = abi.encodePacked(makeAddr("nothing"), bytes32(uint256(1)));
        assertEq(frames.frameClaims(abi.encodePacked(keccak256(noCode)), noCode).length, 0, "a member with no code");
        bytes memory refused = abi.encodePacked(address(ecdsaVerifier), keccak256("not an address"));
        assertEq(
            frames.frameClaims(abi.encodePacked(keccak256(refused)), refused).length, 0, "a member its verifier refuses"
        );
    }

    /// A verifier names the claim of a key of its own. It reverts for what is not its key, and names nothing
    /// when given data the key does not take.
    function test_frameClaims_ofEachVerifier() public {
        bytes memory aliceId = abi.encodePacked(bytes32(uint256(uint160(alice))));
        bytes memory sphincsId = abi.encodePacked(keccak256(_publicKey(_key("alice"))));
        IFrameVerifier ecdsaFrames = IFrameVerifier(address(ecdsaVerifier));
        IFrameVerifier sphincsFrames = IFrameVerifier(address(leanSphincsVerifier));

        IFrameVerifier.Claim[] memory claims = ecdsaFrames.frameClaims(aliceId, "");
        assertEq(claims.length, 1);
        assertEq(claims[0].verifier, SECP256K1_VERIFIER);
        assertEq(claims[0].key, bytes32(aliceId));
        claims = sphincsFrames.frameClaims(sphincsId, "");
        assertEq(claims.length, 1);
        assertEq(claims[0].verifier, leanSphincsProof);
        assertEq(claims[0].key, bytes32(sphincsId));

        assertEq(ecdsaFrames.frameClaims(aliceId, hex"00").length, 0);
        assertEq(sphincsFrames.frameClaims(sphincsId, hex"00").length, 0);

        // a zero id and 20 bytes, for each verifier; then a hash where ECDSA takes an address
        address[3] memory verifiers = [address(ecdsaVerifier), address(leanSphincsVerifier), address(allOf)];
        bytes memory zero = abi.encodePacked(bytes32(0));
        bytes memory short = abi.encodePacked(alice);
        for (uint256 i; i < verifiers.length; ++i) {
            vm.expectRevert(IFrameVerifier.UnsupportedKey.selector);
            IFrameVerifier(verifiers[i]).frameClaims(zero, "");
            vm.expectRevert(IFrameVerifier.UnsupportedKey.selector);
            IFrameVerifier(verifiers[i]).frameClaims(short, "");
        }
        vm.expectRevert(IFrameVerifier.UnsupportedKey.selector);
        ecdsaFrames.frameClaims(sphincsId, "");
    }

    /// Two members that name the same claim are refused on both paths, so that one proof never counts twice.
    function test_allOf_refusesTheSameClaimTwice() public view {
        bytes32 hash = keccak256("an operation");
        bytes memory one = _member(ecdsaVerifier, abi.encodePacked(alice));
        bytes memory twice = bytes.concat(one, one);
        bytes memory id = abi.encodePacked(keccak256(twice));
        bytes memory ecdsa = _ecdsa(aliceKey, hash);
        assertEq(allOf.verify(id, hash, _allOf(twice, _pack(ecdsa, ecdsa))), INVALID);
        assertEq(IFrameVerifier(address(allOf)).frameClaims(id, twice).length, 0);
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
        address[5] memory contracts = [
            address(implementation),
            address(ecdsaVerifier),
            address(leanSphincsVerifier),
            address(leanSphincs),
            address(allOf)
        ];
        string[5] memory names = ["LeanAccountWith4337", "EcdsaVerifier", "LeanSphincsVerifier", "LeanSphincs", "AllOf"];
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
        factory.create(initial);
        factory.create(initial);
        factory.getAddress(initial);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(factory));
        assertEq(reads.length + writes.length, 0, "CREATE2 factory");
        (reads, writes) = vm.accesses(address(initialImplementation));
        assertEq(reads.length + writes.length, 0, "bootloader");
        (reads, writes) = vm.accesses(address(implementation));
        assertEq(reads.length + writes.length, 0, "the implementation");
    }
}
