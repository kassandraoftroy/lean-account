#!/usr/bin/env python3
"""Known-answer vectors for LeanAccount, signed by leanSphincs's reference signer.

Writes test/fixtures/kat.json: keys of the standard profile and their signatures of a userOpHash, as the account
has them verified. The message leanSphincs signs is 40 bytes. The account signs

    m = userOpHash (32 bytes) || 00 00 00 00 00 00 00 00

The signer is lib/lean-sphincs/evm/sphincs.py, upstream's reference signer (github.com/ethereum/lean-sphincs, a
submodule). Generating the vectors in pure Python can take several minutes.

    python3 script/kat.py            writes test/fixtures/kat.json
    python3 script/kat.py --check    fails if the file is not what this script writes
"""

import json
import multiprocessing
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib", "lean-sphincs", "evm"))
import sphincs

OUT = os.path.join(HERE, "..", "test", "fixtures", "kat.json")
SUFFIX = bytes(8)
# (key, userOpHashes): seeds and hashes are Keccak-256 of these labels
VECTORS = [("leanAccount KAT key 0", ["leanAccount KAT userOpHash 0", "leanAccount KAT userOpHash 1"]),
           ("leanAccount KAT key 1", ["leanAccount KAT userOpHash 2"])]


def key_vectors(entry):
    label, hashes = entry
    seed = sphincs.keccak256(label.encode())
    pk, sk = sphincs.keygen(seed, sphincs.STANDARD)
    out = []
    for h in hashes:
        user_op_hash = sphincs.keccak256(h.encode())
        sig = sphincs.sign(sk, user_op_hash + SUFFIX)
        assert sig is not None and len(sig) == sphincs.SIG and sphincs.verify(pk, user_op_hash + SUFFIX, sig)
        out.append(dict(seed="0x" + seed.hex(), pkSeed="0x" + pk[:sphincs.N].hex(), pkRoot="0x" + pk[sphincs.N:].hex(),
                        userOpHash="0x" + user_op_hash.hex(), signature="0x" + sig.hex()))
    return out


def main():
    with multiprocessing.Pool(len(VECTORS)) as pool:
        vectors = [v for per_key in pool.map(key_vectors, VECTORS) for v in per_key]
    text = json.dumps(dict(source="github.com/ethereum/lean-sphincs, evm/sphincs.py",
                           profile="standard", context=sphincs.CONTEXT.decode(), messageSuffix="0x" + SUFFIX.hex(),
                           vectors=vectors), indent=1) + "\n"
    if "--check" in sys.argv[1:]:
        if open(OUT).read() != text:
            sys.exit("test/fixtures/kat.json is stale: run python3 script/kat.py")
        print("test/fixtures/kat.json: up to date")
        return
    with open(OUT, "w") as f:
        f.write(text)
    print("wrote %d vectors to test/fixtures/kat.json" % len(vectors))


if __name__ == "__main__":
    main()
