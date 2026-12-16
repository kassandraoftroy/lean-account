#!/usr/bin/env python3
"""Install a wallet by signed relay, then use it through ERC-4337.

    1. the funder relays a signed migration from LeanAccount to LeanAccountWith4337
    2. the account makes a payment with both signatures, which its one AllOf key needs
    3. that key authorizes rotation to the leanSphincs key alone during validation
    4. a payment with the leanSphincs signature alone

After setup, each user operation goes to BUNDLER_URL if set. Otherwise, or if the bundler refuses it,
a throwaway key sends a transaction to EntryPoint.handleOps. This works even when the funder's key has
an EIP-7702 delegation. The leanSphincs signatures use the upstream reference signer in
lib/lean-sphincs/evm/sphincs.py (about a minute for key generation and some seconds per signature).

    RPC_URL                    the chain
    PRIVATE_KEY                a test key that pays for setup and funds the account and fallback handleOps sender
    UNIVERSAL_ACCOUNT_FACTORY  the UniversalAccountFactory address from Deploy.s.sol
    IMPLEMENTATION             the LeanAccountWith4337 migration target
    BUNDLER_URL                optional ERC-4337 bundler for the installed wallet's EntryPoint
    E2E_STATE                  optional file of the account's keys (another file is another account)
    RECIPIENT                  optional payment recipient (defaults to the address of PRIVATE_KEY)

The keys of the account are made on the first run and kept in script/.e2e.json (not committed): throwaway keys of a
test account. Needs Foundry's `cast`.
"""

import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib", "lean-sphincs", "evm"))
import sphincs

STATE = os.environ.get("E2E_STATE") or os.path.join(HERE, ".e2e.json")
RPC = os.environ.get("RPC_URL") or sys.exit("RPC_URL is not set")
FUNDER_KEY = os.environ.get("PRIVATE_KEY") or sys.exit("PRIVATE_KEY is not set")
FACTORY = os.environ.get("UNIVERSAL_ACCOUNT_FACTORY") or sys.exit("UNIVERSAL_ACCOUNT_FACTORY is not set")
IMPLEMENTATION = os.environ.get("IMPLEMENTATION") or sys.exit("IMPLEMENTATION is not set")
BUNDLER = os.environ.get("BUNDLER_URL")
# Deploy.s.sol checks these addresses and their code against DefaultVerifiers.sol.
ECDSA = "0x8A6D9307693b0eDF1F5338FD879D23b733CD8408"
LEAN_SPHINCS = "0x2f15aD84cff3598fd4B4Ff4a8bEffbF110DF918a"
ALL_OF = "0x83d1e77c2dDFB51B4a29ac5362953f81d7cdD07a"
# A signer: id, config, authenticator.
SIGNERS = "(bytes32,bytes12,address)[]"
NO_CONFIG = "0x" + "00" * 12
OP = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
USER_OPERATION_EVENT = "0x49628fd1471006c1482da88028e9ce4dbb080b815c9b0344d39e5a8e6ec1419f"
GWEI = 10**9


def cast(*args):
    out = subprocess.run(["cast", *args], capture_output=True, text=True)
    if out.returncode:
        raise RuntimeError(out.stderr.strip() or out.stdout.strip())
    return out.stdout.strip()


def call(to, signature, *args):
    return cast("call", to, signature, *args, "--rpc-url", RPC)


def rpc(url, method, params):
    body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
    request = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "e2e"})
    return json.load(urllib.request.urlopen(request, timeout=60))


def word(high, low):
    """Two 128-bit numbers in a bytes32."""
    return "0x%032x%032x" % (high, low)


class Account:
    def __init__(self):
        self.initial_implementation = call(FACTORY, "initialImplementation()(address)")
        self.entry_point = call(IMPLEMENTATION, "entryPoint()(address)")
        if os.path.exists(STATE):
            state = json.load(open(STATE))
        else:
            state = dict(ownerKey="0x" + os.urandom(32).hex(), seed="0x" + os.urandom(32).hex())
        if "relayKey" not in state:
            state["relayKey"] = "0x" + os.urandom(32).hex()
            with open(STATE, "w") as f:
                json.dump(state, f)
            os.chmod(STATE, 0o600)
        self.owner_key = state["ownerKey"]
        self.relay_key = state["relayKey"]
        self.relay = cast("wallet", "address", "--private-key", self.relay_key)
        self.owner = cast("wallet", "address", "--private-key", self.owner_key)
        print("the leanSphincs key (standard profile): about a minute...", flush=True)
        self.pk, self.sk = sphincs.keygen(bytes.fromhex(state["seed"][2:]), sphincs.STANDARD)
        # The id of an ECDSA key is its address in a word. The id of a leanSphincs key is the hash of the public key.
        self.pq_id = cast("keccak", "0x" + self.pk.hex())
        # A member of an AllOf key is authenticator (20 bytes) || id (32 bytes). The id of the key is their hash.
        self.members = (bytes.fromhex(ECDSA[2:]) + bytes(12) + bytes.fromhex(self.owner[2:])
                        + bytes.fromhex(LEAN_SPHINCS[2:]) + bytes.fromhex(self.pq_id[2:]))
        self.initial = "[(%s,%s,%s)]" % (cast("keccak", "0x" + self.members.hex()), NO_CONFIG, ALL_OF)
        self.address = call(FACTORY, "getAddress(%s)(address)" % SIGNERS, self.initial)

    def implementation(self):
        if cast("code", self.address, "--rpc-url", RPC) == "0x":
            return None
        return call(self.address, "implementation()(address)").lower()

    def signers(self):
        return call(self.address, "signers()(%s)" % SIGNERS).lower()

    def has_signers(self):
        return "0x" in self.signers()

    def hybrid(self):
        """The account still has its AllOf key of both keys."""
        return ALL_OF.lower() in self.signers()

    def activate(self, current):
        if current is not None and int(call(self.address, "updateNonce()(uint256)").split()[0]) != 0:
            sys.exit("signed installation closed after a rotation or migration, use the active wallet to migrate")
        print("1. authorizing installation with both keys...", flush=True)
        deadline = str(int(cast("block", "latest", "-f", "timestamp", "--rpc-url", RPC)) + 3600)
        setup = (IMPLEMENTATION, "0x", deadline)
        digest = call(self.initial_implementation, "migrationHash(address,address,bytes,uint256)(bytes32)",
                      self.address, *setup)
        signatures = self.signatures(digest, both=True)
        if current is None:
            args = (FACTORY, "createAndMigrate(%s,address,bytes,uint256,bytes)" % SIGNERS, self.initial)
        else:
            # A proxy can be deployed from the signer commitment before the keys are published.
            if not self.has_signers():
                cast("send", self.address, "initializeProxy(%s)" % SIGNERS, self.initial,
                     "--private-key", FUNDER_KEY, "--rpc-url", RPC)
            args = (self.address, "migrateSigned(address,bytes,uint256,bytes)")
        receipt = json.loads(cast("send", *args, *setup, signatures, "--private-key", FUNDER_KEY,
                                  "--rpc-url", RPC, "--json"))
        if int(receipt["status"], 16) != 1 or self.implementation() != IMPLEMENTATION.lower() or not self.hybrid():
            sys.exit("wallet installation failed")
        print("  wallet installed by relay transaction %s" % receipt["transactionHash"])

    def operation(self, call_data, verification_gas, call_gas, max_fee, priority_fee, both, update=b""):
        """A signed user operation at the account's next nonce, as the tuple `cast` takes and as a bundler takes it."""
        nonce = int(call(self.entry_point, "getNonce(address,uint192)(uint256)", self.address, "0").split()[0])
        fields = dict(sender=self.address, nonce=hex(nonce), callData=call_data, callGasLimit=hex(call_gas),
                      verificationGasLimit=hex(verification_gas), preVerificationGas=hex(PRE_VERIFICATION_GAS),
                      maxFeePerGas=hex(max_fee), maxPriorityFeePerGas=hex(priority_fee))

        def packed(signature):
            return "(%s,%d,0x,%s,%s,%d,%s,0x,%s)" % (self.address, nonce, call_data,
                                                     word(verification_gas, call_gas), PRE_VERIFICATION_GAS,
                                                     word(priority_fee, max_fee), signature)

        user_op_hash = call(self.entry_point, "getUserOpHash(%s)(bytes32)" % OP, packed("0x"))
        digest, prefix = user_op_hash, b""
        if update:
            epoch = call(self.address, "updateNonce()(uint256)").split()[0]
            digest = call(IMPLEMENTATION, "validationUpdateHash(address,uint256,%s,bytes32,bytes)(bytes32)" % SIGNERS,
                          self.address, epoch, self.initial, user_op_hash, "0x" + update.hex())
            prefix = b"BL01" + len(update).to_bytes(4, "big") + update
        fields["signature"] = self.signatures(digest, both, prefix)
        return user_op_hash, packed(fields["signature"]), fields

    def pq_proof(self, digest):
        """The public key, then the leanSphincs signature of the 36 bytes hash || 0x00000000."""
        message = bytes.fromhex(digest[2:]) + bytes(4)
        signature = sphincs.sign(self.sk, message)
        assert sphincs.verify(self.pk, message, signature)
        return self.pk + signature

    def signatures(self, digest, both, prefix=b""):
        proof = self.pq_proof(digest)
        if both:
            # r || s || v, of the hash itself
            ecdsa = bytes.fromhex(cast("wallet", "sign", "--no-hash", digest, "--private-key", self.owner_key)[2:])
            # AllOf: the number of members, the members, then each member's proof after its length on 2 bytes
            proof = bytes([2]) + self.members + b"".join(len(s).to_bytes(2, "big") + s for s in (ecdsa, proof))
        # The account has one signer either way: its index, then its proof.
        return "0x" + (prefix + bytes([0]) + proof).hex()


PRE_VERIFICATION_GAS = 450_000
# Empty callData skips execution. Leave the call budget below EntryPoint's unused gas penalty threshold.
UPDATE_CALL_GAS = 30_000


def send(account, what, call_data, verification_gas, call_gas, both, update=b""):
    base_fee = int(cast("basefee", "--rpc-url", RPC))
    priority_fee = GWEI // 10
    max_fee = 2 * base_fee + priority_fee
    print("\n%s\n  signing (%s)..." % (what, "ECDSA and leanSphincs" if both else "leanSphincs alone"), flush=True)
    user_op_hash, packed, fields = account.operation(call_data, verification_gas, call_gas, max_fee, priority_fee,
                                                     both, update)
    print("  userOpHash %s, signature %d bytes" % (user_op_hash, len(fields["signature"]) // 2 - 1))
    relay = account.relay
    # a call of handleOps first: it reverts with the EntryPoint's reason if the operation is not valid
    call(account.entry_point, "handleOps(%s[],address)" % OP, "[%s]" % packed, relay, "--from", relay)

    tx = None
    if BUNDLER:
        answer = rpc(BUNDLER, "eth_sendUserOperation", [fields, account.entry_point])
        if "error" in answer:
            print("  the bundler refuses it: %s" % json.dumps(answer["error"])[:400])
        else:
            print("  accepted by the bundler; waiting for it to be included...", flush=True)
            for _ in range(60):
                time.sleep(5)
                receipt = rpc(BUNDLER, "eth_getUserOperationReceipt", [user_op_hash]).get("result")
                if receipt:
                    tx = receipt["receipt"]["transactionHash"]
                    print("  included by the bundler")
                    break
            else:
                sys.exit("  the bundler did not include it in five minutes")
    if tx is None:
        if int(cast("balance", relay, "--rpc-url", RPC)) < 10**15:
            cast("send", relay, "--value", "2000000000000000", "--private-key", FUNDER_KEY, "--rpc-url", RPC)
        gas = int(cast("estimate", account.entry_point, "handleOps(%s[],address)" % OP, "[%s]" % packed, relay,
                       "--from", relay, "--rpc-url", RPC))
        out = cast("send", account.entry_point, "handleOps(%s[],address)" % OP, "[%s]" % packed, relay,
                   "--private-key", account.relay_key, "--rpc-url", RPC, "--gas-limit", str(gas * 13 // 10), "--json")
        tx = json.loads(out)["transactionHash"]
        print("  sent by handleOps from %s" % relay)

    receipt = json.loads(cast("receipt", tx, "--rpc-url", RPC, "--json"))
    events = [log for log in receipt["logs"] if log["topics"][0] == USER_OPERATION_EVENT and log["topics"][1] == user_op_hash]
    assert int(receipt["status"], 16) == 1 and len(events) == 1, "the transaction has no event of this user operation"
    data = bytes.fromhex(events[0]["data"][2:])
    success, gas_used = int.from_bytes(data[32:64], "big"), int.from_bytes(data[96:128], "big")
    print("  transaction %s (block %d, %d gas)" % (tx, int(receipt["blockNumber"], 16), int(receipt["gasUsed"], 16)))
    cost = int.from_bytes(data[64:96], "big")
    print("  UserOperationEvent: success %s, %d gas charged to the account (%d wei)" % (bool(success), gas_used, cost))
    assert success, "the call of the user operation reverted"
    return tx


def main():
    account = Account()
    funder = cast("wallet", "address", "--private-key", FUNDER_KEY)
    print("account %s (ECDSA key %s, leanSphincs key 0x%s)" % (account.address, account.owner, account.pk.hex()))
    print("EntryPoint %s, bundler: %s" % (account.entry_point, "yes" if BUNDLER else "no"))

    current = account.implementation()
    if current not in (None, account.initial_implementation.lower(), IMPLEMENTATION.lower()):
        sys.exit("unexpected implementation %s" % current)
    if current != IMPLEMENTATION.lower():
        account.activate(current)

    balance = int(cast("balance", account.address, "--rpc-url", RPC))
    if balance < 2 * 10**15:
        cast("send", account.address, "--value", "3000000000000000", "--private-key", FUNDER_KEY, "--rpc-url", RPC)
        print("funded with 0.003 ether")

    recipient = os.environ.get("RECIPIENT") or funder
    pay = cast("calldata", "execute(address,uint256,bytes)", recipient, "100000000000000", "0x")
    if account.hybrid():
        send(account, "2. a payment of 0.0001 ether, with both signatures", pay, 400_000, 150_000, True)
        signers = "[(%s,%s,%s)]" % (account.pq_id, NO_CONFIG, LEAN_SPHINCS)
        digest = call(account.address, "setSignersHash(%s)(bytes32)" % SIGNERS, signers)
        proof = account.pq_proof(digest)
        # Put the proposed signer's proof in a separate transaction to keep the UserOperation below 8 KiB.
        cast("send", account.address, "proveSigners4337(%s,bytes[])" % SIGNERS, signers,
             "[0x%s]" % proof.hex(), "--private-key", FUNDER_KEY, "--rpc-url", RPC)
        # A zero migration target keeps the current implementation. Empty proofs use the staged proof.
        rotate = cast("abi-encode", "rotate(%s,bytes[])" % SIGNERS, signers, "[]")
        send(account, "3. the account replaces its key of both keys with the leanSphincs key", "0x", 499_999,
             UPDATE_CALL_GAS, True, update=bytes(20) + bytes.fromhex(rotate[2:]))
        assert not account.hybrid()
    send(account, "4. a payment of 0.0001 ether with the leanSphincs signature alone", pay, 400_000, 150_000, False)
    print("\nthe signers of the account now: %s" % account.signers())


if __name__ == "__main__":
    main()
