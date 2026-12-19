#!/usr/bin/env python3
"""Deploy and use a wallet through ERC-4337.

    1. both signers authorize deployment and the first payment in one UserOperation
    2. both current signers authorize rotation to leanSPHINCS alone during validation
    3. the account makes a payment with the leanSPHINCS signature alone

Each user operation goes to BUNDLER_URL if set. Otherwise, or if the bundler refuses it,
a throwaway key sends a transaction to EntryPoint.handleOps. This works even when the funder's key has
an EIP-7702 delegation. The leanSPHINCS signatures use the upstream reference signer in
lib/lean-sphincs/evm/sphincs.py (key generation can take several minutes).

    RPC_URL                    the chain
    PRIVATE_KEY                a test key that funds the account and fallback handleOps sender and stages rotation
    UNIVERSAL_ACCOUNT_FACTORY  the UniversalAccountFactory address from Deploy.s.sol
    DEPLOYMENT_NONCE           optional uint256 account index for these keys (defaults to 0)
    BUNDLER_URL                optional ERC-4337 bundler for the wallet's EntryPoint
    E2E_STATE                  optional file of keys, reusable across account indices
    RECIPIENT                  optional payment recipient (defaults to the address of PRIVATE_KEY)

The keys of the account are made on the first run and kept in script/.e2e.json (not committed): throwaway keys of a
test account. Reusing an older seed with the 40-byte profile derives a different key and account address.
Needs Foundry's `cast`.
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
DEPLOYMENT_NONCE = os.environ.get("DEPLOYMENT_NONCE", "0")
BUNDLER = os.environ.get("BUNDLER_URL")
# Deploy.s.sol checks these addresses and their code against DefaultVerifiers.sol.
ECDSA = "0xA4D8b5E9518Aa5969b713bc2d2F61aFA72857C7c"
LEAN_SPHINCS = "0x8B65d154C18d2C7c6657D96aD402AEB2f4F79091"
OP = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
BATCH_MODE = "0x01" + "00" * 31  # ERC-7821 atomic batch without opData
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
        self.implementation = call(FACTORY, "implementation4337()(address)")
        self.entry_point = call(self.implementation, "entryPoint()(address)")
        if call(self.implementation, "supportsExecutionMode(bytes32)(bool)", BATCH_MODE) != "true":
            sys.exit("the wallet does not support ERC-7821 batches without opData")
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
        print("generating the leanSPHINCS key (standard profile)...", flush=True)
        self.pk, self.sk = sphincs.keygen(bytes.fromhex(state["seed"][2:]), sphincs.STANDARD)
        self.initial = "[(%s,%s),(%s,0x%s)]" % (ECDSA, self.owner, LEAN_SPHINCS, self.pk.hex())
        self.address = call(FACTORY, "getAddress((address,bytes)[],uint256)(address)", self.initial, DEPLOYMENT_NONCE)

    def signer_count(self):
        return len(json.loads(call(self.address, "signers()((address,bytes)[])", "--json"))[0])

    def deployed(self):
        code = cast("code", self.address, "--rpc-url", RPC)
        if code == "0x":
            return False
        if code.startswith("0xef01"):
            sys.exit("the account already has a delegation")
        if call(self.address, "implementation()(address)").lower() != self.implementation.lower():
            sys.exit("this address is already in use by a different account")
        return True

    def operation(self, call_data, verification_gas, call_gas, max_fee, priority_fee, both, update=b"", deploy=False):
        """A signed user operation at the account's next nonce, as the tuple `cast` takes and as a bundler takes it."""
        nonce = int(call(self.entry_point, "getNonce(address,uint192)(uint256)", self.address, "0").split()[0])
        fields = dict(sender=self.address, nonce=hex(nonce), callData=call_data, callGasLimit=hex(call_gas),
                      verificationGasLimit=hex(verification_gas), preVerificationGas=hex(PRE_VERIFICATION_GAS),
                      maxFeePerGas=hex(max_fee), maxPriorityFeePerGas=hex(priority_fee))
        # The EntryPoint hashes factory || factoryData. The bundler expects those two fields separately.
        init_code = "0x"
        if deploy:
            fields["factory"] = FACTORY
            fields["factoryData"] = cast("calldata", "create4337((address,bytes)[],uint256)",
                                         self.initial, DEPLOYMENT_NONCE)
            init_code = FACTORY + fields["factoryData"][2:]

        def packed(signature):
            return "(%s,%d,%s,%s,%s,%d,%s,0x,%s)" % (self.address, nonce, init_code, call_data,
                                                      word(verification_gas, call_gas), PRE_VERIFICATION_GAS,
                                                      word(priority_fee, max_fee), signature)

        user_op_hash = call(self.entry_point, "getUserOpHash(%s)(bytes32)" % OP, packed("0x"))
        digest, prefix = user_op_hash, b""
        if update:
            epoch = call(self.address, "updateNonce()(uint256)").split()[0]
            digest = call(self.implementation,
                          "validationUpdateHash(address,uint256,(address,bytes)[],bytes32,bytes)(bytes32)",
                          self.address, epoch, self.initial, user_op_hash, "0x" + update.hex())
            prefix = b"BL01" + len(update).to_bytes(4, "big") + update
        fields["signature"] = self.signatures(digest, both, prefix)
        return user_op_hash, packed(fields["signature"]), fields

    def lean_signature(self, digest):
        # Both account authorizations and proofs of possession sign a 32-byte digest padded to 40 bytes.
        message = bytes.fromhex(digest[2:]) + bytes(8)
        signature = sphincs.sign(self.sk, message)
        if signature is None or not sphincs.verify(self.pk, message, signature):
            sys.exit("leanSPHINCS reference signing failed")
        return signature

    def signatures(self, digest, both, prefix=b""):
        signatures = []
        if both:
            # r || s || v, of the hash itself
            signatures.append(bytes.fromhex(cast("wallet", "sign", "--no-hash", digest,
                                                 "--private-key", self.owner_key)[2:]))
        signatures.append(self.lean_signature(digest))
        # each signature after its length on 2 bytes
        return "0x" + (prefix + b"".join(len(s).to_bytes(2, "big") + s for s in signatures)).hex()


PRE_VERIFICATION_GAS = 450_000
# Empty callData skips execution. Leave the call budget below EntryPoint's unused gas penalty threshold.
UPDATE_CALL_GAS = 30_000


def send(account, what, call_data, verification_gas, call_gas, both, update=b"", deploy=False):
    base_fee = int(cast("basefee", "--rpc-url", RPC))
    priority_fee = GWEI // 10
    max_fee = 2 * base_fee + priority_fee
    print("\n%s\n  signing (%s)..." % (what, "ECDSA and leanSPHINCS" if both else "leanSPHINCS alone"), flush=True)
    user_op_hash, packed, fields = account.operation(call_data, verification_gas, call_gas, max_fee, priority_fee,
                                                     both, update, deploy)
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
    if sphincs.CONTEXT != b"leanSPHINCS:160-v1":
        sys.exit("unexpected leanSPHINCS profile, run git submodule update --init lib/lean-sphincs")
    account = Account()
    funder = cast("wallet", "address", "--private-key", FUNDER_KEY)
    print("account %s at index %s (ECDSA key %s, leanSPHINCS key 0x%s)" %
          (account.address, DEPLOYMENT_NONCE, account.owner, account.pk.hex()))
    print("EntryPoint %s, bundler: %s" % (account.entry_point, "yes" if BUNDLER else "no"))

    deploy = not account.deployed()

    balance = int(cast("balance", account.address, "--rpc-url", RPC))
    if balance < 2 * 10**15:
        cast("send", account.address, "--value", "3000000000000000", "--private-key", FUNDER_KEY, "--rpc-url", RPC)
        print("funded with 0.003 ether")

    recipient = os.environ.get("RECIPIENT") or funder
    calls = cast("abi-encode", "batch((address,uint256,bytes)[])", "[(%s,100000000000000,0x)]" % recipient)
    pay = cast("calldata", "execute(bytes32,bytes)", BATCH_MODE, calls)
    if deploy or account.signer_count() == 2:
        action = "deployment and first payment" if deploy else "payment from the deployed account"
        send(account, "1. " + action, pay, 499_999 if deploy else 400_000, 150_000, True, deploy=deploy)
        if not account.deployed() or account.signer_count() != 2:
            sys.exit("unexpected wallet state after first payment")
        signers = "[(%s,0x%s)]" % (LEAN_SPHINCS, account.pk.hex())
        digest = call(account.address, "setSignersHash((address,bytes)[])(bytes32)", signers)
        proof = account.lean_signature(digest)
        # Put the proposed signer's proof in a separate transaction to keep the UserOperation below 8 KiB.
        cast("send", account.address, "proveSigners4337((address,bytes)[],bytes[])", signers,
             "[0x%s]" % proof.hex(), "--private-key", FUNDER_KEY, "--rpc-url", RPC)
        # A zero migration target keeps the current implementation. Empty proofs use the staged proof.
        rotate = cast("abi-encode", "rotate((address,bytes)[],bytes[])", signers, "[]")
        send(account, "2. the account removes its ECDSA signer", "0x", 499_999, UPDATE_CALL_GAS, True,
             update=bytes(20) + bytes.fromhex(rotate[2:]))
        assert account.signer_count() == 1
    send(account, "3. a payment of 0.0001 ether with the leanSPHINCS signature alone", pay, 400_000, 150_000, False)
    print("\nthe signers of the account now: %s" % call(account.address, "signers()((address,bytes)[])"))


if __name__ == "__main__":
    main()
