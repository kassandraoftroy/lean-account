#!/usr/bin/env python3
"""Deploy and use a wallet through ERC-4337.

    1. one leanSPHINCS signature authorizes deployment and the first payment in one UserOperation
    2. the new key proves possession and the current key authorizes rotation in one UserOperation
    3. the account makes a payment with the new leanSPHINCS key

Rotation carries two leanSPHINCS signatures. Bundling it assumes higher ERC-7562 limits
for operation size and verification gas than the current 8,192 bytes and 500,000 gas.
By default a throwaway key sends a transaction to EntryPoint.handleOps, even when the funder's key has an
EIP-7702 delegation. Set BUNDLER_URL to try a compatible private bundler first, with direct submission
on rejection. The leanSPHINCS signatures use the upstream reference signer in
lib/lean-sphincs/evm/sphincs.py (key generation can take several minutes).

    RPC_URL                    the chain
    PRIVATE_KEY                a test key that funds the account and the handleOps sender
    LEAN_ACCOUNT_FACTORY       the UniversalAccountFactory address from Deploy.s.sol
    DEPLOYMENT_NONCE           optional uint256 account index for these keys (defaults to 0)
    FIRST_WALLET               optional trusted implementation using the same Keystore. Deploy, install it and stop.
    BUNDLER_URL                optional ERC-4337 bundler
    E2E_STATE                  optional file of keys, reusable across account indices
    RECIPIENT                  optional payment recipient (defaults to the address of PRIVATE_KEY)

Both throwaway account keys and the relay key are saved in script/.e2e.json before use.
Choose a fresh E2E_STATE path if you have an older state file. Needs Foundry's `cast`.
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
FACTORY = os.environ.get("LEAN_ACCOUNT_FACTORY") or sys.exit("LEAN_ACCOUNT_FACTORY is not set")
DEPLOYMENT_NONCE = os.environ.get("DEPLOYMENT_NONCE", "0")
BUNDLER = os.environ.get("BUNDLER_URL")
# Deploy.s.sol checks the adapter address and code against DefaultAuthenticators.sol.
LEAN_SPHINCS = "0xA50488c9FA95eE1d2f622B81FEB64196633C3Baa"
# Changing the authenticator changes the predicted account even for the same public key.
STATE_PROFILE = f"universal-account:keystore:leanSPHINCS:160-v1:{LEAN_SPHINCS}"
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


class Signer:
    def __init__(self, seed):
        self.pk, self.sk = sphincs.keygen(bytes.fromhex(seed), sphincs.STANDARD)
        self.id = "0x" + sphincs.keccak256(self.pk).hex()
        self.record = "(%s,0x%s)" % (LEAN_SPHINCS, self.pk.hex())

    def sign(self, digest):
        message = bytes.fromhex(digest[2:]) + bytes(8)
        signature = sphincs.sign(self.sk, message)
        if signature is None or not sphincs.verify(self.pk, message, signature):
            sys.exit("leanSPHINCS reference signing failed")
        return signature


class Account:
    def __init__(self):
        self.implementation = call(FACTORY, "implementation()(address)")
        self.keystore = call(self.implementation, "keystore()(address)")
        self.entry_point = call(self.implementation, "entryPoint()(address)")
        if cast("code", self.entry_point, "--rpc-url", RPC) == "0x":
            sys.exit("this chain has no EntryPoint v0.9")
        if call(self.implementation, "supportsExecutionMode(bytes32)(bool)", BATCH_MODE) != "true":
            sys.exit("the wallet does not support ERC-7821 batches without opData")
        if os.path.exists(STATE):
            with open(STATE) as f:
                state = json.load(f)
            if state.get("profile") != STATE_PROFILE:
                sys.exit("incompatible account state file. Set E2E_STATE to a new path and keep the old keys.")
        else:
            state = dict(profile=STATE_PROFILE, seed=os.urandom(32).hex(), nextSeed=os.urandom(32).hex(),
                         relayKey="0x" + os.urandom(32).hex())
            with open(STATE, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as f:
                json.dump(state, f)
        self.relay_key = state["relayKey"]
        self.relay = cast("wallet", "address", "--private-key", self.relay_key)
        print("generating both leanSPHINCS keys (standard profile)...", flush=True)
        self.initial = Signer(state["seed"])
        self.next = Signer(state["nextSeed"])
        if self.initial.pk == self.next.pk:
            sys.exit("rotation requires a different key")
        self.address = call(FACTORY, "getAddress((address,bytes),uint256)(address)",
                            self.initial.record, DEPLOYMENT_NONCE)

    def active_signer(self):
        code = cast("code", self.address, "--rpc-url", RPC)
        if code == "0x":
            return None
        if code.startswith("0xef01"):
            sys.exit("the account already has a delegation")
        if call(self.address, "implementation()(address)").lower() != self.implementation.lower():
            sys.exit("this address is already in use by a different account")
        return self.registered_signer()

    def registered_signer(self):
        counts = json.loads(call(self.keystore, "signerCount(address)(uint256,uint256)", self.address, "--json"))
        if tuple(map(int, counts)) != (1, 1):
            sys.exit("expected exactly one full key and no other Keystore rows")
        for signer in (self.initial, self.next):
            config, authenticator = json.loads(call(self.keystore, "signer(address,bytes32)(bytes12,address)",
                                                    self.address, signer.id, "--json"))
            if int(config, 16) == 0 and authenticator.lower() == LEAN_SPHINCS.lower():
                return signer
        sys.exit("the active signer does not match the saved keys")

    def operation(self, signer, call_data, max_fee, priority_fee, update=b"", deploy=False):
        """A signed user operation at the account's next nonce, as the tuple `cast` takes and as a bundler takes it."""
        nonce = int(call(self.entry_point, "getNonce(address,uint192)(uint256)", self.address, "0").split()[0])
        # A BL01 update has a 20-byte migration target followed by an optional rotation.
        if len(update) > 20:
            verification_gas, pre_verification_gas = 900_000, 750_000
        else:
            verification_gas = 499_999 if deploy or update else 400_000
            pre_verification_gas = 450_000
        call_gas = 30_000 if call_data == "0x" else 150_000
        fields = dict(sender=self.address, nonce=hex(nonce), callData=call_data, callGasLimit=hex(call_gas),
                      verificationGasLimit=hex(verification_gas), preVerificationGas=hex(pre_verification_gas),
                      maxFeePerGas=hex(max_fee), maxPriorityFeePerGas=hex(priority_fee))
        # The EntryPoint hashes factory || factoryData. The bundler expects those two fields separately.
        init_code = "0x"
        if deploy:
            fields["factory"] = FACTORY
            fields["factoryData"] = cast("calldata", "createAccount((address,bytes),uint256)",
                                         self.initial.record, DEPLOYMENT_NONCE)
            init_code = FACTORY + fields["factoryData"][2:]

        def packed(signature):
            return "(%s,%d,%s,%s,%s,%d,%s,0x,%s)" % (self.address, nonce, init_code, call_data,
                                                      word(verification_gas, call_gas), pre_verification_gas,
                                                      word(priority_fee, max_fee), signature)

        user_op_hash = call(self.entry_point, "getUserOpHash(%s)(bytes32)" % OP, packed("0x"))
        digest, prefix = user_op_hash, b""
        if update:
            # The counterfactual proxy starts with the initial signer and update nonce zero.
            epoch = "0" if deploy else call(self.address, "updateNonce()(uint256)").split()[0]
            digest = call(self.implementation,
                          "validationUpdateHash(address,uint256,bytes32,address,bytes32,bytes)(bytes32)",
                          self.address, epoch, signer.id, LEAN_SPHINCS, user_op_hash, "0x" + update.hex())
            prefix = bytes(20) + b"BL01" + len(update).to_bytes(4, "big") + update + bytes.fromhex(signer.id[2:])
        auth = bytes.fromhex(LEAN_SPHINCS[2:]) + signer.pk + signer.sign(digest)
        fields["signature"] = "0x" + (prefix + auth).hex()
        return user_op_hash, packed(fields["signature"]), fields


def send(account, signer, what, call_data, update=b"", deploy=False):
    base_fee = int(cast("basefee", "--rpc-url", RPC))
    priority_fee = GWEI // 10
    max_fee = 2 * base_fee + priority_fee
    print("\n%s\n  signing..." % what, flush=True)
    user_op_hash, packed, fields = account.operation(signer, call_data, max_fee, priority_fee, update, deploy)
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
    events = [log for log in receipt["logs"] if log["address"].lower() == account.entry_point.lower()
              and log["topics"][:2] == [USER_OPERATION_EVENT, user_op_hash]]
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
    print("account %s at index %s (initial leanSPHINCS key 0x%s)" %
          (account.address, DEPLOYMENT_NONCE, account.initial.pk.hex()))
    print("EntryPoint %s, bundler: %s" % (account.entry_point, "yes" if BUNDLER else "no"))

    current = account.active_signer()
    # Check the IDs derived from both public keys before funding the predicted address.
    check = "checkSigner((address,bytes))(bytes32)"
    for signer in (account.initial, account.next):
        if call(account.implementation, check, signer.record).lower() != signer.id:
            sys.exit("unexpected leanSPHINCS key ID")
    target = os.environ.get("FIRST_WALLET")
    if target:
        if current is not None:
            sys.exit("FIRST_WALLET requires an undeployed account")
        target = cast("to-check-sum-address", target)
        if target.lower() == account.implementation.lower():
            sys.exit("the factory already installs this wallet by default")
        if call(target, "implementation()(address)").lower() != target.lower():
            sys.exit("FIRST_WALLET must be a direct implementation")
        if call(target, "keystore()(address)").lower() != account.keystore.lower():
            sys.exit("FIRST_WALLET uses a different Keystore")

    balance = int(cast("balance", account.address, "--rpc-url", RPC))
    if balance < 2 * 10**15:
        cast("send", account.address, "--value", "3000000000000000", "--private-key", FUNDER_KEY, "--rpc-url", RPC)
        print("funded with 0.003 ether")

    if target:
        # A portable wallet may have its own execution and rotation interfaces.
        send(account, account.initial, "deploy and install " + target, "0x",
             update=bytes.fromhex(target[2:]), deploy=True)
        installed = cast("implementation", account.address, "--rpc-url", RPC)
        if installed.lower() != target.lower():
            sys.exit("unexpected ERC-1967 implementation after deployment")
        if account.registered_signer() is not account.initial:
            sys.exit("migration changed the initial key")
        print("installed %s at %s" % (target, account.address))
        return

    recipient = os.environ.get("RECIPIENT") or funder
    calls = cast("abi-encode", "batch((address,uint256,bytes)[])", "[(%s,100000000000000,0x)]" % recipient)
    pay = cast("calldata", "execute(bytes32,bytes)", BATCH_MODE, calls)
    if current is not account.next:
        action = "deployment and first payment" if current is None else "payment from the deployed account"
        send(account, account.initial, "1. " + action, pay, deploy=current is None)
        if account.active_signer() is not account.initial:
            sys.exit("unexpected signer after first payment")

        # The current key signs the update including the new key's proof.
        digest = call(account.address, "setSignerHash((address,bytes))(bytes32)", account.next.record)
        proof = account.next.sign(digest)
        rotate = cast("abi-encode", "rotate((address,bytes),bytes)", account.next.record, "0x" + proof.hex())
        # A zero migration target keeps the current implementation.
        send(account, account.initial, "2. rotate the leanSPHINCS key", "0x",
             update=bytes(20) + bytes.fromhex(rotate[2:]))
        if account.active_signer() is not account.next:
            sys.exit("rotation did not activate the next key")
    send(account, account.next, "3. a payment of 0.0001 ether with the new key", pay)
    print("\nthe active signer is %s" % account.next.record)


if __name__ == "__main__":
    main()
