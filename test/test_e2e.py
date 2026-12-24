"""Offline regression checks for the ERC-4337 demo. No RPC, keys or transactions."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

with patch.dict(os.environ, RPC_URL="offline", LEAN_ACCOUNT_FACTORY="unused", PRIVATE_KEY="unused", clear=True):
    from script import e2e


class DemoTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("builtins.print"))

    def test_budget_reserves_payments_and_remaining_prefunds(self):
        fee = 2_100_000_000
        self.assertEqual(e2e.wallet_budget((e2e.ROTATE,), fee, 0), 3_528_000_000_000_000)
        self.assertEqual(e2e.wallet_budget(e2e.DEMO, fee, 10**18), 2 * e2e.PAYMENT)
        self.assertEqual(e2e.wallet_budget(e2e.DEMO[1:], fee, 100), 2_680_000 * fee + e2e.PAYMENT - 100)
        with patch.object(e2e, "cast", return_value="0") as cast:
            with self.assertRaisesRegex(SystemExit, "funding cap"):
                e2e.fund("account", e2e.wallet_budget(e2e.DEMO, fee, 0), 3 * 10**15)
            cast.assert_called_once_with("balance", "account", "--rpc-url", "offline")

    def test_resume_only_after_confirmed_success(self):
        with TemporaryDirectory() as tmp:
            account = SimpleNamespace(address="0x12", entry_point="0x34", progress=Path(tmp) / "progress.json")
            record = {"nonce": 0, "hash": "0xabc", "block": "0x1"}
            account.progress.write_text(json.dumps(record))
            with patch.object(e2e, "call", return_value="0"), patch.object(e2e, "cast") as cast:
                with self.assertRaisesRegex(SystemExit, "Unconfirmed"):
                    e2e.next_step(account)
                cast.assert_not_called()

            for success in (0, 1):
                topics = [e2e.USER_OPERATION_EVENT, record["hash"], "0x" + "12".zfill(64)]
                data = "0x" + "".join("%064x" % x for x in (0, success, 1, 2))
                receipt = dict(status="0x1", blockNumber="0x2", gasUsed="0x2",
                               logs=[dict(address="0x34", topics=topics, data=data)])
                answers = ['[{"transactionHash":"0xdef"}]', json.dumps(receipt)]
                with patch.object(e2e, "call", return_value="1"), patch.object(e2e, "cast", side_effect=answers):
                    if success:
                        self.assertEqual(e2e.next_step(account), 1)
                    else:
                        with self.assertRaisesRegex(SystemExit, "reverted"):
                            e2e.next_step(account)

    def test_restart_skips_completed_payments(self):
        initial = SimpleNamespace(id="key", record="old", pk=b"key")
        new = SimpleNamespace(id="key", record="new", sign=lambda digest: bytes(6772))
        account = SimpleNamespace(initial=initial, next=new, address="account", entry_point="ep", implementation="impl")
        for step, expected in [(1, [1, 2]), (2, [2]), (3, [])]:
            signers = iter([initial, new] if step == 1 else [new])
            account.active_signer = lambda: next(signers)
            with (
                patch.dict(os.environ, clear=True),
                patch.object(e2e, "Account", return_value=account),
                patch.object(e2e, "next_step", return_value=step),
                patch.object(e2e, "cast", return_value="0"),
                patch.object(e2e, "call", side_effect=["key", "key", "0", "digest"]),
                patch.object(e2e, "send") as send,
            ):
                e2e.main()
                self.assertEqual([op.args[4] for op in send.call_args_list], expected)
