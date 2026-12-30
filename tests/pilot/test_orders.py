"""Synthetic checks for the #8 offline reader and its cumulative time budget."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline_orders import stop_time
from order_card import lookup

CARD = """# Superloop 3.27 · 入口关闭，仅可查询
窗口 demo · 事件 9 · 执行位 空闲 · 队列 []
J001「project_pure」 已成功 v3 · 当前 无 · 下步 无 · 已验收 1/1 · 回执 OK-demo-J001-S1-T1 · 已计量 10 token
J002「project_pure」 待复核 v3 · 当前 无 · 下步 未变 · 已验收 0/1 · 回执 无 · 已计量 0 token
## 最近投递结果，原请求答复不代表当前状态
b 已受理 J002 v1 · b.txt
a 已受理 J001 v1 · a.txt
"""


class OrderChecks(unittest.TestCase):
    def test_same_name_different_outcomes(self):
        delivered = lookup(CARD, "demo", 9, "J001")
        blocked = lookup(CARD, "demo", 9, "J002")
        self.assertEqual(delivered["label"], "已成功")
        self.assertEqual(blocked["label"], "待复核")
        self.assertEqual(blocked["receipt"], "无")
        self.assertTrue(blocked["arrival"].startswith("b 已受理 "))

    def test_misleading_or_ambiguous_card_is_rejected(self):
        for bad in ("", CARD.replace("J001-S1", "J002-S1"), CARD.replace("回执 OK", "回执 无 · 回执 OK"),
                    CARD.replace("J002", "J001"), CARD.replace("a 已受理", "a 已拒绝"),
                    CARD.replace("project_pure", "project_web")):
            with self.assertRaises(ValueError):
                lookup(bad, "demo", 9, "J001")

    def test_stop_before_cleanup_margin_across_retries(self):
        with patch("time.monotonic", return_value=20), patch("time.time", return_value=10000):
            self.assertEqual(stop_time(11800), 1820)
            self.assertEqual(stop_time(10241), 261)
            with self.assertRaises(ValueError):
                stop_time(11801)
        with patch("time.monotonic", return_value=25), patch("time.time", return_value=10005):
            for deadline in (9999, 10241, 10245):
                with self.assertRaises(TimeoutError):
                    stop_time(deadline)
