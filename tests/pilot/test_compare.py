import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compare import clock_bounds, compare, stages, writer_sample


class Trial(unittest.TestCase):
    def test_split_turns_cannot_move_costs_across_wake(self):
        def usage(n):
            return dict(input_tokens=n*8, output_tokens=n, cached_input_tokens=n*3)

        lead = dict(started_ns=1_000_000, ended_ns=3_000_000, usage=usage(5),
                    dispatch_stage_count=2, dispatch=dict(usage=usage(2)), review=dict(usage=usage(3)),
                    leader_stages=[dict(usage(1), stage=name, at_ns=2_000_000+i)
                                   for i, name in enumerate(["delegate", "final", "diff", "public", "final"])])
        self.assertEqual(len(stages(lead)), 5)
        for change in (dict(dispatch_stage_count=1), dict(dispatch_stage_count=None),
                       dict(dispatch=dict(usage=usage(1)), review=dict(usage=usage(4)))):
            with self.assertRaises(ValueError):
                stages(dict(lead, **change))

    def test_queue_interval_uses_each_endpoint_clock(self):
        begin = dict(wall_ns=100_000_000, mono_ns=0)
        end = dict(start_ns=1_000_000, elapsed_ns=500_000_000, mono_ns=504_000_000, wall_ns=684_000_000)
        self.assertEqual(clock_bounds(begin, end, 101_000, 680_000), 80)
        self.assertEqual(clock_bounds(begin, dict(end, wall_ns=524_000_000), 101_000, 520_000), -80)
        for a, b in [(100_999, 680_000), (101_000, 681_001), (300_000, 200_000)]:
            with self.assertRaises(ValueError):
                clock_bounds(begin, end, a, b)
        with self.assertRaises(ValueError):
            clock_bounds(begin, dict(end, elapsed_ns=600_000_000), 101_000, 680_000)

    def test_only_reconciled_author_messages_count(self):
        usage = dict(input_tokens=250, output_tokens=10, cache_creation_input_tokens=0,
                     cache_read_input_tokens=128)
        writer = dict(usage=usage, started_ns=1200, ended_ns=2300, writer_closed=True, writer_verified=True,
                      call_id="call", operation_id="op", model="deepseek-v4.1-flash",
                      requested_model="deepseek-v4.1-flash", policy_ref="policy", prompt_sha256="task")
        call = dict(call_id="call", operation_id="op", result=dict(writer=writer))
        role = dict(input=250, output=10, tokens=260, us=1, cache_create=0, cache_read=128)
        part = dict(run="run", roles=dict(author=role), writer_messages=[250],
                    writer_sum_matches=True, writer_duplicate=0)
        event = dict(type="assistant", message_id_sha256="id", usage=usage)
        meter = dict(call_id="call", state="final", counts=dict(result=1, duplicate=0),
                     usage=usage, observations=[event])

        def sample(**change):
            files = {"runs/run/vault/written.json": json.dumps(writer),
                     "runs/run/vault/buddy-meter.json": json.dumps(dict(meter, **change))}
            return writer_sample(files, part, call, {"observations": []})

        self.assertEqual(sample()["inputs"], [250])
        for change in (dict(state="partial"), dict(call_id="other"), dict(observations=[]),
                       dict(counts=dict(result=1, duplicate=1)), dict(observations=[event, event]),
                       dict(observations=[dict(event, usage=dict(usage, output_tokens=9))])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                sample(**change)

    def test_pair_before_taking_median(self):
        def samples(values):
            return {(n, "pure", m): dict(tokens=v) for n, pair in enumerate(values)
                    for m, v in zip("AB", pair)}
        before = samples([(1, 51), (100, 101), (300, 350)])
        after = samples([(2, 3), (60, 100), (80, 130)])
        metric = compare(before, after)["tokens"]
        self.assertEqual(metric["before"]["B-A"]["median"], 50)
        self.assertEqual(metric["after"]["B-A"]["median"], 40)
        self.assertEqual(metric["change"]["B-A"]["median"], 0)
        self.assertEqual(metric["change"]["B-A"]["negative"], 1)

    def test_incomplete_or_misattributed_observations_do_not_count(self):
        row = dict(input_tokens=8, output_tokens=1, cached_input_tokens=3)
        lead = dict(started_ns=1_000_000, ended_ns=3_000_000,
                    usage={k: 4*v for k, v in row.items()},
                    leader_stages=[dict(row, stage=name, at_ns=2_000_000+i)
                                   for i, name in enumerate(["delegate", "diff", "public", "final"])])
        self.assertEqual(len(stages(lead)), 4)
        for bad in (None, lead["leader_stages"][:-1], list(reversed(lead["leader_stages"]))):
            with self.assertRaises(ValueError):
                stages(dict(lead, leader_stages=bad))
        lead["leader_stages"][0]["input_tokens"] += 1
        with self.assertRaises(ValueError):
            stages(lead)
