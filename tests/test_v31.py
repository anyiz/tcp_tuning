"""Offline tests for the modules actually shipped in tcp.sh. No root needed."""

import ast
import hashlib
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch


def setUpModule():
    global temp, probe, ad
    temp = tempfile.TemporaryDirectory()
    folder = Path(temp.name)
    data = (Path(__file__).resolve().parents[1] / "tcp.sh").read_bytes()
    for name in ("core", "duplex", "compare", "shaper", "adaptive", "probe", "menu"):
        tag = b"PY_" + name.upper().encode()
        src = data.split(b"<<'" + tag + b"'\n")[1].split(b"\n" + tag + b"\n")[0] + b"\n"
        if hashlib.sha256(src).hexdigest().encode() not in data:
            raise AssertionError("checksum mismatch: " + name)
        ast.parse(src, feature_version=(3, 9))
        (folder / (name + ".py")).write_bytes(src)
    if sys.platform == "win32":
        sys.modules.setdefault("fcntl", types.ModuleType("fcntl"))
    sys.path.insert(0, temp.name)
    import probe
    import adaptive as ad


def tearDownModule():
    temp.cleanup()


def row(rate, **kwargs):
    return dict(
        dict(
            size=8388608,
            sec=0.6,
            mbps=rate,
            segs=5000,
            rtt=160,
            pct=0.1,
            wnd=0,
            cc="bbr",
        ),
        **kwargs,
    )


class Decisions(unittest.TestCase):
    def test_budget(self):
        for cap in probe.CAPS:
            for streams in (1, 2):

                def cost(*args):
                    return probe.quota(cap, streams, *args) * streams * probe.BLOCK

                self.assertLessEqual(16 * cost(), cap * probe.MIB)
                self.assertLessEqual(
                    3 * cost(True, True) + 6 * cost(True, False), cap * probe.MIB
                )

    def test_repeat_and_regressions(self):
        self.assertTrue(probe.better(row(100), row(112), row(110), row(101)))
        for bad in [
            row(102),
            row(130),
            row(111, sec=0.08),
            row(110, pct=0.5),
            row(111, rtt=201),
            row(110, segs=10),
        ]:
            self.assertFalse(probe.better(row(100), bad, row(110), row(101)))

    def test_real_link_vetoes(self):
        self.assertFalse(
            ad.unchanged(row(164.904, rtt=167.169), row(189.307, rtt=201.24))
        )
        self.assertFalse(
            ad.unchanged(row(800.191, rtt=1.549), row(906.251, rtt=25.931))
        )

    def test_require_gain_in_changed_direction(self):
        base, multi = [row(100), row(80)], [row(180), row(160)]
        one, two = [row(112), row(81)], [row(190), row(161)]
        self.assertTrue(ad.buffer_ok(base, multi, one, two, one, directions=[0]))
        self.assertFalse(ad.buffer_ok(base, multi, one, two, one, directions=[1]))
        self.assertFalse(ad.buffer_ok(base, multi, one, [row(190), row(150)], one))

    def test_adaptive_two_stream_trigger(self):
        for high, wnd, expected in [(True, 0, 2), (False, 15, 2), (False, 0, 0)]:
            link = types.SimpleNamespace(
                relay=True,
                exchange=lambda **kw: dict(cc="bbr", high=False, allow=False),
                sample=lambda *args: row(100, wnd=wnd),
            )
            _, multi, winners = probe.duel(link, "bbr", False, high)
            self.assertEqual(len(multi), expected)
            self.assertEqual(winners, [None, None])

    def test_route_commit_or_restore(self):
        for speed, expect in [(112, True), (90, False), (None, False)]:
            link = types.SimpleNamespace(
                peer="192.0.2.10",
                relay=True,
                remote_legacy=False,
                cap=512,
                health=lambda: None,
                exchange=lambda **kw: dict(
                    done=True, passed=True, change=False, buffer=False
                ),
            )

            def sample(down, *args):
                if speed is None:
                    raise ConnectionError()
                return row(100) if down else row(speed, cc="cubic")

            link.sample = sample
            result = {"summary": []}
            with (
                patch.object(ad, "db", return_value={}),
                patch.object(ad, "eligible", return_value={"peer": link.peer}),
                patch.object(ad.c, "val", return_value="bbr cubic"),
                patch.object(ad.shaper, "records", return_value={}),
                patch.object(
                    probe,
                    "duel",
                    return_value=([row(100), row(100)], [], [None, "cubic"]),
                ),
                patch.object(ad, "arm", return_value="id"),
                patch.object(ad, "apply"),
                patch.object(ad.c, "verify"),
                patch.object(ad, "finish") as finish,
            ):
                if speed is None:
                    with self.assertRaises(ConnectionError):
                        ad.session(link, result, {"ms": 1})
                else:
                    ad.session(link, result, {"ms": 1})
                if expect:
                    finish.assert_called_once_with("id", True)
                else:
                    finish.assert_called_once_with("id")


if __name__ == "__main__":
    unittest.main()
