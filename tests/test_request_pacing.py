"""Request pacing: the scan must be able to slow down on demand.

Every phase fetches through ``core.url_policy.safe_get``. Until now the only
throttle was a hardcoded ``time.sleep(0.05)`` inside the fuzz loop -- which
(a) did nothing for the other phases, (b) paced every target identically, and
(c) could not be raised for a fragile production host without editing source.

The operator knob is ``--rps`` (requests per second, per host). These tests pin
the arithmetic and the honesty of the limit: an "rps of 2" that still bursts
requests is worse than no limit at all, because an operator will trust it.
"""
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import url_policy


class RpsLimitTest(unittest.TestCase):
    def setUp(self):
        self._env = mock.patch.dict(os.environ, {"SCRIPTSENTRY_CRAWL_DELAY_MS": "0"})
        self._env.start()
        self.addCleanup(self._env.stop)
        url_policy.reset_politeness()

    def tearDown(self):
        url_policy.reset_politeness()

    def test_rps_converts_to_a_per_request_interval(self):
        self.assertAlmostEqual(0.5, url_policy.rps_to_interval(2), places=6)
        self.assertAlmostEqual(0.1, url_policy.rps_to_interval(10), places=6)
        self.assertAlmostEqual(0.01, url_policy.rps_to_interval(100), places=6)

    def test_rps_zero_or_none_means_unlimited(self):
        self.assertEqual(0.0, url_policy.rps_to_interval(0))
        self.assertEqual(0.0, url_policy.rps_to_interval(None))
        self.assertEqual(0.0, url_policy.rps_to_interval(-5))

    def test_absurd_rps_is_clamped(self):
        """A typo (--rps 999999) must not become an accidental flood.

        The floor is a real interval, not zero: "as fast as possible" is what
        crashed the target in the first place.
        """
        self.assertGreaterEqual(url_policy.rps_to_interval(10_000_000), url_policy.MIN_REQUEST_INTERVAL)

    def test_rps_env_var_is_honoured(self):
        with mock.patch.dict(os.environ, {"SCRIPTSENTRY_RPS": "4"}):
            self.assertAlmostEqual(0.25, url_policy.crawl_delay_seconds(), places=6)

    def test_explicit_delay_wins_over_rps(self):
        """A millisecond delay is the more precise instruction."""
        with mock.patch.dict(os.environ, {
            "SCRIPTSENTRY_CRAWL_DELAY_MS": "750",
            "SCRIPTSENTRY_RPS": "100",
        }):
            self.assertAlmostEqual(0.75, url_policy.crawl_delay_seconds(), places=6)

    def test_interval_is_per_host(self):
        sleeps = []
        clock = iter([100.0, 100.0, 100.0, 100.0])
        with mock.patch.object(url_policy.time, "monotonic", side_effect=lambda: next(clock)), \
                mock.patch.object(url_policy.time, "sleep", side_effect=sleeps.append):
            url_policy.politeness_wait("https://a.example.com/1", delay=0.5)
            url_policy.politeness_wait("https://a.example.com/2", delay=0.5)   # paced
            url_policy.politeness_wait("https://b.example.com/1", delay=0.5)   # other host
        self.assertEqual(1, len(sleeps), "only the same host should be paced")
        self.assertAlmostEqual(0.5, sleeps[0], places=3)

    def test_requests_are_spaced_not_batched(self):
        """The regression that matters: 3 quick requests at 2 rps need 1s total."""
        sleeps = []
        wall = {"t": 0.0}

        def fake_sleep(seconds):
            sleeps.append(seconds)
            wall["t"] += seconds

        with mock.patch.object(url_policy.time, "monotonic", side_effect=lambda: wall["t"]), \
                mock.patch.object(url_policy.time, "sleep", side_effect=fake_sleep):
            for _ in range(3):
                url_policy.politeness_wait("https://a.example.com/x", delay=0.5)
        # First request is free; the next two wait one interval each.
        self.assertEqual(2, len(sleeps))
        for waited in sleeps:
            self.assertAlmostEqual(0.5, waited, places=3)

    def test_safe_get_uses_the_limit(self):
        """The limiter must sit where the requests actually go."""
        calls = []
        with mock.patch.object(url_policy, "politeness_wait",
                               side_effect=lambda url, **kw: calls.append(url)), \
                mock.patch.object(url_policy, "_resolved_addresses",
                                  return_value=["93.184.216.34"]), \
                mock.patch.object(url_policy, "requests",
                                  mock.Mock(Session=mock.Mock(return_value=mock.Mock(
                                      get=mock.Mock(return_value=mock.Mock(
                                          status_code=200, is_redirect=False,
                                          headers={}, url="https://example.com/")))))):
            url_policy.safe_get("https://example.com/", timeout=1)
        self.assertEqual(["https://example.com/"], calls)


class FirstRequestTest(unittest.TestCase):
    """The first request to a host must never sleep.

    ``time.monotonic()`` is system uptime on Linux. Defaulting "no previous
    request" to 0.0 looked like a request that had just happened whenever the
    machine had been up for less than one interval -- so a freshly booted
    machine paid a full delay before its very first request.
    """

    def setUp(self):
        self._env = mock.patch.dict(os.environ, {"SCRIPTSENTRY_CRAWL_DELAY_MS": "0"})
        self._env.start()
        self.addCleanup(self._env.stop)
        url_policy.reset_politeness()

    def tearDown(self):
        url_policy.reset_politeness()

    def test_first_request_is_not_delayed_on_a_young_clock(self):
        sleeps = []
        with mock.patch.object(url_policy.time, "monotonic", return_value=0.001), \
                mock.patch.object(url_policy.time, "sleep", side_effect=sleeps.append):
            url_policy.politeness_wait("https://a.example.com/1", delay=0.5)
        self.assertEqual([], sleeps, "the first request must not wait")


class ScanLevelPacingTest(unittest.TestCase):
    """A per-scan limit must apply to every phase and never outlive the scan."""

    def setUp(self):
        self._env = mock.patch.dict(os.environ, {
            "SCRIPTSENTRY_CRAWL_DELAY_MS": "0",
            "SCRIPTSENTRY_ALLOW_PRIVATE_TARGETS": "1",
        })
        self._env.start()
        self.addCleanup(self._env.stop)
        url_policy.reset_politeness()

    def tearDown(self):
        url_policy.reset_politeness()

    def test_per_scan_rps_reaches_the_boundary(self):
        """Not just the fuzzer: the vuln scanner paced too.

        Measured before the fix: a vuln-only scan with rps=20 finished in
        0.1s because only the fuzz phase ever read the limit.
        """
        from core import vapt_service
        seen = []
        real = vapt_service._run_vapt_phases

        def spy(**kwargs):
            seen.append(url_policy.scan_delay())
            return real(**kwargs)

        with mock.patch.object(vapt_service, "_run_vapt_phases", side_effect=spy), \
                mock.patch.object(vapt_service, "_phase_reporter",
                                  return_value=lambda *a, **k: None):
            vapt_service.run_vapt("http://127.0.0.1:1", scan_type="vuln",
                                  profile="fast", rps=10)
        self.assertEqual([0.1], seen, "the scan's limit was not pinned")

    def test_the_limit_is_cleared_afterwards(self):
        from core import vapt_service
        with mock.patch.object(vapt_service, "_run_vapt_phases", return_value={}), \
                mock.patch.object(vapt_service, "_phase_reporter",
                                  return_value=lambda *a, **k: None):
            vapt_service.run_vapt("http://127.0.0.1:1", scan_type="vuln",
                                  profile="fast", rps=2)
        self.assertIsNone(url_policy.scan_delay(),
                          "the scan left its limit pinned for the next caller")

    def test_the_limit_is_cleared_even_when_the_scan_raises(self):
        from core import vapt_service
        with mock.patch.object(vapt_service, "_run_vapt_phases",
                               side_effect=RuntimeError("Scan canceled")), \
                mock.patch.object(vapt_service, "_phase_reporter",
                                  return_value=lambda *a, **k: None), self.assertRaises(RuntimeError):
            vapt_service.run_vapt("http://127.0.0.1:1", scan_type="vuln",
                                  profile="fast", rps=2)
        self.assertIsNone(url_policy.scan_delay())

    def test_a_concurrent_scan_cannot_steal_the_limit(self):
        """Two jobs in two threads keep their own pacing.

        Tests the mechanism directly (the thread-local) rather than patching
        the module: ``mock.patch.object`` is process-global, so two threads
        patching the same attribute would clobber each other and the test
        would be measuring mock interference, not pacing isolation.
        """
        import threading
        seen = {}

        def worker(name, rps):
            from core.url_policy import rps_to_interval, set_scan_delay
            set_scan_delay(rps_to_interval(rps))
            try:
                time.sleep(0.05)  # let the other thread set its own limit
                seen[name] = url_policy.scan_delay()
            finally:
                set_scan_delay(None)

        threads = [threading.Thread(target=worker, args=("slow", 2)),
                   threading.Thread(target=worker, args=("fast", 50))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertAlmostEqual(0.5, seen["slow"], places=6)
        self.assertAlmostEqual(0.02, seen["fast"], places=6)


class ConcurrencySafetyTest(unittest.TestCase):
    """The limiter is shared; two threads must not both think it is their turn."""

    def setUp(self):
        url_policy.reset_politeness()

    def tearDown(self):
        url_policy.reset_politeness()

    def test_two_threads_cannot_share_one_slot(self):
        stamps = []
        lock = threading.Lock()

        def worker():
            url_policy.politeness_wait("https://a.example.com/x", delay=0.05)
            with lock:
                stamps.append(time.monotonic())

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(2, len(stamps))
        self.assertGreaterEqual(abs(stamps[0] - stamps[1]), 0.04,
                                "two requests were released into the same slot")


if __name__ == "__main__":
    unittest.main()
