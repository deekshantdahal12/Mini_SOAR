import contextlib
import io
import unittest
from unittest.mock import Mock

import requests

from mini_soar import MiniSOAR, parse_eml


def reply(status=200, data=None):
    response = Mock(status_code=status)
    response.json.return_value = {"data": data}
    return response


def ip_data(score):
    return reply(data={"abuseConfidenceScore": score, "totalReports": 9, "countryCode": "DE"})


def url_data(malicious):
    return reply(data={"attributes": {"last_analysis_stats": {"malicious": malicious, "harmless": 60}}})


def run(responses, ip=None, urls=(), sleep=None, **keys):
    session = Mock(get=Mock(side_effect=responses))
    keys = keys or {"vt_key": "x", "abuse_key": "y"}
    soar = MiniSOAR(session=session, sleep=sleep or Mock(), **keys)
    with contextlib.redirect_stdout(io.StringIO()):
        return soar.run(ip, urls)


class PlaybookTests(unittest.TestCase):
    def test_bad_ip_and_url_is_high(self):
        case = run([ip_data(100), url_data(10)], "185.220.101.45", ["http://a.test"])
        self.assertEqual((case["risk_score"], case["risk_level"]), (80, "HIGH"))

    def test_score_is_capped(self):
        case = run([url_data(9)] * 4, urls=[f"http://{n}.test" for n in range(4)])
        self.assertEqual(case["risk_score"], 100)

    def test_clean_is_low(self):
        self.assertEqual(run([ip_data(0)], "8.8.8.8")["risk_level"], "LOW")

    def test_failures_are_never_low_risk(self):
        for bad in (reply(401), reply(429), reply(404), requests.ConnectionError()):
            self.assertEqual(run([bad], urls=["http://a.test"])["risk_level"], "INCONCLUSIVE")

    def test_missing_key_is_inconclusive(self):
        case = run([], "8.8.8.8", vt_key=None, abuse_key=None)
        self.assertEqual(case["risk_level"], "INCONCLUSIVE")

    def test_private_ip_is_not_sent(self):
        self.assertEqual(run([], "192.168.1.4")["findings"][0]["severity"], "INFO")

    def test_waits_only_for_long_url_lists(self):
        sleep = Mock()
        run([url_data(0)] * 6, urls=[f"http://{n}.test" for n in range(6)], sleep=sleep)
        self.assertEqual(sleep.call_count, 5)

    def test_parse_eml(self):
        raw = (b"Received: from x (10.0.0.1) by mx\r\nReceived: from evil (185.220.101.45) by mx\r\n"
               b"From: a@b.com\r\nContent-Type: text/html\r\n\r\n"
               b'<a href="http://evil.test/login">x</a> http://evil.test/login.')
        self.assertEqual(parse_eml(raw), ("185.220.101.45", ["http://evil.test/login"]))


if __name__ == "__main__":
    unittest.main()
