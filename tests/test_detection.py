import unittest
from datetime import datetime, timedelta, timezone
from log_analyzer.config import Rules
from log_analyzer.detect import analyze
from log_analyzer.models import Event

BASE = datetime(2026,1,1,10,tzinfo=timezone.utc)
def event(i, minute, user="alex", ip="192.0.2.10", result="failure", base=BASE):
    return Event(str(i),base+timedelta(minutes=minute),user,ip,result,"vpn")

class DetectionTests(unittest.TestCase):
    def test_threshold_inclusive(self):
        alerts=analyze([event(i,i*2.5) for i in range(5)],Rules())
        self.assertEqual([a.rule for a in alerts],["repeated_failures"])
        self.assertEqual(alerts[0].event_count,5)
    def test_below_threshold(self):
        self.assertEqual(analyze([event(i,i) for i in range(4)],Rules()),[])
    def test_expired_window(self):
        self.assertEqual(analyze([event(i,i*3) for i in range(5)],Rules()),[])
    def test_repeated_alert_not_duplicated(self):
        self.assertEqual(len(analyze([event(i,i) for i in range(8)],Rules())),1)
    def test_rearm_after_gap(self):
        attempts=[event(i,i) for i in range(5)]+[event(i+5,i+30) for i in range(5)]
        self.assertEqual(len(analyze(attempts,Rules())),2)
    def test_distinct_ips_not_combined(self):
        self.assertEqual(analyze([event(i,i,ip=f"192.0.2.{i+1}") for i in range(5)],Rules()),[])
    def test_spray_requires_distinct_usernames(self):
        attempts=[event(i,i,user=f"user{i}") for i in range(6)]
        alerts=analyze(attempts,Rules())
        self.assertEqual([a.rule for a in alerts],["password_spray_pattern"])
        self.assertEqual(alerts[0].unique_users,5)
    def test_success_after_failures_and_reset(self):
        attempts=[event(i,i) for i in range(5)]+[event(6,5,result="success"),event(7,6,result="success")]
        self.assertEqual([a.rule for a in analyze(attempts,Rules())],["repeated_failures","success_after_failures"])
    def test_success_outside_window(self):
        attempts=[event(i,i) for i in range(5)]+[event(6,30,result="success")]
        self.assertEqual([a.rule for a in analyze(attempts,Rules())],["repeated_failures"])
    def test_off_hours_boundary(self):
        early=event(1,0,result="success",base=BASE.replace(hour=5,minute=59))
        start=event(2,0,result="success",base=BASE.replace(hour=6))
        end=event(3,0,result="success",base=BASE.replace(hour=22))
        self.assertEqual([a.trigger_event_id for a in analyze([end,start,early],Rules())],["1","3"])
    def test_unsorted_input(self):
        attempts=[event(i,i) for i in range(5)]
        self.assertEqual(analyze(attempts,Rules()),analyze(reversed(attempts),Rules()))
    def test_configurable_threshold(self):
        self.assertEqual(len(analyze([event(i,i) for i in range(3)],Rules(failure_threshold=3))),1)
    def test_invalid_rule_values(self):
        for kwargs in ({"failure_threshold":1},{"failure_window_minutes":0},
                       {"business_start_hour":23},{"spray_user_threshold":True}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):
                Rules(**kwargs)

if __name__=="__main__":
    unittest.main()
