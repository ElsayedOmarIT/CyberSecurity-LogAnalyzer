"""Sliding-window rules applied to already collected authentication events."""
from collections import defaultdict, deque
from datetime import timedelta
from .models import Alert

def evict(window, now, minutes):
    boundary = now - timedelta(minutes=minutes)
    while window and window[0].timestamp < boundary:
        window.popleft()

def make_alert(rule, severity, trigger, evidence, username):
    records = list(evidence)
    return Alert(rule, severity, trigger.timestamp, trigger.source_ip, username,
                 len(records), len({event.username for event in records}),
                 records[0].timestamp, records[-1].timestamp, trigger.event_id)

def analyze(events, rules):
    failures = defaultdict(deque)
    sprays = defaultdict(deque)
    recoveries = defaultdict(deque)
    alerts = []
    for event in sorted(events, key=lambda item: (item.timestamp, item.event_id)):
        pair = (event.source_ip, event.username)
        failed = failures[pair]
        recovery = recoveries[pair]
        spray = sprays[event.source_ip]
        evict(failed, event.timestamp, rules.failure_window_minutes)
        evict(recovery, event.timestamp, rules.recovery_window_minutes)
        evict(spray, event.timestamp, rules.spray_window_minutes)
        if event.result == "failure":
            before = len(failed)
            failed.append(event)
            recovery.append(event)
            if before < rules.failure_threshold <= len(failed):
                alerts.append(make_alert("repeated_failures", "medium", event, failed, event.username))
            before_users = len({item.username for item in spray})
            spray.append(event)
            after_users = len({item.username for item in spray})
            if before_users < rules.spray_user_threshold <= after_users:
                alerts.append(make_alert("password_spray_pattern", "high", event, spray, None))
        elif event.result == "success":
            if len(recovery) >= rules.recovery_failure_threshold:
                alerts.append(make_alert("success_after_failures", "high", event,
                                         [*recovery, event], event.username))
            # A success closes the failure sequence for this account and source.
            failed.clear()
            recovery.clear()
            if not rules.business_start_hour <= event.timestamp.hour < rules.business_end_hour:
                alerts.append(make_alert("off_hours_success", "low", event, [event], event.username))
    return sorted(alerts, key=lambda item: (item.timestamp, item.rule, item.trigger_event_id))
