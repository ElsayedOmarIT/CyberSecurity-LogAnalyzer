import csv
import json
import tempfile
import unittest
from pathlib import Path
from log_analyzer.__main__ import main
from log_analyzer.config import Rules
from log_analyzer.detect import analyze
from log_analyzer.parser import COLUMNS, read_events
from log_analyzer.report import write_reports

ROOT=Path(__file__).resolve().parents[1]
class InputOutputTests(unittest.TestCase):
    def make_file(self, folder, rows):
        path=Path(folder)/"auth.csv"
        with path.open("w",newline="") as handle:
            writer=csv.writer(handle)
            writer.writerow(COLUMNS)
            writer.writerows(rows)
        return path
    def test_bad_rows_and_duplicate(self):
        with tempfile.TemporaryDirectory() as folder:
            row=["a","2026-01-12T08:00:00Z","alex","192.0.2.1","success","vpn"]
            path=self.make_file(folder,[row,row,["b","2026-01-12T08:00:00","alex","192.0.2.1","failure","ssh"],
                ["c","2026-01-12T08:00:00Z","alex","bad","failure","vpn"],
                ["d","2026-01-12T08:00:00Z","=FORMULA","192.0.2.1","failure","vpn"],
                ["e","2026-01-12T08:00:00Z","alex","192.0.2.1","locked","vpn"],
                ["f","2026-01-12T08:00:00Z","alex","192.0.2.1","success"]])
            events,errors=read_events(path)
            self.assertEqual(len(events),1)
            self.assertEqual(len(errors),6)
            self.assertEqual(main([str(path),"--output",str(Path(folder)/"out"),"--strict"]),2)
    def test_timezone_and_ipv6(self):
        with tempfile.TemporaryDirectory() as folder:
            path=self.make_file(folder,[["a","2026-01-12T10:00:00+02:00","alex","2001:db8:0000::1","success","vpn"]])
            events,errors=read_events(path)
            self.assertFalse(errors)
            self.assertEqual(events[0].timestamp.hour,8)
            self.assertEqual(events[0].source_ip,"2001:db8::1")
    def test_bad_header(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"broken.csv";path.write_text("wrong,header\na,b\n")
            with self.assertRaises(ValueError):read_events(path)
    def test_empty_file_headers_only(self):
        with tempfile.TemporaryDirectory() as folder:
            path=self.make_file(folder,[])
            self.assertEqual(read_events(path),([],[]))
            out=Path(folder)/"out"
            self.assertEqual(main([str(path),"--output",str(out)]),0)
            self.assertEqual(json.loads((out/"summary.json").read_text())["alert_count"],0)
    def test_config_unknown_key_and_invalid_type(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"config.json"
            for content in ('{"unknown":1}','{"failure_threshold":"five"}','[]'):
                path.write_text(content)
                with self.assertRaises(ValueError):Rules.from_file(path)
    def test_reference_dataset_and_output(self):
        events,errors=read_events(ROOT/"data/authentication.csv")
        self.assertEqual(len(events),1013)
        self.assertEqual(errors,[])
        rules=Rules.from_file(ROOT/"config/rules.json")
        alerts=analyze(events,rules)
        with tempfile.TemporaryDirectory() as folder:
            out=Path(folder)
            summary=write_reports(out,events,errors,alerts,rules)
            self.assertEqual(summary["failed_logins"],70)
            self.assertEqual(summary["successful_logins"],943)
            self.assertEqual(summary["alert_count"],4)
            self.assertEqual(summary["flagged_sources"],3)
            self.assertEqual(summary["severity_counts"],{"high":2,"medium":1,"low":1})
            self.assertEqual(set(summary["rule_counts"]),{"repeated_failures","password_spray_pattern","success_after_failures","off_hours_success"})
            for file in out.iterdir():
                self.assertEqual(file.read_bytes(),(ROOT/"reports/sample"/file.name).read_bytes())
    def test_conflicting_input_output_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"alerts.csv";path.write_text("unchanged")
            self.assertEqual(main([str(path),"--output",folder]),2)
            self.assertEqual(path.read_text(),"unchanged")
if __name__=="__main__":
    unittest.main()
