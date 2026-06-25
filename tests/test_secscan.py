import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import secscan

HERE = os.path.dirname(__file__)
VULN = os.path.join(os.path.dirname(HERE), "examples", "vulnerable.py")
CLEAN = os.path.join(os.path.dirname(HERE), "examples", "clean.py")


def rules(findings): return {f["rule"] for f in findings}


def test_detects_core_issues():
    r = rules(secscan.scan(VULN))
    for expected in {"generic-secret", "os-system", "shell-true", "sql-fstring", "eval-exec", "weak-hash"}:
        assert expected in r, f"missed {expected}"


def test_clean_file_is_quiet():
    # the clean sample should have no high-severity findings
    findings = secscan.scan(CLEAN)
    highs = [f for f in findings if f["severity"] == "high"]
    assert highs == [], highs


def test_min_severity_filter(capsys):
    code = secscan.main([VULN, "--min-severity", "high", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert code == 1
    assert all(f["severity"] == "high" for f in out["findings"])
    assert out["count"] >= 4


def test_ignore_comment(tmp_path):
    p = tmp_path / "x.py"
    p.write_text('api_key = "abc12345"  # secscan:ignore\n', encoding="utf-8")
    assert secscan.scan(str(p)) == []
