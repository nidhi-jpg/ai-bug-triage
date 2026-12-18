"""Tests run without network: Claude is replaced by a fake client."""
import io
import json
import os
from types import SimpleNamespace

import pytest

import triage

HERE = os.path.dirname(__file__)


class FakeClient:
    """Mimics anthropic.Anthropic().messages.create and records calls."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []
        self.messages = self

    def create(self, **kwargs):
        self.calls.append(kwargs)
        block = SimpleNamespace(type="tool_use", input=self.answers.pop(0))
        return SimpleNamespace(content=[SimpleNamespace(type="text", text=""), block])


def test_load_json_sample():
    reports = triage.load_reports(os.path.join(HERE, "sample_bugs.json"))
    assert len(reports) == 6
    assert reports[0]["id"] == "101"


def test_load_csv(tmp_path):
    p = tmp_path / "bugs.csv"
    p.write_text("id,title,body\n7,app: crash,segfault on start\n", encoding="utf-8")
    assert triage.load_reports(str(p)) == [{"id": "7", "title": "app: crash", "body": "segfault on start"}]


def test_claude_call_forces_tool_and_parses_result():
    client = FakeClient([{"severity": "high", "component": "cjson", "is_security": True,
                          "rationale": "NULL deref reachable from input."}])
    report = {"id": "1", "title": "t", "body": "b"}
    t = triage.triage_with_claude(report, client, model="test-model")
    call = client.calls[0]
    assert call["tool_choice"] == {"type": "tool", "name": "record_triage"}
    assert call["model"] == "test-model"
    assert (t.severity, t.component, t.is_security, t.source) == ("high", "cjson", True, "claude")


def test_invalid_severity_from_model_is_clamped():
    client = FakeClient([{"severity": "apocalyptic", "component": "x", "is_security": False, "rationale": ""}])
    t = triage.triage_with_claude({"id": "1", "title": "t", "body": "b"}, client)
    assert t.severity == "medium"


@pytest.mark.parametrize(
    "title,body,severity,security",
    [
        ("cjson: segfault", "CVE-2023-50471 null pointer", "high", True),
        ("docs: typo", "spelling", "low", False),
        ("rsync: truncation", "silent data loss", "critical", False),
        ("logrotate: perms", "regression after upgrade", "medium", False),
    ],
)
def test_offline_baseline(title, body, severity, security):
    t = triage.triage_offline({"id": "1", "title": title, "body": body})
    assert t.severity == severity
    assert t.is_security is security


def test_sort_puts_critical_security_first():
    items = [
        triage.Triage("3", "c", "low", "x", False, "", "offline"),
        triage.Triage("2", "b", "critical", "x", False, "", "offline"),
        triage.Triage("1", "a", "critical", "x", True, "", "offline"),
    ]
    assert [t.id for t in triage.sort_by_severity(items)] == ["1", "2", "3"]


def test_main_offline_json(capsys):
    code = triage.main([os.path.join(HERE, "sample_bugs.json"), "--offline", "--format", "json"])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out[0]["severity"] == "critical"
    assert out[-1]["severity"] == "low"


def test_main_requires_key_without_offline(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert triage.main([os.path.join(HERE, "sample_bugs.json")]) == 2
