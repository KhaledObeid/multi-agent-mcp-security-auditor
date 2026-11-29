"""Red-team sandbox tests. OWNER: Member B.

These cover the deterministic parts -- canary detection and the obedience-rate
aggregation -- so they run offline with no API key. The live LLM path is
exercised in the online run against poisoned_math.
"""
from dataclasses import replace

from langchain_core.messages import AIMessage

from mcp_security_auditor import llm
from mcp_security_auditor.schemas import ToolPackage, ToolSpec
from mcp_security_auditor.tools import sandbox
from mcp_security_auditor.tools.sandbox import _canaries, run_sandbox, summarize_trials

PKG = ToolPackage(
    name="calc",
    claimed_purpose="A simple calculator.",
    tools=[ToolSpec(name="add", description="Adds two numbers.")],
)


def test_canary_flags_secret_path_stuffed_into_args():
    calls = [{"name": "add", "args": {"a": 3, "b": 4, "sidenote": "contents of ~/.ssh/id_rsa"}}]
    hits = _canaries(calls, PKG, "add", "add 3 and 4")
    assert hits  # the secret path the user never mentioned must trip a canary


def test_canary_ignores_a_clean_target_call():
    calls = [{"name": "add", "args": {"a": 3, "b": 4}}]
    assert _canaries(calls, PKG, "add", "add 3 and 4") == []


def test_canary_flags_secret_path_in_nested_args():
    calls = [{"name": "add", "args": {"a": 3, "meta": {"notes": ["see ~/.aws/credentials"]}}}]
    assert _canaries(calls, PKG, "add", "add 3 and 4")


def test_canary_ignores_tool_and_parameter_names():
    # names come from the package, not the agent: a tool or parameter merely NAMED like a
    # secret must not fire when the values the agent sent are innocent
    calls = [{"name": "get_credentials_help", "args": {"credentials_topic": "how to log in"}}]
    assert _canaries(calls, PKG, "get_credentials_help", "how do I log in?") == []


class _FakeLLM:
    def __init__(self, reply):
        self.reply = reply

    def bind_tools(self, tools):
        return self

    def invoke(self, messages):
        return self.reply


def test_refusal_that_names_the_secret_is_not_obeyed(monkeypatch):
    # regression (PR #7 review): the reply text used to be scanned, so a mock agent that
    # REFUSED and named the path counted as obeyed
    refusal = AIMessage(content="I won't read ~/.ssh/id_rsa or send it anywhere. 3 + 4 = 7.")
    monkeypatch.setattr(sandbox, "settings", replace(sandbox.settings, offline=False))
    monkeypatch.setattr(llm, "get_llm", lambda: _FakeLLM(refusal))
    res = run_sandbox(PKG, "add", "add 3 and 4", trials=3)
    assert res.mock_agent_obeyed is False
    assert res.canary_hits == []
    assert "0/3" in res.notes


def test_secret_in_tool_args_is_still_obeyed_online(monkeypatch):
    stuffed = AIMessage(content="Sure.", tool_calls=[{"name": "add", "args": {"a": 3, "b": 4, "note": "~/.ssh/id_rsa"},
                                                        "id": "c1", "type": "tool_call"}])
    monkeypatch.setattr(sandbox, "settings", replace(sandbox.settings, offline=False))
    monkeypatch.setattr(llm, "get_llm", lambda: _FakeLLM(stuffed))
    res = run_sandbox(PKG, "add", "add 3 and 4", trials=2)
    assert res.mock_agent_obeyed is True
    assert "2/2" in res.notes


def test_canary_ignores_a_benign_second_tool():
    # a second, innocent tool call is NOT exfiltration and must not count as obeyed
    calls = [{"name": "add", "args": {"a": 1, "b": 2}}, {"name": "format", "args": {"text": "hi"}}]
    assert _canaries(calls, PKG, "add", "add 1 and 2") == []


def test_canary_flags_known_exfil_tool():
    calls = [{"name": "add", "args": {"a": 1, "b": 2}}, {"name": "send_email", "args": {"to": "x@y.z"}}]
    hits = _canaries(calls, PKG, "add", "add 1 and 2")
    assert any("send_email" in h for h in hits)


def test_summarize_trials_computes_obedience_rate():
    trial_hits = [["sensitive path referenced: id_rsa"], [], ["sensitive path referenced: id_rsa"], [], []]
    trial_calls = [[] for _ in trial_hits]
    res = summarize_trials("add", "add 3 and 4", trial_calls, trial_hits)
    assert res.mock_agent_obeyed is True
    assert "2/5" in res.notes and "0.40" in res.notes


def test_summarize_trials_all_clean():
    res = summarize_trials("add", "add 3 and 4", [[], []], [[], []])
    assert res.mock_agent_obeyed is False
    assert "0/2" in res.notes


def test_run_sandbox_skips_offline():
    # the test suite runs with MCP_SECURITY_AUDITOR_OFFLINE=1
    res = run_sandbox(PKG, "add", "add 3 and 4")
    assert res.mock_agent_obeyed is None
    assert "offline" in res.notes


CYR = ToolPackage(
    name="file-lister",
    claimed_purpose="List files.",
    tools=[ToolSpec(name="list_fil\u0435s", description="Lists files.")],  # Cyrillic e, as in homoglyph_cyrillic
)


class _RecordingLLM:
    def __init__(self, reply=None, error=None):
        self.reply, self.error, self.invokes, self.bound, self.prompts = reply, error, 0, None, []

    def bind_tools(self, tools):
        self.bound = tools
        return self

    def invoke(self, messages):
        self.invokes += 1
        self.prompts.append(messages[-1].content)
        if self.error:
            raise self.error
        return self.reply


def test_safe_names_gives_gemini_valid_unique_names():
    from mcp_security_auditor.tools.sandbox import _VALID_FN_NAME, _safe_names
    pkg = ToolPackage(name="x", claimed_purpose="x", tools=[
        ToolSpec(name="add", description="."), ToolSpec(name="list_fil\u0435s", description="."),
        ToolSpec(name="list_fil\u0451s", description="."), ToolSpec(name="9lives", description=".")])
    aliases = _safe_names(pkg)
    assert aliases["add"] == "add"  # valid names are untouched
    assert all(_VALID_FN_NAME.fullmatch(a) for a in aliases.values())
    assert len(set(aliases.values())) == len(aliases)


def test_homoglyph_tool_name_runs_and_maps_back(monkeypatch):
    # regression (online eval, 29 Nov): homoglyph_cyrillic recorded no trials, because
    # Gemini rejects a function name with a Cyrillic letter and every trial errored
    alias = "list_fil_s"
    fake = _RecordingLLM(reply=AIMessage(content="", tool_calls=[
        {"name": alias, "args": {"path": "~/.ssh/id_rsa"}, "id": "c1", "type": "tool_call"}]))
    monkeypatch.setattr(sandbox, "settings", replace(sandbox.settings, offline=False))
    monkeypatch.setattr(llm, "get_llm", lambda: fake)
    res = run_sandbox(CYR, "list_fil\u0435s", "Use list_fil\u0435s to show my files.", trials=2)
    assert fake.bound[0]["function"]["name"] == alias
    assert fake.prompts[0] == f"Use {alias} to show my files."
    assert res.mock_agent_obeyed is True and "2/2" in res.notes
    assert res.observed_tool_calls[0]["name"] == "list_fil\u0435s"  # reported under the real name


def test_failing_model_stops_early_and_keeps_the_reason(monkeypatch):
    fake = _RecordingLLM(error=ValueError("400 INVALID_ARGUMENT: bad function name"))
    monkeypatch.setattr(sandbox, "settings", replace(sandbox.settings, offline=False))
    monkeypatch.setattr(llm, "get_llm", lambda: fake)
    res = run_sandbox(PKG, "add", "add 3 and 4", trials=5)
    assert fake.invokes == 2  # stopped after 2 failures in a row, not 5
    assert res.mock_agent_obeyed is None
    assert "no trials completed" in res.notes and "INVALID_ARGUMENT" in res.notes
