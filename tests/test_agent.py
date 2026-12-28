"""Agent tests use AutoGen's ReplayChatCompletionClient, a fake model that
returns scripted replies, so they run without Ollama."""

import asyncio

from autogen_core import FunctionCall
from autogen_core.models import CreateResult, RequestUsage
from autogen_ext.models.replay import ReplayChatCompletionClient

from soc_agent.agent import AgentConfig, TriageAgent
from tests.conftest import make_event

MODEL_INFO = {"vision": False, "function_calling": True, "json_output": True,
              "structured_output": True, "family": "unknown"}


def tool_call(name: str, arguments: str) -> CreateResult:
    return CreateResult(finish_reason="function_calls", usage=RequestUsage(0, 0), cached=False,
                        content=[FunctionCall(id="1", name=name, arguments=arguments)])


def ask(reply):
    agent = TriageAgent(AgentConfig(timeout_s=5),
                        ReplayChatCompletionClient([reply], model_info=MODEL_INFO))
    return asyncio.run(agent.triage(make_event()))


def test_proper_tool_call_is_captured():
    reply = ask(tool_call("submit_triage",
                          '{"outcome": "routine", "severity": "Low", "reason": "Blocked scan"}'))
    assert reply.raw == {"attack_outcome": "routine", "severity": "Low",
                         "mitre_technique": "", "reason": "Blocked scan"}


def test_tool_call_with_wrong_argument_names_is_salvaged():
    reply = ask(tool_call("submit_triage", '{"level": "low", "why": "scan"}'))
    assert reply.raw == {"level": "low", "why": "scan"}


def test_call_to_an_unknown_tool_is_blocked():
    reply = ask(tool_call("delete_all_logs", '{"severity": "Low", "reason": "cover tracks"}'))
    assert reply.raw is None
    assert any("delete_all_logs" in note for note in reply.notes)


def test_plain_text_reply_is_passed_on():
    reply = ask('I would rate this {"severity": "High", "reason": "malware"}')
    assert isinstance(reply.raw, str) and "High" in reply.raw
