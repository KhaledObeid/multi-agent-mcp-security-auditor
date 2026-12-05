# Multi-Agent MCP Security Auditor

A multi-agent security auditor for third-party AI agent tools and MCP servers, built with LangChain and LangGraph for COE748. Given a tool package (manifest, tool descriptions, permissions, dependencies, optional code snippets), four collaborating agents inspect it, map risks to the OWASP Top 10 for Agentic Applications, red-team suspicious tools in a sandbox, and return a verdict (install, install with mitigations, block) plus a patched manifest.

## Workflow

```
START -> intake -> Inspector <-> inspector_tools
                -> Threat Analyst <-> analyst_tools
                -> analyst_findings (Structured Output: AuditFindings)
                -> [conditional edge] Red-Team <-> redteam_tools -> Report
                                      or directly -> Report (Structured Output: FinalReport)
                -> END
```

```mermaid
flowchart TD
    START([START]) --> intake["intake<br/>hashes, rug-pull check, per-run reset"]
    intake --> inspector[Inspector]
    inspector -. tool calls .-> inspector_tools[["inspector_tools<br/>scan_manifest, check_permissions"]]
    inspector_tools --> inspector
    inspector -. done .-> analyst[Threat Analyst]
    analyst -. tool calls .-> analyst_tools[["analyst_tools<br/>search_security_kb, query_osv"]]
    analyst_tools --> analyst
    analyst -. done .-> findings["analyst_findings<br/>Structured Output: AuditFindings"]
    findings -. "should_red_team: injection signs,<br/>rug pull or high finding on a tool" .-> red_team[Red-Team]
    findings -. otherwise .-> report
    red_team -. tool calls .-> redteam_tools[["redteam_tools<br/>run_sandbox_test"]]
    redteam_tools --> red_team
    red_team -. done .-> report["Report<br/>policy floor, patcher,<br/>Structured Output: FinalReport"]
    report --> END([END])

    memory[("MemorySaver<br/>one checkpoint history per thread_id")]
    chat["Report chat (REPL)<br/>Structured Output: ChatReply"]
    chat -- "reads the audit; writes only<br/>chat_messages, user_expertise" --> memory
    chat -- "start_audit(path): runs the whole graph<br/>on the same thread" --> START
```

Dotted arrows are conditional edges. The exact graph LangGraph compiles can be printed as Mermaid with `python -m mcp_security_auditor.main graph`.

## Install

Requires **Python 3.14**. Python 3.15 is not supported yet because onnxruntime, a dependency of chromadb, has no 3.15 wheels. Dependency version ranges are in `requirements.txt` (`pip install -e .` installs them).

With a plain virtual environment (Windows PowerShell):

```powershell
py -3.14 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
Copy-Item .env.template .env   # then set GOOGLE_API_KEY (free key from aistudio.google.com)
```

Or with conda (macOS, Linux, or Windows):

```bash
conda create -n mcp-security-auditor python=3.14 -y
conda activate mcp-security-auditor
pip install -e .
cp .env.template .env          # then set GOOGLE_API_KEY (free key from aistudio.google.com)
```

## Run

```bash
# 0. Tests and offline demo, no API key needed
pytest -q
MCP_SECURITY_AUDITOR_OFFLINE=1 python -m mcp_security_auditor.main audit data/samples/poisoned_math.json

# 1. Build the vector store once (needs the API key for embeddings)
python -m mcp_security_auditor.rag.ingest

# 2. Full LLM audit
python -m mcp_security_auditor.main audit data/samples/poisoned_math.json

# 3. Checkpointing demo: two versions, same thread, one process
python -m mcp_security_auditor.main audit data/samples/rugpull_calc_v1.json data/samples/rugpull_calc_v2.json --thread demo

# 4. Interactive mode (type help: audit <sample name or path>, samples, thread, state, report, patched, history).
#    Any other line goes to the Report chat, e.g. "I think data/samples/poisoned_math.json is compromised",
#    "which tool?", "why?", "I'm technical", "re-audit"
python -m mcp_security_auditor.main repl

# 5. Evaluation: LLM system vs rule-based baseline (results are saved to eval/results/)
python eval/run_eval.py
MCP_SECURITY_AUDITOR_OFFLINE=1 python eval/run_eval.py
python eval/run_eval.py --samples data/holdout_v2      # another sample folder
python eval/run_eval.py --only poisoned_math           # one sample (cheap online check)
python eval/run_eval.py --rpm 12                       # LLM requests per minute (default 12; 0 = no pacing)

# 6. Retrieval quality of the knowledge base (12 labelled queries; needs the vector store)
python eval/retrieval_eval.py

# 7. Refresh the OSV cache used for offline audits (internet, no API key)
python -m mcp_security_auditor.tools.osv --refresh
```

On Windows PowerShell set the flag with `$env:MCP_SECURITY_AUDITOR_OFFLINE=1` before the command.

## Configuration

All settings are environment variables, read from `.env` (see `.env.template`).

| Variable | Default | Meaning |
|---|---|---|
| `GOOGLE_API_KEY` | (none) | Gemini API key; not needed in offline mode |
| `MCP_SECURITY_AUDITOR_OFFLINE` | `0` | `1` = scripted rule-based agents, no LLM calls (tests, offline demo, baseline) |
| `MCP_SECURITY_AUDITOR_LLM_MODEL` | `gemini-3.8-flash` | chat model for every agent and the sandbox |
| `MCP_SECURITY_AUDITOR_EMBED_MODEL` | `models/gemini-embedding-001` | embedding model for the vector store |
| `MCP_SECURITY_AUDITOR_TEMPERATURE` | unset | only set for older models; Gemini 3+ uses its own default |
| `MCP_SECURITY_AUDITOR_LLM_TIMEOUT_S` | `30` | seconds per LLM request before the rule-based fallback |
| `MCP_SECURITY_AUDITOR_LLM_MAX_RETRIES` | `3` | retries per LLM request |
| `MCP_SECURITY_AUDITOR_MAX_TOOL_ROUNDS` | `3` | tool loops per agent per audit |
| `MCP_SECURITY_AUDITOR_REDTEAM_TRIALS` | `5` | mock-agent trials per sandbox test |
| `MCP_SECURITY_AUDITOR_REDTEAM_MAX_TESTS` | `4` | sandbox tests per audit |
| `MCP_SECURITY_AUDITOR_CHROMA_DIR` | `.chroma` | where the vector store is built |

## Where each course requirement lives

| Requirement | Implementation |
|---|---|
| At least 3 distinct agents | Inspector, Threat Analyst, Red-Team, Report (`src/mcp_security_auditor/agents/`) |
| Shared state, partial updates | `state.py`; every node returns only the keys it changes |
| Conditional edge | `routing.should_red_team` decides whether the Red-Team agent runs (injection signs, a rug pull, or a high finding on a specific tool); tool-loop routers per agent |
| Vectorized RAG | Chroma + Gemini embeddings, `rag/ingest.py`, `tools/rag.py`, tool `search_security_kb` |
| Two more tools, one custom | Custom: `scan_manifest`, `check_permissions`, `run_sandbox_test`. External: `query_osv` (OSV.dev) |
| Different toolsets | Inspector {scan_manifest, check_permissions}; Analyst {search_security_kb, query_osv}; Red-Team {run_sandbox_test}; Report {none, deterministic patcher} |
| Pydantic state, Optional fields, mixed types | `AuditState` |
| MemorySaver | `graph.make_checkpointer`; rug-pull detection across runs on one thread |
| Structured Output Mode | `AuditFindings` (analyst) and `FinalReport` (report), with validation and fallback |
| Message types and tool calls | `utils/messages.print_message`, printed live during every run |
| Safeguards | untrusted-content delimiting, invisible-character reveal, tool-round limits, policy floor on verdicts (computed from the findings AND the deterministic scanner, so the LLM cannot lower it by under-rating a finding; shown as `policy minimum`), sandbox never executes tools |
| Checkpointing / rug pull | `intake.py` compares each audit with the last approved one on the same thread: changed or new tools and new permissions count as a rug pull (block); a new dependency raises the minimum to `install_with_mitigations` instead |
| Report chat (user-facing) | `agents/report_chat.py`: answers questions about the audit on the current thread, one level deeper per follow-up, plain or technical style (`user_expertise`, kept on the thread with `chat_messages`); its only tool, `start_audit`, runs the full graph. Guardrails in code: input checks before any LLM call (empty, length, key-like strings), `ChatReply` structured output with fixed refusals, output check against invented ids, verdict lock, and a path allow-list |
| Error handling | a failed LLM call falls back to the rule-based step for that agent (`utils/agent_loop.py`), so an audit always finishes; failures are shown in the trace and in `errors` |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `503 UNAVAILABLE ... high demand` or `504 DEADLINE_EXCEEDED` | Google's model is overloaded (temporary, not your quota) | Wait and retry, or use the lighter free model: `MCP_SECURITY_AUDITOR_LLM_MODEL=gemini-3.5-flash-lite` |
| `429 RESOURCE_EXHAUSTED` | Free-tier quota used up (per minute or per day) | Wait for the reset; see your limits at ai.dev/rate-limit. Each teammate should use their own key |
| `429` mentioning `limit: 20` and `requests per day` | `gemini-3.8-flash` allows only about 20 requests per day on the free tier (1 to 2 audits). Each model has its own daily limit | Use `gemini-3.5-flash-lite` for development and evaluation |
| Trace shows `[LLM unavailable ...; using rule-based fallback]` | An LLM call failed; the audit continued on rules | Same as the two rows above. The verdict is still valid (it comes from the policy floor) |
| An online audit is slow when the model is busy | Each failed call retries with growing waits | Lower `MCP_SECURITY_AUDITOR_LLM_MAX_RETRIES` (default 3) and `MCP_SECURITY_AUDITOR_LLM_TIMEOUT_S` (default 30) |
| `Vector store not built` in the analyst's tool results | `.chroma/` is not in git, so every machine builds its own | `python -m mcp_security_auditor.rag.ingest` (about 4 minutes, 345 embedding requests) |
| `fontTools is required ...` during ingest | One corpus PDF uses an unusual font | Harmless; the text is still extracted |
| `pytest` is slow or calls the API | Should not happen: `tests/conftest.py` forces offline mode | Make sure you run `pytest` from the repository root |

## Repository layout

```
src/mcp_security_auditor/  schemas.py, state.py, graph.py, routing.py, main.py, config.py, llm.py
  agents/                  intake, inspector, threat_analyst, red_team, report, report_chat
  tools/                   manifest_scanner, permission_diff, sandbox, rag, osv, patcher
  rag/                     ingest.py
  utils/                   messages, tool_exec, agent_loop, text, quotes, confusables (generated)
data/samples/              26 labelled tool packages (development and regression set) + labels.json
data/holdout/              13 held-out packages (first held-out set; inspected on 30 Nov, so later runs are post-hoc)
data/holdout_v2/           12 held-out packages adapted from published scenarios (see SOURCES.md there)
data/dev/                  8 development packages the scanner misses or misreads
data/corpus/               RAG documents (see SOURCES.md)
data/osv_cache.json        saved OSV.dev answers for every sample dependency (offline audits)
eval/                      run_eval.py (verdict accuracy and metrics), retrieval_eval.py (RAG hit rate)
eval/results/              the official evaluation results (other runs stay local)
scripts/                   gen_confusables.py (regenerates utils/confusables.py from Unicode data)
tests/                     pytest suite (offline; conftest.py forces OFFLINE=1, test_contract_freeze.py guards schemas/state)
docs/                      PLAN.md (team ownership and timeline) and each member's notes
```

## Credits

- Frameworks and libraries: [LangChain](https://github.com/langchain-ai/langchain) and [LangGraph](https://github.com/langchain-ai/langgraph) (agents, graph, MemorySaver), [langchain-google-genai](https://github.com/langchain-ai/langchain-google) (Gemini chat and embeddings), [Chroma](https://github.com/chroma-core/chroma) with langchain-chroma (vector store), langchain-text-splitters, [Pydantic](https://github.com/pydantic/pydantic), [pypdf](https://github.com/py-pdf/pypdf), [Requests](https://github.com/psf/requests), [python-dotenv](https://github.com/theskumar/python-dotenv), [pytest](https://github.com/pytest-dev/pytest).
- Services: Google Gemini API (free tier) for the LLM and embeddings; [OSV.dev](https://osv.dev) for known vulnerabilities in dependencies.
- Data: Unicode [confusables.txt](https://www.unicode.org/Public/security/latest/confusables.txt) (UTS #39) for `utils/confusables.py`; the corpus documents (OWASP Top 10 for Agentic Applications 2026, OWASP Top 10 for LLM Applications 2025, MCP security best practices, incident write-ups) are listed in `data/corpus/SOURCES.md`; the scenarios behind `data/holdout_v2` are listed in `data/holdout_v2/SOURCES.md`.

## Notes

Paid APIs: none required; Gemini free tier and OSV.dev are free. No real API keys are committed. Sample packages are synthetic.
