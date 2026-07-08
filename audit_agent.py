"""
Minimal smart-contract audit agent — ReAct loop on AWS Bedrock (DevX endpoint).

Pattern from "Build Your Agents from Scratch" Parts A & B (Hamza Farooq),
using the Anthropic SDK pointed at the DevX 'bedrock-mantle' endpoint
(see bedrock_client.py).

Setup:
  pip install anthropic aws-bedrock-token-generator
  set BEDROCK_API_KEY=your-key-here     (Windows; same terminal you run from)

Usage:
  python audit_agent.py contracts/vulnerable_vault.sol               # full agent (calls the LLM)
  python audit_agent.py --check-only contracts/vulnerable_vault.sol  # tools only, no LLM, free/offline
"""

import json
import os
import re
import sys
from datetime import date

MAX_TURNS = 8

# ---------------------------------------------------------------- tools ----

def static_checker(source: str) -> str:
    """Regex-based vulnerability scanner. Deterministic, testable without an LLM."""
    findings = []
    lines = source.splitlines()
    weak_randomness_reported = False
    game_parity_reported = False

    if not re.search(r"\bpragma\s+solidity\b", source):
        findings.append("L1: missing Solidity compiler pragma -> compiler version is not pinned")

    state_write_lines = [
        i for i, l in enumerate(lines, 1)
        if re.search(r"balances\[.*\]\s*(=|-=|\+=)", l)
    ]
    for i, line in enumerate(lines, 1):
        if line.strip().startswith("//"):  # skip comments
            continue
        if re.search(r"\.call\{value:", line):
            # external call before a later state write in same function => reentrancy candidate
            if any(j > i for j in state_write_lines):
                findings.append(f"L{i}: external call before state update -> possible REENTRANCY (SWC-107)")
            if not re.search(r"(bool\s+\w+|require)\s*", line) and "=" not in line.split(".call")[0]:
                findings.append(f"L{i}: low-level call return value UNCHECKED (SWC-104)")
        if re.search(r"\.delegatecall\s*\(", line):
            findings.append(f"L{i}: delegatecall to caller-controlled code/data -> possible arbitrary DELEGATECALL (SWC-112)")
        if "tx.origin" in line:
            findings.append(f"L{i}: tx.origin used for authorization (SWC-115)")
        if re.search(r"selfdestruct\s*\(", line):
            findings.append(f"L{i}: selfdestruct present (SWC-106)")
        if re.search(r"pragma solidity\s*\^?0\.[4-7]\.", line):
            findings.append(f"L{i}: outdated compiler pragma (SWC-103)")
        if (
            not weak_randomness_reported
            and re.search(r"\b(blockhash|block\.timestamp|block\.difficulty|block\.prevrandao)\b", line)
            and re.search(r"\b(random|guess|answer|keccak256)\b", source, re.IGNORECASE)
        ):
            findings.append(f"L{i}: predictable block data used as randomness -> weak randomness (SWC-120)")
            weak_randomness_reported = True
        if re.search(r"\w+\s*\(\s*msg\.sender\s*\)\s*\.\w+\s*\(", line):
            findings.append(f"L{i}: external call to msg.sender-controlled contract -> phishing/drain pattern")
        if (
            not game_parity_reported
            and re.search(r"players\s*\[\s*\w+\s*%\s*2\s*\]", line)
            and re.search(r"players\s*\[\s*0\s*\]\.number\s*\+\s*players\s*\[\s*1\s*\]\.number", source)
        ):
            findings.append(f"L{i}: winner is derived from player-supplied parity -> predictable game outcome")
            game_parity_reported = True

    return "\n".join(findings) if findings else "No issues flagged by static rules."


def read_lines(args: str, source: str) -> str:
    """Return source lines N-M, e.g. arg '20-30', so the LLM can inspect context."""
    m = re.match(r"\s*(\d+)\s*-\s*(\d+)", args)
    if not m:
        return "Error: argument must look like '20-30'."
    a, b = int(m.group(1)), int(m.group(2))
    lines = source.splitlines()
    return "\n".join(f"{i}: {lines[i-1]}" for i in range(max(1, a), min(len(lines), b) + 1))


TOOL_DESCRIPTIONS = """
Tool: static_checker
Description: runs deterministic regex security rules over the full contract; returns flagged lines with SWC ids.
Arg: the literal string "run" (it always scans the whole contract)

Tool: read_lines
Description: returns the contract source for a line range, with line numbers, so you can verify a finding in context.
Arg: a range like "20-30"
"""

SYSTEM_PROMPT = f"""You are a senior smart contract security auditor.
Audit the Solidity contract the user provides. You have access to these tools:
{TOOL_DESCRIPTIONS}
Use this exact format:

Thought: reason about what to do next
Action: the tool to use, one of [static_checker, read_lines]
Action Input: the input to the tool
Observation: the tool result (provided to you; never write this yourself)
... (Thought/Action/Action Input/Observation repeats as needed) ...
Thought: I now know the final answer
Final Answer: a JSON array of findings, each:
{{"vulnerability": str, "severity": "HIGH|MEDIUM|LOW", "line": int,
  "description": str, "recommendation": str, "confidence": "high|medium|low"}}

Rules: every finding must cite a line you verified via a tool Observation or read_lines.
Do not invent findings without evidence. Begin!"""

# ----------------------------------------------------------- agent loop ----

def parse_action(text: str):
    """Find the tool the model wants to run.

    Accepts both the plain ReAct text format:
        Action: static_checker
        Action Input: run
    and the Anthropic tool-call XML the model sometimes emits:
        <invoke name="static_checker"><parameter name="input">run</parameter></invoke>
    """
    # 1) Plain ReAct text format
    action = action_input = None
    for line in text.splitlines():
        if line.startswith("Action:"):
            action = line.removeprefix("Action:").strip()
        elif line.startswith("Action Input:"):
            action_input = line.removeprefix("Action Input:").strip()
    if action:
        return action, action_input

    # 2) Fallback: <invoke name="tool"><parameter name="...">arg</parameter>
    m = re.search(r'<invoke name="([^"]+)"', text)
    if m:
        action = m.group(1).strip()
        pm = re.search(r'<parameter name="[^"]*">(.*?)</parameter>', text, re.DOTALL)
        action_input = pm.group(1).strip() if pm else ""
        return action, action_input

    return None, None


def run_agent(source: str):
    # Imported here so --check-only never needs the SDK or an API key.
    from bedrock_client import make_client, MODEL_ID
    client = make_client()

    messages = [{"role": "user", "content": f"Audit this contract:\n```solidity\n{source}\n```"}]

    for turn in range(MAX_TURNS):
        resp = client.messages.create(
            model=MODEL_ID,
            max_tokens=2000,
            temperature=0.2,
            system=SYSTEM_PROMPT,
            messages=messages,
            # stop before the model hallucinates a tool result
            stop_sequences=["Observation:"],
        )
        text = resp.content[0].text if resp.content else ""
        print(f"\n{'=' * 60}\n[turn {turn + 1}]\n{text}")
        messages.append({"role": "assistant", "content": text})

        if "Final Answer:" in text:
            return text.split("Final Answer:")[-1].strip()

        action, action_input = parse_action(text)
        if action == "static_checker":
            obs = static_checker(source)
        elif action == "read_lines":
            obs = read_lines(action_input or "", source)
        else:
            obs = f"Error: unknown tool '{action}'. Use static_checker or read_lines."
        print(f"\n[observation]\n{obs}")
        messages.append({"role": "user", "content": f"Observation: {obs}"})

    return "Error: hit MAX_TURNS without a Final Answer."


SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def _parse_findings(report: str):
    """Pull the JSON array of findings out of the model's Final Answer."""
    m = re.search(r"\[.*\]", report, re.DOTALL)
    return json.loads(m.group(0) if m else report)


def render_report(report: str):
    print(f"\n{'=' * 60}\nRISK REPORT\n{'=' * 60}")
    try:
        findings = _parse_findings(report)
        for f in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x.get("severity"), 3)):
            print(f"\n[{f['severity']}] {f['vulnerability']} (line {f['line']}, confidence {f.get('confidence','?')})")
            print(f"  {f['description']}")
            print(f"  Fix: {f['recommendation']}")
    except (json.JSONDecodeError, KeyError, AttributeError) as e:
        print(f"(could not parse JSON: {e})\n{report}")


def save_report(report: str, contract_path: str) -> str:
    """Write the findings as a markdown file under code/reports/. Returns the path."""
    reports_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
    os.makedirs(reports_dir, exist_ok=True)
    name = os.path.basename(contract_path)
    out_path = os.path.join(reports_dir, f"{os.path.splitext(name)[0]}.md")

    lines = [
        f"# Smart Contract Risk Report — `{name}`",
        "",
        f"*Generated by audit_agent on {date.today().isoformat()}.*",
        "",
    ]
    try:
        findings = sorted(_parse_findings(report), key=lambda x: SEVERITY_ORDER.get(x.get("severity"), 3))
    except (json.JSONDecodeError, AttributeError):
        findings = None

    if not findings:
        lines += ["Could not parse structured findings. Raw model output:", "", "```", report, "```", ""]
    else:
        lines += [f"**{len(findings)} finding(s).**", ""]
        for f in findings:
            lines += [
                f"## [{f.get('severity', '?')}] {f.get('vulnerability', '?')} — line {f.get('line', '?')}",
                "",
                f"- **Confidence:** {f.get('confidence', '?')}",
                f"- **Description:** {f.get('description', '')}",
                f"- **Recommendation:** {f.get('recommendation', '')}",
                "",
            ]

    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return out_path


if __name__ == "__main__":
    args = sys.argv[1:]
    check_only = "--check-only" in args
    paths = [a for a in args if not a.startswith("--")]
    if not paths:
        sys.exit("Usage: python audit_agent.py [--check-only] <contract.sol>")
    src = open(paths[0], encoding="utf-8").read()

    if check_only:
        print(static_checker(src))
    else:
        report = run_agent(src)
        render_report(report)
        saved = save_report(report, paths[0])
        print(f"\n📄 Saved report to: {saved}")
