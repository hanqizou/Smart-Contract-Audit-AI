# Smart-Contract-Audit-AI

Minimal smart-contract audit agent for Solidity contracts. It combines:

- a deterministic offline checker (`--check-only`) for fast, testable findings
- an LLM ReAct audit loop through AWS Bedrock for richer final reports
- regression samples from Muxiang's meeting feedback

## Quick Start

```bash
python3 -m pip install -r requirements.txt
python3 audit_agent.py --check-only contracts/vulnerable_vault.sol
```

Run the offline regression tests:

```bash
python3 -m pytest -q
```

Run one of Muxiang's samples:

```bash
python3 audit_agent.py --check-only contracts/muxiang_sample_2_delegatecall_proxy.sol
```

## Current Static Rules

- reentrancy candidate: external value call before later balance update
- unchecked low-level call return value
- `tx.origin` authorization
- `selfdestruct`
- outdated or missing Solidity pragma
- arbitrary `delegatecall`
- predictable block-data randomness
- fallback phishing/drain pattern through `msg.sender`
- predictable two-player parity game outcome

## Next Meeting Prep

1. Agents team: improve `static_checker`, then update `test_static_checker.py` with one regression test per new rule.
2. Prompt team: make `SYSTEM_PROMPT` ask the LLM to classify findings using the same rule categories and cite verified lines.
3. UI team: build a simple upload/paste-contract screen that shows severity, line, description, and recommendation.
4. Demo owner: run all four `muxiang_sample_*` contracts and prepare questions about false positives and rule priority.
