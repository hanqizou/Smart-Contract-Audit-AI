# Next Meeting Plan

## What We Improved

We converted Muxiang's four screenshot samples into Solidity fixtures under `contracts/` and added deterministic static-checker coverage for each one.

## Demo Script

1. Install dependencies:

   ```bash
   python3 -m pip install -r requirements.txt
   ```

2. Run the regression suite:

   ```bash
   python3 -m pytest -q
   ```

3. Run each professor sample:

   ```bash
   python3 audit_agent.py --check-only contracts/muxiang_sample_1_tx_attack_wallet.sol
   python3 audit_agent.py --check-only contracts/muxiang_sample_2_delegatecall_proxy.sol
   python3 audit_agent.py --check-only contracts/muxiang_sample_3_weak_randomness.sol
   python3 audit_agent.py --check-only contracts/muxiang_sample_4_odd_even.sol
   ```

## Sample Findings to Explain

- Sample 1: fallback calls a `msg.sender`-controlled wallet interface and attempts to move the caller's balance to the attacker owner.
- Sample 2: public proxy performs arbitrary `delegatecall`, allowing storage takeover patterns such as overwriting `owner`.
- Sample 3: answer uses `blockhash` and `block.timestamp`, which validators/users can predict or influence.
- Sample 4: no compiler pragma and winner is determined by player-supplied parity, so the second player can choose a winning number.

## Team Split

- Agents team: add more precise detectors, reduce false positives, and keep one test per rule.
- Prompt team: improve `SYSTEM_PROMPT` so the LLM turns checker output into severity, explanation, and remediation.
- UI team: build a simple paste/upload page and render findings as cards or table rows with severity, line, and recommendation.
- Demo owner: prepare two examples that pass and four examples that fail, then ask Muxiang which false positives matter most.

## Questions for Muxiang

1. Should the MVP prioritize broad vulnerability coverage or fewer high-confidence findings?
2. Should samples that are explicit attack contracts be reported as malicious behavior, vulnerable behavior, or both?
3. Which severity taxonomy should we use: HIGH/MEDIUM/LOW, SWC, OWASP SC Top 10, or a combination?
4. Does the next demo need a UI, or is CLI plus generated markdown report acceptable?
