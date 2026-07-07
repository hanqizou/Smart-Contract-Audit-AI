"""
Offline unit tests for the static checker and the action parser.
No AWS / no API key needed — these run for free.

Run from the code/ folder:
    pip install pytest
    pytest
"""

import os
from audit_agent import static_checker, parse_action

HERE = os.path.dirname(os.path.abspath(__file__))
VAULT = os.path.join(HERE, "contracts", "vulnerable_vault.sol")


def _vault_source() -> str:
    with open(VAULT, encoding="utf-8") as f:
        return f.read()


# --- static_checker: it must flag each planted bug in vulnerable_vault.sol ---

def test_flags_reentrancy():
    assert "SWC-107" in static_checker(_vault_source())


def test_flags_tx_origin():
    assert "SWC-115" in static_checker(_vault_source())


def test_flags_unchecked_call():
    assert "SWC-104" in static_checker(_vault_source())


def test_reports_three_findings():
    # one line per finding; the vault has exactly three planted bugs
    out = static_checker(_vault_source())
    assert len([ln for ln in out.splitlines() if ln.strip()]) == 3


# --- static_checker: a safe contract should produce no findings ---

def test_clean_contract_has_no_findings():
    clean = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Safe {
    mapping(address => uint256) public balances;
    function deposit() public payable { balances[msg.sender] += msg.value; }
    function withdraw() public {
        uint256 bal = balances[msg.sender];
        balances[msg.sender] = 0;                      // state updated BEFORE the call
        (bool ok, ) = msg.sender.call{value: bal}(""); // return value checked below
        require(ok, "transfer failed");
    }
}"""
    assert static_checker(clean) == "No issues flagged by static rules."


# --- parse_action: must understand both tool-call formats ---

def test_parse_action_plain_format():
    assert parse_action("Action: static_checker\nAction Input: run") == ("static_checker", "run")


def test_parse_action_xml_format():
    xml = '<invoke name="read_lines">\n<parameter name="input">20-30</parameter>\n</invoke>'
    assert parse_action(xml) == ("read_lines", "20-30")


def test_parse_action_no_action():
    assert parse_action("Just thinking, no tool call here.") == (None, None)
