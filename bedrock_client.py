"""
Shared AWS Bedrock client (DevX 'bedrock-mantle' endpoint) via the Anthropic SDK.

All scripts in this project build their client through here so the endpoint,
model id, and API-key handling live in ONE place.

Auth: set your short-lived Bedrock API key as an environment variable before running:
    Windows :  set BEDROCK_API_KEY=your-key-here
    macOS/Linux:  export BEDROCK_API_KEY=your-key-here
Generate the key in the AWS Bedrock console -> Getting started -> 身份验证 -> API 密钥.
(The key expires ~12h; regenerate when it stops working.)
"""

import os
import anthropic

REGION = "us-east-1"
BASE_URL = "https://bedrock-mantle.us-east-1.api.aws/anthropic"
MODEL_ID = "anthropic.claude-haiku-4-5"  # confirmed available on the DevX account


def get_api_key() -> str:
    key = os.environ.get("BEDROCK_API_KEY")
    if not key:
        raise SystemExit(
            "\nBEDROCK_API_KEY is not set.\n"
            "  1) Generate a key: Bedrock console -> Getting started -> API 密钥.\n"
            "  2) In the SAME terminal you run python from, set it:\n"
            '         PowerShell (prompt starts with PS):  $env:BEDROCK_API_KEY="your-key-here"\n'
            "         CMD:                                 set BEDROCK_API_KEY=your-key-here\n"
            "         macOS/Linux:                         export BEDROCK_API_KEY=your-key-here\n"
            "  3) Run the script again in that SAME terminal.\n"
        )
    return key


def make_client() -> anthropic.Anthropic:
    """Return an Anthropic client pointed at the DevX Bedrock endpoint."""
    return anthropic.Anthropic(
        api_key=get_api_key(),
        base_url=BASE_URL,
        default_headers={"anthropic-workspace-id": "default"},
    )
