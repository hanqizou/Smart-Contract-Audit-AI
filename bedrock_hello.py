"""
Milestone 1 — first LLM call through the DevX Bedrock endpoint.

Setup:
    pip install anthropic aws-bedrock-token-generator
    set BEDROCK_API_KEY=your-key-here     (Windows; same terminal you run from)
Run:
    python bedrock_hello.py
"""

from bedrock_client import make_client, MODEL_ID

client = make_client()

response = client.messages.create(
    model=MODEL_ID,
    max_tokens=500,
    system="You are a smart contract security expert.",
    messages=[{"role": "user", "content": "In two sentences: what is a reentrancy attack?"}],
)

print(response.content[0].text)
