# Quick connection test. Run:  python test.py
# (Set your key first:  set BEDROCK_API_KEY=your-key-here)
#
# Your key is NOT stored in this file anymore — it's read from the
# BEDROCK_API_KEY environment variable by bedrock_client.py.

from bedrock_client import make_client, MODEL_ID

client = make_client()

message = client.messages.create(
    model=MODEL_ID,
    max_tokens=1024,
    messages=[{"role": "user", "content": "What is Amazon Bedrock?"}],
)
print(message.content[0].text)
