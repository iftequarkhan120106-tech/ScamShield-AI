import anthropic

api_key = "apna-key-yaha-dalo"
print(f"Testing with key: {api_key[:20]}...")

try:
    client = anthropic.Anthropic(api_key=api_key)
    response = client.messages.create(
        model="claude-sonnet-4-20250514",
        max_tokens=100,
        messages=[{"role": "user", "content": "Say hi"}]
    )
    print("SUCCESS!")
    print(response.content[0].text)
except Exception as e:
    print(f"ERROR: {e}")