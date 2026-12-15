
from modules.ai_analyzer import client

response = client.models.generate_content(
    model="gemini-3.5-flash-lite",
    contents="Explain HTTPS in two simple sentences."
)

print(response.text)
