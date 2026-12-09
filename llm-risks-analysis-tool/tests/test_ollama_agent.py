import json
import unittest
from io import BytesIO
from unittest.mock import patch

from ollama_agent import MODEL, ask_ollama


class OllamaAgentTests(unittest.TestCase):
    def test_ask_ollama_uses_supplied_conversation(self):
        conversation = [
            {"role": "system", "content": "Summarize the report."},
            {"role": "user", "content": '{"findings": []}'},
        ]
        response = BytesIO(b'{"message":{"content":"No findings."}}')

        with patch("ollama_agent.urlopen") as mocked_urlopen:
            mocked_urlopen.return_value.__enter__.return_value = response
            answer = ask_ollama(conversation)

        request = mocked_urlopen.call_args.args[0]
        payload = json.loads(request.data.decode("utf-8"))
        self.assertEqual(payload["model"], MODEL)
        self.assertEqual(payload["messages"], conversation)
        self.assertEqual(answer, "No findings.")


if __name__ == "__main__":
    unittest.main()
