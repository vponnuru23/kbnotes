import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

MODEL = "llama3.2"
OLLAMA_URL = "http://localhost:11434/api/chat"

messages = [
    {
        "role": "system",
        "content": "You are a helpful AI assistant. Be clear and concise.",
    }
]


def ask_ollama(conversation=None) -> str:
    payload = {
        "model": MODEL,
        "messages": messages if conversation is None else conversation,
        "stream": False,
    }
    request = Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(request, timeout=120) as response:
            result = json.load(response)
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Ollama returned HTTP {exc.code}: {detail}") from exc
    except URLError as exc:
        raise RuntimeError(
            "Could not connect to Ollama. Check that it is running locally."
        ) from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError("Ollama returned invalid JSON.") from exc

    if not isinstance(result, dict):
        raise RuntimeError(f"Unexpected Ollama response: {result}")
    response_message = result.get("message")
    content = (
        response_message.get("content")
        if isinstance(response_message, dict)
        else None
    )
    if not isinstance(content, str):
        raise RuntimeError(f"Unexpected Ollama response: {result}")
    return content


def main() -> None:
    print(f"Chatting with {MODEL}. Type 'exit' to quit.")

    while True:
        try:
            user_input = input("\nYou: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if user_input.lower() in {"exit", "quit"}:
            break
        if not user_input:
            continue

        messages.append({"role": "user", "content": user_input})
        try:
            answer = ask_ollama()
        except RuntimeError as exc:
            print(f"Error: {exc}")
            messages.pop()  # Remove the unanswered user message.
            continue

        messages.append({"role": "assistant", "content": answer})
        print(f"Agent: {answer}")


if __name__ == "__main__":
    main()