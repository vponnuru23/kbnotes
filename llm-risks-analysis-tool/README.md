# Local Ollama AI Agent

A small command-line chat agent that sends prompts to a locally running Ollama instance. It uses Python's standard library and requires no additional Python packages.

## Requirements

- Python 3.8 or later
- [Ollama](https://ollama.com/) installed and running

## Setup

Download the default model:

```bash
ollama pull llama3.2
```

Make sure Ollama is running. If it is not started automatically, run:

```bash
ollama serve
```

## Run

From the project directory:

```bash
python ollama_agent.py
```

Enter a prompt to chat. Type `exit` or `quit` to end the session.

## Configuration

The model and Ollama API URL are defined near the top of `ollama_agent.py`:

```python
MODEL = "llama3.2"
OLLAMA_URL = "http://localhost:11434/api/chat"
```

If you change the model, download it first with `ollama pull <model-name>`.

## Security notes

- Prompts are sent to the configured Ollama API. This sample targets `localhost`; verify Ollama's network binding and access controls before using it in a shared or networked environment.
- Avoid entering secrets or sensitive information unless your local environment and model setup are approved for that data.
- Treat model responses as untrusted. This sample displays responses but does not execute them or provide the model with tools.
- Conversation history is kept in memory while the program runs. This script does not explicitly save it to a file.
- Use models from sources you trust.

## Troubleshooting

- **Connection error:** Confirm Ollama is running and accessible at `http://localhost:11434`.
- **Model error:** Confirm the model is installed with `ollama list`, or download it using `ollama pull llama3.2`.

## Threat-model scan (prototype)

`agent_threat_model.py` scans a Python agent source file without executing it and reports heuristic signals mapped to the OWASP Top 10 for LLM Applications. For example:

```bash
python agent_threat_model.py ollama_agent.py
```

Optionally include a requirements-style manifest to review dependency pins and sources:

```bash
python agent_threat_model.py ollama_agent.py --manifest requirements.txt
```

Use `--json` for machine-readable OWASP and supply-chain results:

```bash
python agent_threat_model.py ollama_agent.py --json
```

This prototype accepts one `.py` source file and an optional requirements-style `.txt` or `.in` manifest (each up to 2 MB). It does not resolve nested requirements or parse lockfile formats, contact endpoints, install packages, or verify known CVEs. Static patterns cannot establish whether a vulnerability is exploitable, prove that a risk is absent, or fully trace data flow. Treat results as review prompts; perform manual design review and runtime testing.

## Web page

Start the local web interface with Python:

```bash
python web_app.py
```

Then open `http://127.0.0.1:8000`. Upload either one Python source file or a ZIP project. ZIP scans include up to 25 Python files and detect `requirements*.txt` and `requirements*.in` manifests; build, virtual-environment, and dependency directories are skipped. A requirements manifest can also be supplied separately. Each Python or manifest file is limited to 2 MB, ZIP uploads to 10 MB, and total expanded project contents to 20 MB.

Reports include per-file evidence and recommendations, with separate OWASP LLM and supply-chain tables. Download the report as HTML for sharing or JSON for automation. The `Summary: Review Suggestion` tab sends the report JSON to the configured local Ollama chat API (`MODEL` and `OLLAMA_URL` in `ollama_agent.py`) and displays its review suggestions. Ollama must be running with the configured model available. Uploaded source is analyzed without being executed; only the generated report JSON is sent for summarization.

