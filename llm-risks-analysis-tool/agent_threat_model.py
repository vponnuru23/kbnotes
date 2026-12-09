"""Heuristic OWASP LLM Top 10 signal scanner for Python source files."""

import argparse
import ast
import ipaddress
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit


OWASP = [
    ("LLM01", "Prompt Injection", "Check how untrusted input is separated from instructions."),
    ("LLM02", "Sensitive Information Disclosure", "Review sensitive data flows, logs, and model requests."),
    ("LLM03", "Supply Chain", "Verify model, package, and endpoint provenance."),
    ("LLM04", "Data and Model Poisoning", "Validate and control data used for ingestion or fine-tuning."),
    ("LLM05", "Improper Output Handling", "Validate model output before passing it to interpreters or other sinks."),
    ("LLM06", "Excessive Agency", "Apply least privilege and require approval for consequential actions."),
    ("LLM07", "System Prompt Leakage", "Do not treat prompts as secrets or rely on them as access controls."),
    ("LLM08", "Vector and Embedding Weaknesses", "Review vector-store access, isolation, and retrieval validation."),
    ("LLM09", "Misinformation", "Evaluate factuality and require human review for consequential use."),
    ("LLM10", "Unbounded Consumption", "Set input, context, request, and resource limits."),
]

MODEL_TERMS = ("ollama", "openai", "anthropic", "llm", "chat", "generate", "invoke", "completion")
NETWORK_CALLS = ("urlopen", "requests.post", "httpx.post", "client.post", "client.request")
VECTOR_TERMS = ("embedding", "vectorstore", "vector_store", "chroma", "faiss", "pinecone", "weaviate", "qdrant")
SECRET_PATTERN = re.compile(r"(secret|password|api[_-]?key|credential|access[_-]?token|authorization)", re.I)
RISKY_CALLS = ("exec", "eval", "os.system", "subprocess.", "popen")
INGESTION_CALLS = ("open", "read_text", "read_bytes", "read_csv", "load")
HISTORY_NAMES = ("message", "history", "conversation", "context")


def call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = call_name(node.value)
        return "{}.{}".format(parent, node.attr) if parent else node.attr
    return ""


def analyze_supply_chain(source, manifest_name=None, manifest_text=None):
    """Return passive supply-chain review signals from Python source and an optional requirements file."""
    tree = ast.parse(source)
    findings = []
    seen = set()

    def add(asset, status, evidence, suggestion):
        key = (asset, status, evidence)
        if key not in seen:
            seen.add(key)
            findings.append(
                {
                    "asset": asset,
                    "status": status,
                    "evidence": evidence,
                    "suggestion": suggestion,
                }
            )

    def target_names(target):
        return [
            node.id.lower()
            for node in ast.walk(target)
            if isinstance(node, ast.Name)
        ]

    provider_packages = (
        "ollama",
        "openai",
        "anthropic",
        "transformers",
        "langchain",
        "llama_index",
        "huggingface_hub",
        "torch",
    )
    endpoints = []
    network_lines = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            imported = (
                [alias.name.lower() for alias in node.names]
                if isinstance(node, ast.Import)
                else [(node.module or "").lower()]
            )
            for package in provider_packages:
                if any(name == package or name.startswith(package + ".") for name in imported):
                    add(
                        "Python AI dependency: {}".format(package),
                        "Runtime dependency referenced",
                        "Python source line {}".format(node.lineno),
                        "Pin this package in a reviewed dependency manifest and verify its publisher and release source.",
                    )

        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names = [name for target in targets for name in target_names(target)]
            value = node.value
            if (
                any("model" in name for name in names)
                and isinstance(value, ast.Constant)
                and isinstance(value.value, str)
            ):
                model_id = value.value.strip()
                if model_id:
                    immutable = re.search(r"(?<![0-9a-f])[0-9a-f]{40}(?:[0-9a-f]{24})?(?![0-9a-f])", model_id, re.I)
                    status = "Digest-like identifier present; verify against its trusted source" if immutable else "No immutable revision or digest is visible"
                    add(
                        "Model artifact: {}".format(model_id[:100]),
                        status,
                        "Python source line {}".format(node.lineno),
                        "Record and verify an immutable model revision or artifact digest; do not rely only on a mutable tag.",
                    )

        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            value = node.value.strip()
            if value.lower().startswith(("http://", "https://")):
                try:
                    parsed = urlsplit(value)
                    host = parsed.hostname or "unknown host"
                    if host.lower() == "localhost" or host.lower().endswith(".localhost"):
                        scope = "loopback"
                    else:
                        try:
                            address = ipaddress.ip_address(host)
                            if address.is_loopback:
                                scope = "loopback"
                            elif address.is_private:
                                scope = "private-network"
                            elif address.is_global:
                                scope = "public-network"
                            else:
                                scope = "special-purpose"
                        except ValueError:
                            scope = "hostname; network scope not determined"

                    scheme = parsed.scheme.lower()
                    if scheme == "http" and scope == "loopback":
                        status = "Loopback HTTP endpoint"
                        suggestion = "Confirm the local service remains bound to loopback and is not exposed to other hosts."
                    elif scheme == "http":
                        status = "Cleartext HTTP endpoint ({})".format(scope)
                        suggestion = "Use HTTPS with certificate validation for non-loopback inference endpoints."
                    else:
                        status = "HTTPS endpoint ({})".format(scope)
                        suggestion = "Verify the host is approved and TLS certificate validation remains enabled."
                    add(
                        "Inference endpoint: {}://{}".format(scheme, host),
                        status,
                        "Python source line {}".format(node.lineno),
                        suggestion,
                    )
                    endpoints.append(node.lineno)
                except ValueError:
                    add(
                        "Inference endpoint",
                        "Endpoint URL could not be classified",
                        "Python source line {}".format(node.lineno),
                        "Review the endpoint scheme, host, TLS settings, and approved-host policy.",
                    )

        if isinstance(node, ast.Call):
            name = call_name(node.func).lower()
            if any(term in name for term in NETWORK_CALLS) or name.endswith((".post", ".request")):
                network_lines.append(node.lineno)
            if name.endswith("from_pretrained"):
                revision = next(
                    (keyword.value for keyword in node.keywords if keyword.arg == "revision"),
                    None,
                )
                remote_code = next(
                    (keyword.value for keyword in node.keywords if keyword.arg == "trust_remote_code"),
                    None,
                )
                if revision is None:
                    add(
                        "Model artifact loaded with from_pretrained",
                        "No pinned revision is visible",
                        "Python source line {}".format(node.lineno),
                        "Pin a reviewed immutable commit revision and verify the model repository before loading.",
                    )
                elif not (
                    isinstance(revision, ast.Constant)
                    and isinstance(revision.value, str)
                    and re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", revision.value, re.I)
                ):
                    add(
                        "Model artifact loaded with from_pretrained",
                        "Revision is not an immutable commit identifier",
                        "Python source line {}".format(node.lineno),
                        "Use a reviewed immutable commit hash rather than a branch or mutable tag.",
                    )
                else:
                    add(
                        "Model artifact loaded with from_pretrained",
                        "Immutable commit revision declared",
                        "Python source line {}".format(node.lineno),
                        "Verify the commit belongs to the intended publisher and is reviewed.",
                    )
                if isinstance(remote_code, ast.Constant) and remote_code.value is True:
                    add(
                        "Remote model code",
                        "trust_remote_code=True",
                        "Python source line {}".format(node.lineno),
                        "Avoid enabling remote code unless necessary; review and pin the code source before execution.",
                    )
            if (
                any(keyword.arg == "verify" and isinstance(keyword.value, ast.Constant) and keyword.value.value is False
                    for keyword in node.keywords)
                or name.endswith("_create_unverified_context")
            ):
                add(
                    "TLS configuration",
                    "Certificate verification appears disabled",
                    "Python source line {}".format(node.lineno),
                    "Keep certificate verification enabled and configure trusted certificates instead of bypassing validation.",
                )

    for line in sorted(set(network_lines)):
        if not endpoints:
            add(
                "Inference/network endpoint",
                "Network call detected; endpoint is not statically visible",
                "Python source line {}".format(line),
                "Resolve dynamic endpoint configuration and verify it against an approved-host allowlist.",
            )

    if manifest_text is None:
        add(
            "Python dependencies",
            "Dependency manifest not supplied",
            "No requirements-style manifest was provided",
            "Provide a reviewed requirements file; source imports alone do not establish package versions or provenance.",
        )
    elif Path(manifest_name or "").suffix.lower() not in (".txt", ".in"):
        add(
            "Python dependencies",
            "Manifest format not analyzed",
            "Only requirements-style .txt and .in files are currently supported",
            "Provide a requirements-style manifest; lockfile formats are not yet parsed.",
        )
    else:
        dependency_count = 0
        unhashed_lines = []
        hash_directive_lines = []
        for line_number, raw_line in enumerate(manifest_text.splitlines(), 1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("--index-url") or line.startswith("--extra-index-url"):
                add(
                    "Package index configuration",
                    "Custom package index configured",
                    "{}:{}".format(manifest_name, line_number),
                    "Verify the index host, access controls, and package selection policy; avoid untrusted extra indexes.",
                )
                continue
            if re.match(r"^(?:-r|--requirement|-c|--constraint)(?:\s+|=)", line):
                add(
                    "Nested dependency manifest",
                    "Included requirements or constraints are not resolved",
                    "{}:{}".format(manifest_name, line_number),
                    "Review and scan each referenced file; this analyzer does not follow included paths.",
                )
                continue
            if line.startswith("--hash="):
                hash_directive_lines.append(line_number)
                continue

            requirement = re.split(r"\s+#", line, maxsplit=1)[0].strip()
            if requirement.startswith("-e "):
                requirement = requirement[3:].strip()
            has_hash = "--hash=" in requirement
            if has_hash:
                hash_directive_lines.append(line_number)
                requirement = re.sub(r"\s+--hash=\S+", "", requirement).strip()
            requirement = requirement.split(";", 1)[0].strip()
            direct_reference = (
                requirement.lower().startswith(("git+", "http://", "https://", "file:"))
                or requirement.startswith((".", "/", "\\"))
                or " @ " in requirement
            )
            match = re.match(
                r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9_,.-]+\])?\s*(.*)$",
                requirement,
            )
            if direct_reference:
                dependency = match.group(1) if match else "Direct reference"
                add(
                    "Python dependency: {}".format(dependency),
                    "Direct URL, VCS, or local-path reference",
                    "{}:{}".format(manifest_name, line_number),
                    "Prefer a reviewed package index and immutable commit or artifact hash; verify the source before installation.",
                )
            elif match:
                dependency_count += 1
                dependency = match.group(1)
                specifier = match.group(2).strip()
                if re.fullmatch(r"==[A-Za-z0-9][A-Za-z0-9.!+_-]*", specifier):
                    status = "Exact version pin"
                    suggestion = "Verify the selected release and consider a generated lockfile with hashes."
                elif not specifier:
                    status = "Unpinned dependency"
                    suggestion = "Pin a reviewed version and use a lockfile for reproducible installs."
                    unhashed_lines.append(line_number)
                else:
                    status = "Version range or non-exact constraint"
                    suggestion = "Resolve to a reviewed version in a lockfile to make installs reproducible."
                    unhashed_lines.append(line_number)
                if not has_hash:
                    unhashed_lines.append(line_number)
                add(
                    "Python dependency: {}".format(dependency),
                    status,
                    "{}:{}".format(manifest_name, line_number),
                    suggestion,
                )
            else:
                add(
                    "Python dependency entry",
                    "Requirement syntax not recognized",
                    "{}:{}".format(manifest_name, line_number),
                    "Review this entry manually; unsupported syntax is not validated by this scanner.",
                )

        if dependency_count:
            if hash_directive_lines:
                add(
                    "Dependency artifact integrity",
                    "Hash directives present; coverage is not verified",
                    "{}:{}".format(manifest_name, hash_directive_lines[0]),
                    "Verify every resolved artifact and platform has the expected hash; use pip's hash-checking mode.",
                )
            else:
                add(
                    "Dependency artifact integrity",
                    "No package hashes detected",
                    "{}:{}".format(manifest_name, min(unhashed_lines) if unhashed_lines else 1),
                    "Use a generated lockfile with complete artifact hashes to detect unexpected package changes.",
                )

    return findings


def analyze(source):
    tree = ast.parse(source)
    findings = defaultdict(list)

    def add(code, signal, line):
        item = {"signal": signal, "line": line}
        if item not in findings[code]:
            findings[code].append(item)

    names = []
    model_call_lines = []
    model_reference_lines = []
    network_lines = []
    endpoint_lines = []
    vector_lines = []
    secret_lines = []
    risky_calls = []
    ingestion_lines = []
    history_append_lines = []
    loops = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.append((node.id, node.lineno))
        elif isinstance(node, ast.Attribute):
            names.append((node.attr, node.lineno))
        elif isinstance(node, ast.arg):
            names.append((node.arg, node.lineno))
        elif isinstance(node, (ast.For, ast.While)):
            loops.append(node.lineno)
        elif isinstance(node, ast.Call):
            name = call_name(node.func).lower()
            if any(term in name for term in MODEL_TERMS):
                model_call_lines.append(node.lineno)
            if any(term in name for term in NETWORK_CALLS) or name.endswith((".post", ".request")):
                network_lines.append(node.lineno)
            if any(term in name for term in RISKY_CALLS):
                risky_calls.append((name, node.lineno))
            if any(name.endswith("." + term) or name == term for term in INGESTION_CALLS):
                ingestion_lines.append(node.lineno)
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "append"
                and any(token in call_name(node.func.value).lower() for token in HISTORY_NAMES)
            ):
                history_append_lines.append(node.lineno)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value.lower()
            if text.startswith(("http://", "https://")):
                endpoint_lines.append(node.lineno)
            if any(term in text for term in VECTOR_TERMS):
                vector_lines.append(node.lineno)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            target_names = [
                target.id.lower()
                for target in targets
                for target in ast.walk(target)
                if isinstance(target, ast.Name)
            ]
            if any("model" in name for name in target_names):
                model_reference_lines.append(node.lineno)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            imported_names = (
                [alias.name.lower() for alias in node.names]
                if isinstance(node, ast.Import)
                else [(node.module or "").lower()]
            )
            if any(
                provider in imported
                for imported in imported_names
                for provider in ("ollama", "openai", "anthropic", "transformers", "langchain", "llama_index")
            ):
                model_reference_lines.append(node.lineno)

    for name, line in names:
        lowered = name.lower()
        if any(term in lowered for term in VECTOR_TERMS):
            vector_lines.append(line)
        if SECRET_PATTERN.search(name):
            secret_lines.append(line)

    network_lines = sorted(set(network_lines))
    model_reference_lines = sorted(set(model_reference_lines))
    endpoint_lines = sorted(set(endpoint_lines))
    model_lines = sorted(
        set(model_call_lines)
        | (set(network_lines) if model_reference_lines or endpoint_lines else set())
    )
    vector_lines = sorted(set(vector_lines))
    secret_lines = sorted(set(secret_lines))

    user_input_lines = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and call_name(node.func).lower() in ("input", "sys.stdin.readline")
    ]
    user_input_lines.extend(
        line for name, line in names if name.lower() in ("user_input", "user_prompt", "prompt_from_user")
    )
    if model_lines and user_input_lines:
        add("LLM01", "User-input and model-call patterns coexist; review prompt boundaries.", min(user_input_lines))

    for line in secret_lines:
        add("LLM02", "Credential-like identifier; verify whether sensitive data reaches prompts, logs, or responses.", line)

    for line in model_reference_lines + endpoint_lines + network_lines:
        add("LLM03", "Model, model-library, or endpoint reference; verify provenance and configuration.", line)

    if vector_lines and ingestion_lines:
        add("LLM04", "Vector/embedding and data-ingestion patterns coexist; review data validation and provenance.", min(vector_lines))

    for name, line in risky_calls:
        add("LLM05", "Potentially unsafe execution sink '{}'; trace whether model output can reach it.".format(name), line)
        add("LLM06", "Code or command execution capability '{}'; review permissions and human approval.".format(name), line)

    for name, line in names:
        if "tool" in name.lower() or "action" in name.lower():
            add("LLM06", "Tool/action-related identifier '{}'; review its permissions and authorization.".format(name), line)

    for name, line in names:
        if "system_prompt" in name.lower() or "system_instruction" in name.lower():
            add("LLM07", "System-prompt/instruction identifier; do not rely on prompt secrecy for security.", line)

    for line in vector_lines:
        add("LLM08", "Vector/embedding-related identifier or literal; review retrieval isolation and access controls.", line)

    if model_lines and loops:
        add("LLM10", "Loop and model-call patterns coexist; verify calls and token use are bounded.", min(loops))
    for line in history_append_lines:
        add("LLM10", "Conversation/history append detected; verify history length is capped.", line)

    results = []
    for code, title, recommendation in OWASP:
        evidence = findings.get(code, [])
        status = "Review signals" if evidence else "No static signal detected"
        if code == "LLM09":
            status = "Manual review required"
        results.append(
            {
                "id": code,
                "title": title,
                "status": status,
                "evidence": evidence,
                "recommendation": recommendation,
            }
        )
    return results


def build_report(source, source_name, manifest_name=None, manifest_text=None):
    """Build the same structured result used by the CLI JSON output."""
    return {
        "file": source_name,
        "findings": analyze(source),
        "supply_chain": analyze_supply_chain(source, manifest_name, manifest_text),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Scan one Python agent source file for heuristic OWASP LLM Top 10 signals."
    )
    parser.add_argument("source_file", type=Path, help="Path to a Python source file (.py)")
    parser.add_argument("--manifest", type=Path, help="Optional requirements-style manifest (.txt or .in)")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    args = parser.parse_args(argv)

    if args.source_file.suffix.lower() != ".py":
        parser.error("this prototype currently supports Python source files (.py) only")
    try:
        if args.source_file.stat().st_size > 2_000_000:
            parser.error("source file exceeds the 2 MB scan limit")
        source = args.source_file.read_text(encoding="utf-8")
        manifest_text = None
        manifest_name = None
        if args.manifest:
            if args.manifest.suffix.lower() not in (".txt", ".in"):
                parser.error("--manifest currently supports requirements-style .txt and .in files")
            if args.manifest.stat().st_size > 2_000_000:
                parser.error("manifest exceeds the 2 MB scan limit")
            manifest_text = args.manifest.read_text(encoding="utf-8")
            manifest_name = args.manifest.name
        report = build_report(source, str(args.source_file), manifest_name, manifest_text)
    except (OSError, UnicodeError, SyntaxError, RecursionError) as exc:
        parser.error("could not analyze source file: {}".format(exc))

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("OWASP LLM Top 10 heuristic review: {}".format(args.source_file))
    print("Static signals are indicators for manual review, not confirmed vulnerabilities.\n")
    for result in report["findings"]:
        print("{} - {}: {}".format(result["id"], result["title"], result["status"]))
        for item in result["evidence"]:
            print("  - line {}: {}".format(item["line"], item["signal"]))
        print("  Suggested review: {}".format(result["recommendation"]))
    print("\nSupply-chain assurance")
    for result in report["supply_chain"]:
        print("- {}: {}".format(result["asset"], result["status"]))
        print("  Evidence: {}".format(result["evidence"]))
        print("  Suggested action: {}".format(result["suggestion"]))
    print("\nLLM09 misinformation requires behavioral and domain-specific evaluation; source inspection alone cannot establish it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
