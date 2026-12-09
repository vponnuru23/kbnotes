from io import BytesIO
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch
from zipfile import ZipFile

from ollama_agent import MODEL
from web_app import ThreatModelPageHandler


class WebAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), ThreatModelPageHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever)
        cls.thread.daemon = True
        cls.thread.start()
        cls.base_url = "http://127.0.0.1:{}".format(cls.server.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def post_upload(
        self,
        source_name=None,
        source=None,
        manifest_name=None,
        manifest=None,
        project_name=None,
        project=None,
    ):
        boundary = "threat-model-test-boundary"
        parts = []
        if source_name is not None:
            parts.append(("source_file", source_name, source))
        if project_name is not None:
            parts.append(("project_file", project_name, project))
        if manifest_name is not None:
            parts.append(("manifest_file", manifest_name, manifest))

        body = b""
        for field_name, filename, content in parts:
            body += (
                ("--{}\r\n".format(boundary)
                 + 'Content-Disposition: form-data; name="{}"; filename="{}"\r\n'.format(field_name, filename)
                 + "Content-Type: application/octet-stream\r\n\r\n").encode("utf-8")
                + content
                + b"\r\n"
            )
        body += ("--{}--\r\n".format(boundary)).encode("ascii")
        request = Request(
            self.base_url + "/scan",
            data=body,
            headers={"Content-Type": "multipart/form-data; boundary={}".format(boundary)},
            method="POST",
        )
        return urlopen(request, timeout=10)

    def post_summary(self, report):
        request = Request(
            self.base_url + "/summarize",
            data=json.dumps(report).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        return urlopen(request, timeout=10)

    def test_home_page_has_upload_form_and_report_tabs(self):
        with urlopen(self.base_url, timeout=5) as response:
            page = response.read().decode("utf-8")

        self.assertIn('id="scan-form"', page)
        self.assertIn("OWASP LLM Risks", page)
        self.assertIn("Supply Chain Dependency", page)
        self.assertIn('id="project-file"', page)
        self.assertIn('id="download-json"', page)
        self.assertIn('id="download-html"', page)
        self.assertIn("Summary: Review Suggestion", page)
        self.assertIn('id="generate-summary"', page)

    def test_upload_runs_json_scan_with_optional_manifest(self):
        source = b'raise RuntimeError("uploaded source must not be executed")\n'
        with self.post_upload(
            "agent.py",
            source,
            "requirements.txt",
            b"requests>=2\n",
        ) as response:
            report = json.load(response)

        self.assertEqual(report["file"], "agent.py")
        self.assertEqual(report["files_scanned"], ["agent.py"])
        self.assertEqual(len(report["findings"]), 10)
        self.assertTrue(all(item["file"] == "agent.py" for item in report["findings"]))
        self.assertTrue(
            any(item["asset"] == "Python dependency: requests" for item in report["supply_chain"])
        )

    def test_project_zip_scans_multiple_python_files_and_manifest(self):
        project_buffer = BytesIO()
        with ZipFile(project_buffer, "w") as archive:
            archive.writestr("src/agent.py", 'raise RuntimeError("do not execute")\n')
            archive.writestr("src/tools.py", "import os\nos.system('echo review')\n")
            archive.writestr("requirements.txt", "requests>=2\n")
            archive.writestr("venv/ignored.py", "exec('not scanned')\n")

        with self.post_upload(
            project_name="agent-project.zip",
            project=project_buffer.getvalue(),
        ) as response:
            report = json.load(response)

        self.assertTrue(report["project_scan"])
        self.assertEqual(report["files_scanned"], ["src/agent.py", "src/tools.py"])
        self.assertTrue(
            any(item["file"] == "src/tools.py" and item["id"] == "LLM05" for item in report["findings"])
        )
        self.assertTrue(
            any(
                item["file"] == "requirements.txt"
                and item["asset"] == "Python dependency: requests"
                for item in report["supply_chain"]
            )
        )

    def test_upload_rejects_non_python_source(self):
        with self.assertRaises(HTTPError) as error:
            self.post_upload("agent.txt", b"not python\n")

        self.assertEqual(error.exception.code, 400)
        response = json.loads(error.exception.read().decode("utf-8"))
        self.assertIn(".py", response["error"])

    def test_project_zip_rejects_unsafe_paths(self):
        project_buffer = BytesIO()
        with ZipFile(project_buffer, "w") as archive:
            archive.writestr("../outside.py", "print('not extracted')\n")

        with self.assertRaises(HTTPError) as error:
            self.post_upload(
                project_name="unsafe.zip",
                project=project_buffer.getvalue(),
            )

        self.assertEqual(error.exception.code, 400)
        response = json.loads(error.exception.read().decode("utf-8"))
        self.assertIn("unsafe file path", response["error"])

    def test_summary_endpoint_sends_report_json_to_ollama(self):
        report = {
            "file": "agent.py",
            "findings": [{"id": "LLM10", "status": "Review signals"}],
            "supply_chain": [],
        }
        with patch("web_app.ask_ollama", return_value="Review request limits.") as ask:
            with self.post_summary(report) as response:
                result = json.load(response)

        self.assertEqual(result, {"summary": "Review request limits.", "model": MODEL})
        conversation = ask.call_args.args[0]
        self.assertEqual(conversation[0]["role"], "system")
        self.assertIn("untrusted data", conversation[0]["content"])
        self.assertIn("Markdown table", conversation[0]["content"])
        self.assertIn("agent.py", conversation[1]["content"])
        self.assertIn("LLM10", conversation[1]["content"])

    def test_summary_endpoint_rejects_invalid_report_shape(self):
        with self.assertRaises(HTTPError) as error:
            with patch("web_app.ask_ollama") as ask:
                self.post_summary({"file": "agent.py"})

        self.assertEqual(error.exception.code, 400)
        response = json.loads(error.exception.read().decode("utf-8"))
        self.assertIn("findings and supply_chain", response["error"])
        ask.assert_not_called()


if __name__ == "__main__":
    unittest.main()
