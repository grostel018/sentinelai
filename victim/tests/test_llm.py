import http.server
import json
import os
import sys
import threading
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import llm


class FakeServer:
    def __init__(self, handler):
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_port

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


class OllamaBackendTest(unittest.TestCase):
    def test_generate_returns_response(self):
        seen = {}

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                seen["path"] = self.path
                seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                out = json.dumps({"response": "hello"}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a): pass

        s = FakeServer(H)
        try:
            text = llm.generate("hi", {"backend": "ollama", "ollama_host": f"http://127.0.0.1:{s.port}"})
        finally:
            s.stop()
        self.assertEqual(text, "hello")
        self.assertEqual(seen["path"], "/api/generate")

    def test_unreachable_raises_unavailable(self):
        with self.assertRaises(llm.LLMUnavailable):
            llm.generate("hi", {"backend": "ollama", "ollama_host": "http://127.0.0.1:9", "timeout_seconds": 2})


class OpenRouterBackendTest(unittest.TestCase):
    def setUp(self):
        self._saved = os.environ.pop("OPENROUTER_API_KEY", None)

    def tearDown(self):
        if self._saved is not None:
            os.environ["OPENROUTER_API_KEY"] = self._saved
        else:
            os.environ.pop("OPENROUTER_API_KEY", None)

    def test_missing_key_raises_unavailable(self):
        with self.assertRaises(llm.LLMUnavailable):
            llm.generate("hi", {"backend": "openrouter"})
        self.assertFalse(llm.available({"backend": "openrouter"}))

    def test_sends_bearer_key_and_parses_choice(self):
        os.environ["OPENROUTER_API_KEY"] = "secret-key"
        seen = {}

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                seen["auth"] = self.headers.get("Authorization")
                seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                out = json.dumps({"choices": [{"message": {"content": "answer"}}]}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a): pass

        s = FakeServer(H)
        try:
            text = llm.generate("hi", {"backend": "openrouter",
                                       "openrouter_url": f"http://127.0.0.1:{s.port}/v1", "openrouter_model": "m"})
        finally:
            s.stop()
        self.assertEqual(text, "answer")
        self.assertEqual(seen["auth"], "Bearer secret-key")
        self.assertEqual(seen["body"]["messages"][0]["content"], "hi")
        self.assertTrue(llm.available({"backend": "openrouter"}))


if __name__ == "__main__":
    unittest.main()
