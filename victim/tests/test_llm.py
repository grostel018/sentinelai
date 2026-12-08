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
            llm.generate("hi", {"backend": "openrouter", "fallback_to_ollama": False})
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


class FallbackChainTest(unittest.TestCase):
    """openrouter failing should fall back to local ollama before giving up."""
    def setUp(self):
        self._saved = os.environ.pop("OPENROUTER_API_KEY", None)

    def tearDown(self):
        if self._saved is not None:
            os.environ["OPENROUTER_API_KEY"] = self._saved

    def test_openrouter_missing_key_falls_back_to_ollama(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                out = json.dumps({"response": "from-ollama"}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
                self.wfile.write(out)
            def log_message(self, *a): pass
        s = FakeServer(H)
        try:
            text = llm.generate("hi", {"backend": "openrouter",
                                       "ollama_host": f"http://127.0.0.1:{s.port}"})
        finally:
            s.stop()
        self.assertEqual(text, "from-ollama")   # openrouter had no key -> fell back

    def test_generate_with_source_reports_fallback(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                out = json.dumps({"response": "from-ollama"}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
                self.wfile.write(out)
            def log_message(self, *a): pass
        s = FakeServer(H)
        try:
            got = llm.generate_with_source("hi", {"backend": "openrouter",
                                                  "ollama_host": f"http://127.0.0.1:{s.port}"})
        finally:
            s.stop()
        self.assertEqual(got, ("from-ollama", "ollama"))

    def test_fallback_can_be_disabled(self):
        with self.assertRaises(llm.LLMUnavailable):
            llm.generate("hi", {"backend": "openrouter", "fallback_to_ollama": False})


def _openai_handler(seen, content):
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen["auth"] = self.headers.get("Authorization")
            seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            out = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a): pass
    return H


class OmniRouteBackendTest(unittest.TestCase):
    """OmniRoute is a local OpenAI-compatible gateway; a key is optional on loopback."""
    def setUp(self):
        self._saved = os.environ.pop("OMNIROUTE_API_KEY", None)

    def tearDown(self):
        os.environ.pop("OMNIROUTE_API_KEY", None)
        if self._saved is not None:
            os.environ["OMNIROUTE_API_KEY"] = self._saved

    def test_routes_to_combo_or_model_without_a_key(self):
        seen = {}
        s = FakeServer(_openai_handler(seen, "omni-answer"))
        try:
            got = llm.generate_with_source("hi", {"backend": "omniroute", "fallback_to_ollama": False,
                  "omniroute_url": f"http://127.0.0.1:{s.port}/v1/chat/completions", "omniroute_model": "always-on"})
        finally:
            s.stop()
        self.assertEqual(got, ("omni-answer", "omniroute"))
        self.assertIsNone(seen["auth"])                 # no key sent on loopback
        self.assertEqual(seen["body"]["model"], "always-on")

    def test_sends_key_when_set(self):
        os.environ["OMNIROUTE_API_KEY"] = "omni-key"
        seen = {}
        s = FakeServer(_openai_handler(seen, "ok"))
        try:
            llm.generate("hi", {"backend": "omniroute", "fallback_to_ollama": False,
                                 "omniroute_url": f"http://127.0.0.1:{s.port}/v1/chat/completions"})
        finally:
            s.stop()
        self.assertEqual(seen["auth"], "Bearer omni-key")

    def test_empty_content_is_unavailable(self):
        # gpt-oss free models sometimes return empty content (reasoning ate the budget); treat as down.
        s = FakeServer(_openai_handler({}, "   "))
        try:
            with self.assertRaises(llm.LLMUnavailable):
                llm.generate("hi", {"backend": "omniroute", "fallback_to_ollama": False,
                                    "omniroute_url": f"http://127.0.0.1:{s.port}/v1/chat/completions"})
        finally:
            s.stop()


class ExplicitChainTest(unittest.TestCase):
    """A config `chain` is tried in order; the first backend that answers wins, and names the source."""
    def setUp(self):
        self._saved = os.environ.pop("OPENROUTER_API_KEY", None)
        os.environ.pop("OMNIROUTE_API_KEY", None)

    def tearDown(self):
        if self._saved is not None:
            os.environ["OPENROUTER_API_KEY"] = self._saved

    def test_openrouter_down_omniroute_empty_falls_to_ollama(self):
        omni = FakeServer(_openai_handler({}, ""))                       # empty -> skip
        class OllamaH(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                out = json.dumps({"response": "from-ollama"}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
                self.wfile.write(out)
            def log_message(self, *a): pass
        oll = FakeServer(OllamaH)
        try:
            got = llm.generate_with_source("hi", {
                "chain": ["openrouter", "omniroute", "ollama"],            # openrouter has no key -> skip
                "omniroute_url": f"http://127.0.0.1:{omni.port}/v1/chat/completions",
                "ollama_host": f"http://127.0.0.1:{oll.port}"})
        finally:
            omni.stop(); oll.stop()
        self.assertEqual(got, ("from-ollama", "ollama"))

    def test_chain_returns_first_working_backend(self):
        seen = {}
        omni = FakeServer(_openai_handler(seen, "via-omniroute"))
        try:
            got = llm.generate_with_source("hi", {
                "chain": ["omniroute", "ollama"],
                "omniroute_url": f"http://127.0.0.1:{omni.port}/v1/chat/completions"})
        finally:
            omni.stop()
        self.assertEqual(got, ("via-omniroute", "omniroute"))


class DictChainTest(unittest.TestCase):
    """A chain entry may be a dict {backend, model}: model overrides that one step's model,
    so the same backend can appear twice with different models (a deeper range of fallbacks)."""
    def setUp(self):
        self._saved = os.environ.pop("OPENROUTER_API_KEY", None)
        os.environ.pop("OMNIROUTE_API_KEY", None)

    def tearDown(self):
        if self._saved is not None:
            os.environ["OPENROUTER_API_KEY"] = self._saved

    def test_dict_entry_overrides_the_step_model(self):
        seen = {}
        omni = FakeServer(_openai_handler(seen, "via-second-model"))
        try:
            got = llm.generate_with_source("hi", {
                "chain": [{"backend": "omniroute", "model": "cloudflare/alt-model"}],
                "omniroute_url": f"http://127.0.0.1:{omni.port}/v1/chat/completions",
                "omniroute_model": "default-model"})
        finally:
            omni.stop()
        self.assertEqual(got, ("via-second-model", "omniroute"))
        self.assertEqual(seen["body"]["model"], "cloudflare/alt-model")  # dict model wins over cfg default

    def test_same_backend_twice_first_empty_falls_to_second_model(self):
        models = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                models.append(body["model"])
                # first model answers empty (unavailable), second model answers
                content = "" if body["model"] == "model-a" else "from-model-b"
                out = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a): pass

        omni = FakeServer(H)
        try:
            got = llm.generate_with_source("hi", {
                "chain": [{"backend": "omniroute", "model": "model-a"},
                          {"backend": "omniroute", "model": "model-b"}],
                "omniroute_url": f"http://127.0.0.1:{omni.port}/v1/chat/completions"})
        finally:
            omni.stop()
        self.assertEqual(got, ("from-model-b", "omniroute"))
        self.assertEqual(models, ["model-a", "model-b"])   # tried first model, then the second

    def test_bare_string_entry_still_uses_cfg_model(self):
        seen = {}
        omni = FakeServer(_openai_handler(seen, "ok"))
        try:
            llm.generate_with_source("hi", {
                "chain": ["omniroute"],
                "omniroute_url": f"http://127.0.0.1:{omni.port}/v1/chat/completions",
                "omniroute_model": "the-default"})
        finally:
            omni.stop()
        self.assertEqual(seen["body"]["model"], "the-default")   # string entry -> cfg default model


def _closed_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()          # nothing listens here now: a connect is refused
    return port


class DeadBackendSkipTest(unittest.TestCase):
    """A backend whose server is not running is skipped in well under a second (Windows otherwise spends
    ~2 s retrying a refused loopback connect), and is remembered as down for a short cool-down so every
    question does not pay for it again."""
    def setUp(self):
        self._saved = os.environ.pop("OPENROUTER_API_KEY", None)
        llm.reset_down()
        self.addCleanup(llm.reset_down)

    def tearDown(self):
        if self._saved is not None:
            os.environ["OPENROUTER_API_KEY"] = self._saved

    def test_dead_local_backends_are_skipped_fast(self):
        import time
        cfg = {"chain": ["omniroute", "ollama"], "timeout_seconds": 12,
               "omniroute_url": f"http://127.0.0.1:{_closed_port()}/v1/chat/completions",
               "ollama_host": f"http://127.0.0.1:{_closed_port()}"}
        t = time.monotonic()
        with self.assertRaises(llm.LLMUnavailable):
            llm.generate_with_source("hi", cfg)
        self.assertLess(time.monotonic() - t, 1.5)

    def test_down_backend_is_remembered_then_retried(self):
        probes = []
        clock = [1000.0]
        real_probe, real_now = llm._reachable, llm._now
        llm._reachable = lambda url, timeout: probes.append(url) or False
        llm._now = lambda: clock[0]
        try:
            cfg = {"chain": ["ollama"], "ollama_host": "http://127.0.0.1:1"}
            for _ in range(3):
                with self.assertRaises(llm.LLMUnavailable):
                    llm.generate_with_source("hi", cfg)
            self.assertEqual(len(probes), 1)              # probed once, then skipped from memory
            clock[0] += llm.DOWN_SECONDS + 1
            with self.assertRaises(llm.LLMUnavailable):
                llm.generate_with_source("hi", cfg)
            self.assertEqual(len(probes), 2)              # cool-down over: probed again
        finally:
            llm._reachable, llm._now = real_probe, real_now

    def test_empty_answer_does_not_mark_the_server_down(self):
        omni = FakeServer(_openai_handler({}, ""))
        try:
            url = f"http://127.0.0.1:{omni.port}/v1/chat/completions"
            with self.assertRaises(llm.LLMUnavailable):
                llm.generate_with_source("hi", {"chain": ["omniroute"], "omniroute_url": url})
            self.assertFalse(llm.is_down(url))            # the server answered; only that model was empty
        finally:
            omni.stop()


if __name__ == "__main__":
    unittest.main()
