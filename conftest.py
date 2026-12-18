"""Pytest bootstrap.

Puts the repository root on sys.path so tests can `import backend.*`
(the app uses `from backend.ai_guard import ...`), and guarantees that
importing the backend never requires a live Groq API key in CI.
"""

import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# CI-safe default: tests always mock the LLM, so the key is never used live.
os.environ.setdefault("GROQ_API_KEY", "ci-test-dummy-key")
