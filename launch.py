"""
SecureWatch launcher — run this directly with:  python launch.py
Clears stale bytecode, sets env vars, then starts the Flask dev server.
"""
import os, sys, shutil, pathlib, subprocess

HERE = pathlib.Path(__file__).parent

# --- clear stale bytecode cache ---
cache = HERE / "src" / "securewatch" / "__pycache__"
if cache.exists():
    for f in cache.glob("*.pyc"):
        f.unlink()
    print(f"[launcher] Cleared {cache}")

# --- environment ---
os.environ.setdefault("SW_SECRET", "dev-secret-key-change-in-production-00000000000000")
os.environ.setdefault("SW_DEMO",   "1")
os.environ.setdefault("SW_HOST",   "127.0.0.1")
os.environ.setdefault("SW_PORT",   "5000")

print(f"[launcher] Starting SecureWatch on http://127.0.0.1:5000 ...")

# --- insert src path and start the app in-process (no subprocess needed) ---
sys.path.insert(0, str(HERE / "src"))
from securewatch.app import create_app

app = create_app()
import securewatch.core as core

host = os.environ["SW_HOST"]
port = int(os.environ["SW_PORT"])

print(f"[launcher]  -> http://{host}:{port}")
print(f"[launcher]  -> Demo mode: {os.environ['SW_DEMO'] == '1'}")
print(f"[launcher] Press Ctrl+C to stop.\n")

app.run(host=host, port=port, debug=False, threaded=True)
