"""Entry point. SW_MTLS=1 enforces mutual TLS (run scripts/gen_certs.py first)."""
import os, ssl, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent / "src"))
from securewatch.app import create_app

if __name__ == "__main__":
    app = create_app()
    host, port = os.environ.get("SW_HOST", "127.0.0.1"), int(os.environ.get("SW_PORT", "8443" if os.environ.get("SW_MTLS") == "1" else "5000"))
    ctx = None
    if os.environ.get("SW_MTLS") == "1":
        d = Path(os.environ.get("SW_CERTS", Path(__file__).parent / "certs"))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(d / "server.crt", d / "server.key")
        ctx.load_verify_locations(d / "ca.crt")
        ctx.verify_mode = ssl.CERT_REQUIRED  # server rejects clients without a CA-signed cert
    app.run(host=host, port=port, ssl_context=ctx, debug=False, threaded=True)
