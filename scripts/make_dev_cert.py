"""Create a self-signed TLS certificate for local/staging nginx (deploy/certs). Use a real certificate in production."""
import shutil
import subprocess
from pathlib import Path

out = Path(__file__).resolve().parent.parent / "deploy" / "certs"
out.mkdir(parents=True, exist_ok=True)
openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
                "-keyout", str(out / "server.key"), "-out", str(out / "server.crt"),
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
               check=True, capture_output=True)
print("wrote", out / "server.crt", "and server.key (self-signed, 365 days)")
