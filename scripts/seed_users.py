"""Create demo users with random passwords. Writes data/demo_credentials.json (demo-only, gitignored)."""
import json
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app import auth, policy  # noqa: E402

creds = {}
for n in range(101, 111):
    uid = f"U-{n}"
    pw = secrets.token_urlsafe(9)
    auth.set_password(uid, policy.role_of(uid), pw)
    creds[uid] = {"role": policy.role_of(uid), "password": pw}
(ROOT / "data" / "demo_credentials.json").write_text(json.dumps(creds, indent=2))
print(f"Seeded {len(creds)} demo users -> data/demo_credentials.json (not printed)")
