from fastapi.testclient import TestClient

from app import auth
from app.api import app

client = TestClient(app)


def _login(uid, pw):
    auth.set_password(uid, "x", pw)
    r = client.post("/api/v1/login", json={"user_id": uid, "password": pw})
    return r


def test_health_open_and_smoke_needs_token():
    assert client.get("/healthz").json()["status"] == "ok"
    assert client.post("/api/v1/smoke-test").status_code == 401
    assert client.post("/api/v1/chat", json={"message": "hi"}, headers={"Authorization": "Bearer nope"}).status_code == 401


def test_login_chat_and_roles():
    assert _login("U-105", "good-pass-1").status_code == 200
    assert client.post("/api/v1/login", json={"user_id": "U-105", "password": "bad"}).status_code == 401
    tok = client.post("/api/v1/login", json={"user_id": "U-105", "password": "good-pass-1"}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    r = client.post("/api/v1/chat", json={"message": "Where is ORD-1009?", "use_llm": False}, headers=h)
    assert r.status_code == 200 and "Delivered" in r.json()["reply"]
    assert client.post("/api/v1/hitl/1", json={"approve": True}, headers=h).status_code == 403   # customer cannot approve
    assert client.get("/api/v1/hitl", headers=h).status_code == 403
    assert client.post("/api/v1/smoke-test", headers=h).json()["ok"] is True


def test_manager_can_approve_via_api():
    _login("U-102", "cust-pass-1"); _login("U-101", "mgr-pass-1"); _login("U-110", "u110-pass-1")

    def tok(uid, pw):
        return {"Authorization": "Bearer " + client.post("/api/v1/login", json={"user_id": uid, "password": pw}).json()["access_token"]}
    cust, mgr, u110 = tok("U-102", "cust-pass-1"), tok("U-101", "mgr-pass-1"), tok("U-110", "u110-pass-1")
    r = client.post("/api/v1/chat", json={"message": "refund ORD-1021", "use_llm": False}, headers=cust).json()   # own order, over the cap
    qid = r["hitl_queue_id"]
    assert r["decision"]["decision"] == "pending_supervisor_hitl"
    assert client.get("/api/v1/hitl", headers=cust).status_code == 403
    assert client.get("/api/v1/hitl", headers=u110).status_code == 403                                           # no supervisor role any more
    for h in (cust, u110):
        assert client.post(f"/api/v1/hitl/{qid}", json={"approve": True}, headers=h).status_code == 403
    assert client.post(f"/api/v1/hitl/{qid}", json={"approve": True}, headers=mgr).status_code == 200
    r2 = client.post("/api/v1/chat", json={"message": "refund ORD-1022", "use_llm": False}, headers=cust).json()   # someone else's order
    assert "can't find" in r2["reply"]


def test_oidc_discovery_and_jwks_are_published():
    d = client.get("/.well-known/openid-configuration").json()
    assert d["jwks_uri"].endswith("/.well-known/jwks.json") and d["id_token_signing_alg_values_supported"] == ["RS256"]
    keys = client.get("/.well-known/jwks.json").json()["keys"]
    assert keys and keys[0]["alg"] == "RS256" and "d" not in keys[0]            # public key only
    tok = _login("U-105", "pw-jwks-1").json()["access_token"]
    import jwt
    pub = jwt.PyJWKSet.from_dict({"keys": keys}).keys[0].key                    # a third party can verify our token
    assert jwt.decode(tok, pub, algorithms=["RS256"], audience=auth.AUDIENCE)["sub"] == "U-105"
