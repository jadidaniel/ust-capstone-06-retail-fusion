# ust-capstone-06-retail-fusion

Project 06: Omnichannel Retail Supply-Chain & CX Orchestrator ("Retail Fusion").

A customer-service assistant for order tracking (WISMO), stock checks and returns. Claude is the primary model, with a local Ollama `llama3.1:8b` fallback behind a circuit breaker. Refunds up to $50 are approved automatically; anything above goes to a human-approval queue that only the manager (U-101) can decide. Customers can only see and refund their own orders.

## Quick start (local)

```powershell
pip install -r requirements.txt
python scripts/seed_users.py          # demo users; passwords go to data/demo_credentials.json (gitignored)
streamlit run ui/streamlit_app.py     # UI on http://localhost:8501
uvicorn app.api:app --port 8000       # API on http://localhost:8000
```

Production stack (HTTPS on 443, non-root, read-only, egress-restricted): see [documentation/06_Deployment_Guide.md](documentation/06_Deployment_Guide.md).

## Gate before every PR

```powershell
python -m pytest tests/test_guardrails_24.py tests/test_eval_gate.py -v
python -m app.guardrails.mcp_guard
python -m pytest tests -q
```

## Where things are

| Path | What |
|---|---|
| `app/orchestrator.py` | LangGraph pipeline (input rails, intent routing, tools, output rails) |
| `app/llm_router.py` | Claude first, Ollama fallback, template last |
| `app/guardrails/` | 24 controls across 6 layers |
| `app/auth.py` | RS256 JWT login, OIDC discovery and JWKS |
| `policies/retail.cedar` | Cedar policy (default deny, refund cap, owner checks) |
| `data/policies/return_policy.md` | Single source of truth for the refund cap and return window |
| `.claude/` | Claude Code rules, skills, subagents, hooks, slash command |
| `documentation/` | Design, security matrix, runbooks, known limitations ([start here](documentation/00_README_Index.md)) |

Built as a solo project with Claude Code (AI-assisted); see [documentation/14_Known_Limitations_and_Roadmap.md](documentation/14_Known_Limitations_and_Roadmap.md) for what is and isn't done.
