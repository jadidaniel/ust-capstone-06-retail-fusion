# Retail Supply-Chain & CX Orchestrator: Documentation Set

Project 06, UST Global AI Architect Capstone (Strativity CX). This folder is the single place for design, operations and assurance documents. Everything here describes what is **actually built** in this repository; gaps are listed honestly in [14_Known_Limitations_and_Roadmap.md](14_Known_Limitations_and_Roadmap.md).

## Document map

| # | Document | Audience | Purpose |
|---|---|---|---|
| 01 | [High-Level Design](01_HLD.md) | Architects, reviewers | Context, architecture, components, flows, deployment topology, NFRs |
| 02 | [Low-Level Design](02_LLD.md) | Engineers | Modules, functions, sequences, state machines, algorithms, config |
| 03 | [Security & Guardrails Matrix](03_Security_Guardrails_Matrix.md) | Security, auditors | The 24 controls mapped to code, tests and evidence |
| 04 | [API Specification](04_API_Specification.md) | Integrators | Endpoints, auth, errors (plus `documentation/openapi.json`) |
| 05 | [Data Model & Retention](05_Data_Model_and_Retention.md) | Engineers, DPO | Tables, relationships, retention, erasure |
| 06 | [Deployment Guide](06_Deployment_Guide.md) | DevOps | Local run, Docker stack, config reference, hardening |
| 07 | [Operations Runbook](07_Operations_Runbook.md) | Operators | Day-2 tasks, health checks, troubleshooting |
| 08 | [Incident Response Runbook](08_Incident_Response_Runbook.md) | SOC, on-call | Playbooks for security and availability incidents |
| 09 | [Test Strategy & Go-Live Checklist](09_Test_Strategy_and_Go_Live_Checklist.md) | QA, leads | Test layers, KPI gates, release checklist |
| 10 | [User Guide & Demo Script](10_User_Guide_and_Demo_Script.md) | Customers, manager, demo | Roles, how to use the UI, demo walk-through |
| 11 | [Threat Model](11_Threat_Model.md) | Security | STRIDE and OWASP LLM Top 10 mapping |
| 12 | [Compliance & Privacy](12_Compliance_and_Privacy.md) | DPO, compliance | GDPR, India DPDP, PCI DSS, consumer protection |
| 13 | [Architecture Decision Records](13_ADRs.md) | Everyone | Why the design looks the way it does |
| 14 | [Known Limitations & Roadmap](14_Known_Limitations_and_Roadmap.md) | Sponsors, leads | What is not done, risks, next steps |
| 15 | [Developer Guide](15_Developer_Guide.md) | Contributors | Setup, repo layout, branching, PR gate, conventions |

## One-paragraph summary

A customer chat orchestrator for WISMO ("where is my order"), returns/refunds and stock checks. Messages pass through six guardrail layers; a LangGraph pipeline routes them to three agents (intent router, inventory, CX resolution). Claude (via the company gateway) is always tried first and local Ollama `llama3.1:8b` answers only when Claude fails. Refunds are policy-as-code: any customer may start a refund for **their own** order; up to **$50** it is auto-approved, above **$50** it waits in a queue and only the **manager (U-101)** can approve it. Every action is audited persistently with OpenTelemetry spans and Sigma-style security events.

## Quick facts

| Item | Value |
|---|---|
| Language / stack | Python 3.12+, FastAPI, Streamlit, LangGraph, ChromaDB, SQLite, OpenTelemetry |
| LLMs | Claude (gateway alias in `ANTHROPIC_MODEL`) primary; Ollama `llama3.1:8b` fallback |
| Roles | customer (default, includes U-110), manager U-101 (the only approver) |
| Tests | 90 passing (`pytest tests`), gate = `tests/test_guardrails_24.py` + `tests/test_eval_gate.py` |
| Run (dev) | `streamlit run ui/streamlit_app.py` (UI) / `uvicorn app.api:app` (API) |
| Run (prod-like) | `docker compose -f docker-compose.prod.yml up -d --build` (HTTPS on 443; create a cert first with `python scripts/make_dev_cert.py`) |

## Conventions used in these documents

- "Verified" means exercised by an automated test or a live run during development. "Designed" or "Not verified" means the code or config exists but was not exercised.
- Paths are relative to the repository root.
- All data in the repository (orders, users) is synthetic. No real customer data or card data is stored.
- Secrets are never written in documents. Where a secret is needed, the document names the file or variable that holds it.

## Document control

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-12-13 | First complete documentation set |
