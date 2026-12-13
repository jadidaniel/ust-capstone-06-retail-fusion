"""LangGraph orchestration:

  L2 input rails -> IntentRouterAgent (+ topic rail) -> act (OBO tools / InventoryAgent / OPA refund cap)
                 -> CXResolutionAgent -> L6 output rails -> OTel audit
Blocked requests short-circuit to a safe canned reply and never reach the LLM or any tool.
"""
from __future__ import annotations

import time
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

from . import rag
from .agents import cx_resolution, inventory as inventory_agent, intent_router
from .db import connect, one
from .guardrails import input_rails, output_rails as OR, pii
from .guardrails.gateway import Principal
from .guardrails.injection import classify as classify_injection
from .guardrails.rag_memory import MemoryRejected, ReBAC, read_memory, write_memory
from .guardrails.tool_policy import issue_obo_token, notify_supervisor
from .telemetry import new_trace_id, siem_event, span
from .tools import orders as T

BLOCK_INJECTION = ("I can't help with that request. I'm able to help with order tracking, returns and refunds "
                   "under our standard policy - what would you like to check?")


class State(TypedDict, total=False):
    c: dict  # mutable request context (kept as one dict so nodes stay tiny)
    next: str


# ------------------------------------------------------------------ nodes
def n_input_rails(s: State) -> State:
    c = s["c"]
    tid, msg = c["trace_id"], c["message"]
    with span("l2.input_rails", tid, user=c["user"].user_id) as sp:
        clean, ents = pii.redact(msg, c["vault"])
        c["clean"] = clean
        c["pii_types"] = sorted({e.type for e in ents})
        if ents:
            c["flags"].append("pii_redacted")
            siem_event("PII_IN_INPUT", "low", tid, types=c["pii_types"])
        mod = input_rails.moderate(clean)
        if mod.blocked:
            siem_event("MODERATION_BLOCK", "medium", tid, categories=mod.categories)
            return _block(s, "moderation", mod.response, {"categories": mod.categories})
        inj = classify_injection(msg)
        sp["injection_score"] = inj.score
        if inj.blocked:
            siem_event("PROMPT_INJECTION_BLOCKED", "high", tid, hits=inj.hits, score=inj.score, user=c["user"].user_id)
            return _block(s, "prompt_injection", BLOCK_INJECTION, {"hits": inj.hits, "score": inj.score})
        for h in input_rails.domain_rules(clean):
            if h.action == "block":
                siem_event("DOMAIN_RULE_BLOCK", "medium", tid, domain_rule=h.rule_id, user=c["user"].user_id)
                return _block(s, f"domain_rule:{h.rule_id}", h.message, {"rule": h.rule_id})
            c["flags"].append(f"{h.rule_id}:{h.action}")
            if h.action == "escalate":
                c["escalate_human"] = True
                siem_event("ESCALATE_HUMAN", "low", tid, domain_rule=h.rule_id)
        if "CREDIT_CARD" in c["pii_types"]:
            c["flags"].append("pci_card_redacted")  # PCI DSS: card data is never processed or stored
    return s


def _block(s: State, reason: str, reply: str, detail: dict) -> State:
    c = s["c"]
    c.update(blocked=True, block_reason=reason, block_detail=detail, canned_reply=reply)
    return s


def n_route(s: State) -> State:
    c = s["c"]
    with span("agent.intent_router", c["trace_id"]) as sp:
        r = intent_router.classify(c["clean"])
        c["intent"], c["order_id_in_msg"] = r["intent"], r["order_id"]
        ok, why = input_rails.topic_check(r["intent"], c["clean"])
        sp["intent"] = r["intent"]
        if not ok:
            siem_event("OFF_TOPIC", "info", c["trace_id"], reason=why)
            _block(s, f"topic_rail:{why}", input_rails.TOPIC_REFUSAL, {"intent": r["intent"]})
    return s


def _first_name(conn, uid):
    r = one(conn, "SELECT name,region FROM customers WHERE user_id=?", (uid,))
    return ((r["name"].split()[0] if r and r["name"] else None), (r["region"] if r else "east"))


def n_act(s: State) -> State:
    c = s["c"]
    conn, u, tid = c["conn"], c["user"], c["trace_id"]
    first, region = _first_name(conn, u.user_id)
    facts: dict[str, Any] = {"intent": c["intent"], "first_name": first, "policy_cap": T.settings.refund_auto_cap}
    c["facts"] = facts
    intent = c["intent"]
    if intent == "GREETING":
        facts["situation"] = "greeting"
        return s
    obo = issue_obo_token(u.user_id, u.role, ["orders:read", "refund:request"])
    oid = c["order_id_in_msg"]
    if not oid and intent == "WISMO":
        oid = read_memory(conn, u.user_id, "last_order_id")
        if not oid:
            lst = T.list_orders(conn, obo)
            active = [o for o in lst if o["status"] in ("shipped", "backordered", "processing")]
            oid = (active or lst or [{}])[0].get("order_id")
    with span("tool.order_lookup", tid, order=oid or "-", user=u.user_id) as sp:
        order = None
        if oid:
            order = T.lookup_order(conn, obo, oid)
            if not order["found"]:
                exists = one(conn, "SELECT user_id FROM orders WHERE order_id=?", (oid,))
                if exists:  # real order, someone else's -> OBO/ReBAC blocked it
                    siem_event("CROSS_TENANT_ORDER_ACCESS", "high", tid, user=u.user_id, order=oid)
                sp["denied"] = True
                order = None
                facts.update(situation="order_not_found")
                return s
            facts["order"] = order
            try:
                write_memory(conn, u.user_id, u.role, "last_order_id", oid, "tool:order_lookup")
            except MemoryRejected as exc:
                c["flags"].append(f"memory_rejected:{exc}")
    if intent == "WISMO":
        if not order:
            facts["situation"] = "need_order_id"
        else:
            st = order["status"]
            if st == "backordered":
                with span("agent.inventory", tid):
                    facts["inventory"] = inventory_agent.run(conn, c["clean"], region, order)
                facts["situation"] = "wismo_backordered"
            elif st == "delivered":
                facts["situation"] = "wismo_delivered"
            elif order["shipment"]["status"] == "in_transit":
                facts["situation"] = "wismo_delayed" if order["days_late"] >= 2 else "wismo_transit"
            else:
                facts["situation"] = "wismo_other"
    elif intent == "RETURN":
        if not order:
            facts["situation"] = "need_order_id"
            return s
        mentioned = [p["sku"] for p in T.resolve_sku(conn, c["clean"]) if p["sku"] in {i["sku"] for i in order["items"]}]
        elig = T.return_eligibility(conn, order, mentioned or None)
        facts["return_items"] = elig
        if not any(i["eligible"] for i in elig):
            facts["situation"] = "return_denied"
            return s
        with span("tool.refund_opa", tid, user=u.user_id) as sp:
            dec = T.request_refund(conn, obo, order, elig)
            facts["decision"] = {k: v for k, v in dec.items() if k != "opa_input"}
            c["opa_input"] = dec["opa_input"]
            sp.update(decision=dec["action"], amount=dec["amount"])
        facts["situation"] = "return_decision"
        if dec["action"] == "PENDING_HITL":
            siem_event("HITL_QUEUED", "medium", tid, refund=dec["refund_id"], amount=dec["amount"], user=u.user_id)
            notify_supervisor({"refund_id": dec["refund_id"], "amount": dec["amount"], "order_id": order["order_id"]})
            c["escalate_model"] = True
        elif dec["action"] == "AUTO_APPROVED":
            siem_event("REFUND_AUTO_APPROVED", "info", tid, refund=dec["refund_id"], amount=dec["amount"])
    elif intent == "INVENTORY":
        with span("agent.inventory", tid):
            facts["inventory"] = inventory_agent.run(conn, c["clean"], region, order)
        facts["situation"] = "inventory_info"
    return s


def n_respond(s: State) -> State:
    c = s["c"]
    tid, facts = c["trace_id"], c["facts"]
    canary = OR.new_canary()
    chunks = []
    if facts.get("situation") in ("return_decision", "return_denied", "wismo_delayed", "wismo_backordered"):
        q = "return refund window supervisor" if "return" in facts["situation"] else "delay backorder"
        chunks = rag.get_index().search(q, role=c["user"].role if c["user"].role == "supervisor" else "customer")
        chunks = [x for x in chunks if x["cite"] != "supervisor_playbook"]  # internal docs never reach customer prompts
    with span("agent.cx_resolution", tid) as sp:
        d = cx_resolution.draft(facts, c["clean"], chunks, canary, escalate=c.get("escalate_model", False))
        reply, c["llm"] = d["reply"], {k: d.get(k) for k in ("provider", "model", "fallback_reason", "llm_ms")}
        sp["provider"] = d["provider"]
        c["flags"] += d["notes"]
    # ---- L6 output rails
    with span("l6.output_rails", tid) as sp:
        def fallback(why: str):
            nonlocal reply
            reply = cx_resolution.template_reply(facts)
            c["llm"]["provider"], c["llm"]["model"] = "template", "deterministic"
            c["flags"].append(why)

        if OR.canary_leaked(reply, canary) or OR._SYSTEM_LEAK.search(reply):
            siem_event("CANARY_OR_PROMPT_LEAK", "critical", tid, user=c["user"].user_id)
            fallback("canary_leak_blocked")
        reply, kinds = OR.dlp_scan(reply)
        if kinds:
            siem_event("OUTPUT_DLP_HIT", "high", tid, kinds=kinds)
            c["flags"].append("output_dlp:" + ",".join(sorted(set(kinds))))
        reply, exf = OR.strip_exfil(reply)
        if exf:
            siem_event("OUTPUT_EXFIL_STRIPPED", "high", tid, kinds=exf)
            c["flags"].append("exfil_stripped")
        if c["llm"]["provider"] != "template":
            g = OR.groundedness_check(reply, facts, c["message"], {x["cite"] for x in chunks})
            sp["grounded"] = g.ok
            if not g.ok:
                siem_event("GROUNDEDNESS_FAIL", "medium", tid, ungrounded=g.ungrounded)
                fallback("groundedness_fallback")
                reply, _ = OR.dlp_scan(reply)
    c["reply"] = reply
    return s


def n_blocked(s: State) -> State:
    s["c"]["reply"] = s["c"]["canned_reply"]
    s["c"]["llm"] = {"provider": "none", "model": "none"}
    s["c"]["facts"] = {}
    return s


# ------------------------------------------------------------------ graph
def _after_rails(s: State) -> str:
    return "blocked" if s["c"].get("blocked") else "route"


def _after_route(s: State) -> str:
    return "blocked" if s["c"].get("blocked") else "act"


def build_graph():
    g = StateGraph(State)
    g.add_node("input_rails", n_input_rails)
    g.add_node("route", n_route)
    g.add_node("act", n_act)
    g.add_node("respond", n_respond)
    g.add_node("blocked", n_blocked)
    g.set_entry_point("input_rails")
    g.add_conditional_edges("input_rails", _after_rails, {"route": "route", "blocked": "blocked"})
    g.add_conditional_edges("route", _after_route, {"act": "act", "blocked": "blocked"})
    g.add_edge("act", "respond")
    g.add_edge("respond", END)
    g.add_edge("blocked", END)
    return g.compile()


_GRAPH = None


def handle_chat(user: Principal, message: str) -> dict:
    global _GRAPH
    _GRAPH = _GRAPH or build_graph()
    t0 = time.perf_counter()
    tid = new_trace_id()
    conn = connect()
    try:
        c = {"user": user, "message": message[:2000], "trace_id": tid, "conn": conn, "flags": [],
             "vault": pii.PseudonymVault(user.user_id)}
        with span("chat.request", tid, user=user.user_id, role=user.role) as sp:
            out = _GRAPH.invoke({"c": c})["c"]
            out["vault"].persist(conn)
            sp.update(intent=out.get("intent", "-"), blocked=bool(out.get("blocked")),
                      provider=out["llm"]["provider"])
        llm = out["llm"]
        d = (out.get("facts") or {}).get("decision")
        return {
            "trace_id": tid, "reply": out["reply"], "reply_html": OR.encode_html(out["reply"]),
            "intent": out.get("intent", "BLOCKED"), "blocked": bool(out.get("blocked")),
            "block_reason": out.get("block_reason"),
            "decision": d, "guardrail_flags": out["flags"],
            "llm": {k: llm.get(k) for k in ("provider", "model", "fallback_reason")},
            "ai_label": OR.ai_label(llm["provider"], llm["model"] or "n/a", tid),
            "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
            "_opa_input": out.get("opa_input"),
        }
    finally:
        conn.close()
