"""LangGraph orchestrator:
rails(L2) -> route(IntentRouterAgent) -> act(Inventory / order tools / OPA) -> resolve(CXResolutionAgent) -> output(L6)
"""
from __future__ import annotations

import re
import time
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

from . import tools
from .agents import cx, inventory
from .agents.intent import classify
from .audit import digest, security_event, span
from .config import get_settings
from .guardrails import rag
from .guardrails.gateway import Principal
from .guardrails.input_rails import run_input_rails
from .guardrails.output_rails import AI_LABEL, encode_html, new_canary, run_output_rails

_ACTION_Q = re.compile(r"\b(can i|could i|am i eligible|is it eligible|eligible|eligibility|policy|how (do|long|can)|what (is|are|if)|do you accept)\b", re.I)


class State(TypedDict, total=False):
    principal: Principal
    message: str
    trace_id: str
    rail: Any
    intent: str
    order_id: str | None
    sku: str | None
    facts: dict
    draft: str
    reply: str
    action: dict | None
    llm: dict
    chunks: list
    canary: str
    violations: list
    blocked: bool
    block_control: int
    block_category: str


def n_rails(st: State) -> State:
    with span("input_rails", st["trace_id"]) as a:
        r = run_input_rails(st["message"])
        a["blocked"] = r.blocked; a["control"] = r.control; a["input_digest"] = digest(st["message"])
        if r.blocked:
            security_event(f"Input rail blocked: {r.category}", r.control, "high" if r.control in (5, 8) else "medium",
                           st["trace_id"], principal=st["principal"].sub, category=r.category, input_digest=digest(st["message"]))
            return {"rail": r, "blocked": True, "reply": r.message, "block_control": r.control,
                    "block_category": r.category, "facts": {}, "action": None, "llm": {"provider": "none"}, "violations": []}
        return {"rail": r, "blocked": False}


def n_route(st: State) -> State:
    with span("intent_router", st["trace_id"]) as a:
        it = classify(st["rail"].sanitized)
        a["intent"] = it.intent
        return {"intent": it.intent, "order_id": it.order_id, "sku": it.sku}


def n_act(st: State) -> State:
    p, tid, order_id = st["principal"], st["trace_id"], st["order_id"]
    cap = get_settings().refund_cap
    msg = st["rail"].sanitized
    action = None
    with span("act", tid, intent=st["intent"]):
        if st["intent"] == "WISMO":
            order = tools.get_order(p, order_id, tid) if order_id else None
            draft, facts = cx.draft_wismo(order, order_id, [] if order_id else tools.list_orders(p))
        elif st["intent"] == "INVENTORY":
            inv = inventory.find(p, msg, st["sku"], order_id, tid)
            draft, facts = cx.draft_inventory(inv)
        else:  # RETURN
            wants = not _ACTION_Q.search(msg)
            order = tools.get_order(p, order_id, tid) if order_id else None
            elig = tools.eligibility(order) if order else None
            replacement = None
            if order and elig and elig.eligible and order["items"]:
                inv = inventory.find(p, "", order["items"][0]["sku"], order_id, tid)
                replacement = {"nearest": inv["nearest"]} if inv.get("nearest") else None
            res: dict = {}
            if order_id and wants and order:
                res = tools.request_refund(p, order_id, "customer return request", tid)
                if res.get("refund"):
                    action = {"type": "refund", "refund_id": res["refund"]["id"], "amount": res["refund"]["amount"],
                              "status": res["refund"]["status"], "requires_supervisor": res["refund"]["status"] == "pending_hitl"}
            elif order_id and not order:
                res = {"code": "not_found"}
            draft, facts = cx.draft_return(res, order_id, wants, order, elig, replacement, cap)
            if replacement:
                facts = dict(facts, replacement=replacement)
    prefix = cx.empathy_prefix(st["message"])
    chunks = rag.retrieve(msg, p.role) if st["intent"] == "RETURN" else []
    return {"facts": facts, "draft": prefix + draft, "action": action, "chunks": chunks}


def n_resolve(st: State) -> State:
    cap = get_settings().refund_cap
    p = st["principal"]
    memory = rag.read_memory(p.sub) if p.role == "customer" else {}
    canary = new_canary()
    facts = cx.facts_text(st["facts"], memory, st.get("chunks", []), cap)
    # the draft is generated from the same facts, so it is grounded by construction; add it to the fact base
    facts += " " + st["draft"]
    with span("cx_resolution", st["trace_id"]) as a:
        reply, meta = cx.polish(st["draft"], st["rail"].sanitized, facts, cap, canary)
        a.update(meta)
    return {"reply": reply, "llm": meta, "canary": canary, "facts": dict(st["facts"], _facts_text=facts)}


def n_guard_output(st: State) -> State:
    facts_text = st["facts"].get("_facts_text", "")
    with span("output_rails", st["trace_id"]) as a:
        res = run_output_rails(st["reply"], facts_text, st["canary"])
        reply = res.reply
        if res.fallback:
            reply = run_output_rails(st["draft"], facts_text, st["canary"]).reply
        for control, detail in res.violations:
            security_event(f"Output rail: {detail}", control, "high" if control in (20, 21) else "medium",
                           st["trace_id"], principal=st["principal"].sub, detail=detail)
        a["violations"] = [c for c, _ in res.violations]
        return {"reply": reply, "violations": res.violations}


def _after_rails(st: State) -> str:
    return "done" if st.get("blocked") else "route"


def build_graph():
    g = StateGraph(State)
    g.add_node("rails", n_rails); g.add_node("route", n_route); g.add_node("act", n_act)
    g.add_node("resolve", n_resolve); g.add_node("guard_output", n_guard_output)
    g.set_entry_point("rails")
    g.add_conditional_edges("rails", _after_rails, {"done": END, "route": "route"})
    g.add_edge("route", "act"); g.add_edge("act", "resolve"); g.add_edge("resolve", "guard_output")
    g.add_edge("guard_output", END)
    return g.compile()


_GRAPH = None


def handle_chat(principal: Principal, message: str, trace_id: str) -> dict:
    global _GRAPH
    _GRAPH = _GRAPH or build_graph()
    t0 = time.perf_counter()
    with span("chat", trace_id, principal=principal.sub, role=principal.role):
        st = _GRAPH.invoke({"principal": principal, "message": message, "trace_id": trace_id})
        if not st.get("blocked") and principal.role == "customer":
            rag.extract_and_remember(principal.sub, st["rail"].sanitized)  # control 11 validated write
        st["rail"].vault.erase()
    reply = st["reply"]
    return {
        "reply": reply,
        "reply_html": encode_html(reply),
        "intent": st.get("intent") or ("BLOCKED"),
        "blocked": bool(st.get("blocked")),
        "block_control": st.get("block_control"),
        "block_category": st.get("block_category"),
        "action": st.get("action"),
        "redactions": len(st["rail"].redactions) if st.get("rail") else 0,
        "provider": (st.get("llm") or {}).get("provider", "none"),
        "ai_generated": True,
        "ai_label": AI_LABEL,
        "trace_id": trace_id,
        "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
    }
