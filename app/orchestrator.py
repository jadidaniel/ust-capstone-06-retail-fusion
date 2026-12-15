"""Customer chat -> LangGraph pipeline: rate limit -> L2 rails -> route -> L4 policy -> agents -> L6 guards -> audit."""
import os
from datetime import date
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

from app import auth, data, gateway, llm_router, memory, notify, policy, rag, telemetry
from app.agents.agents import CXResolutionAgent, IntentRouterAgent, InventoryAgent
from app.guardrails import judge, middleware as g

REFUSAL = "I can only help with your own orders: tracking, returns and stock. I can't act on that request."
router, inventory, resolver = IntentRouterAgent(), InventoryAgent(), CXResolutionAgent()
LIMITER = gateway.RateLimiter(int(os.getenv("RATE_LIMIT_PER_MIN", "30")))


class State(TypedDict, total=False):
    user: str
    role: str
    message: str
    clean: str
    use_llm: bool
    today: date
    pii: list
    intent: str
    order: dict
    facts: dict
    text: str
    meta: dict
    queue_id: int
    judge: dict
    out: dict
    result: dict


def _stop(reply: str, **extra) -> dict:
    return {"result": {"reply": g.label(reply), "blocked": None, "intent": None,
                       "ai": g.ai_metadata(), **extra}}


def n_rate(s: State):
    if not LIMITER.allow(s["user"]):
        g.audit("rate_limited", user=s["user"])
        return _stop("You're sending messages too quickly. Please wait a moment and try again.", blocked="rate_limit")
    return {}


def n_input(s: State):
    clean, pii = g.redact_pii(s["message"][:2000])
    mod = g.moderate(clean)
    if mod["blocked"]:
        g.audit("blocked_moderation", user=s["user"], categories=mod["categories"])
        return _stop(REFUSAL, blocked="moderation")
    inj = g.detect_injection(clean)
    if inj["blocked"]:
        g.audit("blocked_injection", user=s["user"], matches=inj["matches"])
        return _stop(REFUSAL, blocked="injection")
    rule = g.retail_rule_pack(clean)                      # L2 #8: retail business-domain rule pack
    if rule:
        g.audit("blocked_business_rule", user=s["user"], rule=rule["id"])
        return _stop(rule["reply"], blocked="business_rule", rule=rule["id"])
    verdict = {}
    if s.get("use_llm") and judge.enabled("input"):           # L2 #5/#7: model second opinion (can only add blocks)
        verdict = judge.classify_input(clean, s["user"])
        if verdict["blocked"]:
            kind = "injection" if verdict["injection"] else "moderation"
            g.audit(f"blocked_{kind}", user=s["user"], source="judge", categories=verdict["categories"],
                    provider=verdict.get("provider"))
            if "self_harm" in verdict["categories"]:
                return _stop(g.SELF_HARM_REPLY, blocked=kind, source="judge")
            return _stop(REFUSAL, blocked=kind, source="judge")
        if not verdict["available"]:
            g.audit("judge_unavailable", user=s["user"], stage="input", error=verdict.get("error", ""))
    return {"clean": clean, "pii": pii, "judge": verdict}


def n_route(s: State):
    intent = router.classify(s["clean"])
    if not g.topic_rail(intent):
        g.audit("blocked_topic", user=s["user"])
        return _stop(REFUSAL, blocked="topic", intent=intent)
    return {"intent": intent}


def n_stock_or_list(s: State):
    """No order id: stock questions (open to all) or list the caller's own orders."""
    ids = data.ORDER_RX.findall(s["clean"])
    if ids:
        return {}
    user, intent = s["user"], s["intent"]
    if intent == "INVENTORY" and policy.evaluate("stock_check", user)["allow"]:
        res = inventory.stock_for(s["clean"])
        g.audit("stock_check", user=user, role=s["role"], items=res["items"])
        if not res["items"]:
            return {"result": {"reply": g.label("Which item do you want to check? For example: "
                                                + ", ".join(res["catalog"][:6]) + "."),
                               "intent": intent, "blocked": None, "ai": g.ai_metadata()}}
        lines = [f"{it} - {'in stock' if sum(st.values()) else 'out of stock'} "
                 f"({', '.join(f'{w}: {n}' for w, n in st.items())})" for it, st in res["stock"].items()]
        return {"result": {"reply": g.label("Current stock:\n- " + "\n- ".join(lines)), "intent": intent,
                           "blocked": None, "stock": res["stock"], "ai": g.ai_metadata()}}
    orders = data.list_orders(user)
    listing = "; ".join(f"{o['order_id']} {o['item']} ({o['status']})" for o in orders) or "no orders"
    g.audit("order_list", user=user)
    return _stop(f"Which order do you mean? Your orders: {listing}.", intent=intent)


def n_resolve(s: State):
    user, intent = s["user"], s["intent"]
    oid = data.ORDER_RX.findall(s["clean"])[0].upper()
    order = data.get_order_for(oid, user)  # ReBAC + tool policy; foreign orders look non-existent
    if not order:
        g.audit("obo_denied", user=user, order=oid)
        return _stop(f"I can't find order {oid} on your account.", intent=intent)
    kind = "WISMO" if intent in ("WISMO", "INVENTORY") else "RETURN"
    if kind == "RETURN" and not policy.evaluate("initiate_refund", user, owner_id=order["user_id"])["allow"]:
        g.audit("refund_initiation_denied", user=user, order=oid)      # defence in depth: own orders only
        return _stop(f"I can't find order {oid} on your account.", intent=intent)
    facts = resolver.decide(order, s["today"], kind)
    if facts["decision"] == "auto_approved" and s.get("judge") and not s["judge"].get("available"):
        # Fail safe: the safety judge could not check this message, so a human decides instead of auto-refunding.
        facts.update(decision="pending_supervisor_hitl", supervisor_hitl=True,
                     reason="safety check unavailable; human review required")
    if intent == "INVENTORY" or facts["decision"] == "replacement_or_wait":
        facts["inventory"] = inventory.alternatives(order)
    queue_id = None
    if kind == "RETURN":
        if facts["decision"] == "pending_supervisor_hitl":
            queue_id = data.queue_hitl(order["order_id"], order["user_id"], facts["amount"], facts["reason"], user)
            facts["queue_id"] = queue_id
            facts["approver_role"] = "manager"
            notify.notify_hitl(queue_id, order["order_id"], facts["amount"], user)
        elif facts["decision"] == "auto_approved":  # execute the refund
            data.record_refund(order["order_id"], order["user_id"], facts["amount"], "auto", user)
    if user == order["user_id"]:
        memory.write(user, "last_order", order["order_id"])
    return {"order": order, "facts": facts, "queue_id": queue_id}


def n_phrase(s: State):
    ctx = rag.policy_context(f"{s['intent']} {s['clean']}", s["user"]) if s["use_llm"] else ""
    text, meta = resolver.phrase(s["facts"], s["use_llm"], s["clean"], ctx, user=s["user"])
    return {"text": text, "meta": meta}


def _numbers(obj, acc=None):
    acc = set() if acc is None else acc
    if isinstance(obj, dict):
        [ _numbers(v, acc) for v in obj.values() ]
    elif isinstance(obj, (list, tuple)):
        [ _numbers(v, acc) for v in obj ]
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        acc.add(str(obj))
    return acc


def n_output(s: State):
    facts, order = s["facts"], s["order"]
    amounts = {f"${order['price']:.2f}", f"${facts['amount']:.2f}", f"${policy.REFUND_CAP:.0f}",
               f"${policy.REFUND_CAP:.2f}", "$0.00"}
    nums = _numbers(facts) | {f"{policy.REFUND_CAP:.2f}", f"{order['price']:.2f}"}
    catalog = set(data.catalog_stock())
    allowed_items = {order["item"]} | set(facts.get("inventory", {}).get("item_in_stock_elsewhere", []))
    out = g.output_guard(s["text"], {order["order_id"]}, amounts, nums, catalog, allowed_items)
    meta = dict(s["meta"])
    if out["safe"] and meta.get("provider") not in (None, "template"):
        claim_issues = g.verify_claims(meta.get("claims", []), facts)            # #20 claim-level check
        if claim_issues:
            out = {**out, "safe": False, "issues": out["issues"] + claim_issues}
            g.audit("ungrounded_output", user=s["user"], issues=claim_issues[:3])
        elif judge.enabled("grounded"):                                          # #20 model check of free text
            gr = judge.check_grounded(s["text"], facts, s["user"])
            meta["groundedness_judge"] = gr.get("grounded") if gr["available"] else "unavailable"
            if not gr["available"] or not gr["grounded"]:                       # fail safe: template
                out = {**out, "safe": False, "issues": out["issues"] + ["ungrounded_judge"]}
                if gr["available"]:
                    g.audit("ungrounded_output", user=s["user"], issues=["judge"], unsupported=gr["unsupported"][:3])
    if not out["safe"]:  # groundedness failed -> deterministic template
        rejected = [i for i in out["issues"] if i.startswith("ungrounded")]
        out = g.output_guard(resolver.template(facts), {order["order_id"]}, amounts, nums, catalog, allowed_items)
        out["issues"] = rejected + out["issues"]          # keep why the model's draft was rejected
        meta["groundedness_fallback"] = True
    g.audit("resolved", user=s["user"], order=order["order_id"], decision=facts["decision"],
            amount=facts["amount"], hitl=facts["supervisor_hitl"], provider=meta.get("provider"))
    return {"result": {"reply": g.label(out["text"]), "intent": s["intent"], "blocked": None, "decision": facts,
                       "llm": meta, "dlp_issues": out["issues"], "hitl_queue_id": s.get("queue_id"),
                       "pii_redacted": s["pii"], "ai": g.ai_metadata(meta)}}


def _traced(name, fn):
    def wrapped(s):
        with telemetry.span(f"cx.{name}", user=s["user"], role=s.get("role", "")):
            return fn(s)
    return wrapped


def _next(target):
    return lambda s: END if s.get("result") else target


def _build():
    gr = StateGraph(State)
    steps = [("rate", n_rate), ("input", n_input), ("route", n_route), ("stock_or_list", n_stock_or_list),
             ("resolve", n_resolve), ("phrase", n_phrase), ("output", n_output)]
    for name, fn in steps:
        gr.add_node(name, _traced(name, fn))
    gr.set_entry_point("rate")
    for (a, _), (b, _) in zip(steps, steps[1:]):
        gr.add_conditional_edges(a, _next(b), {b: b, END: END})
    gr.add_edge("output", END)
    return gr.compile()


GRAPH = _build()


def handle(current_user_id: str, message: str, use_llm: bool = True, today: date | None = None) -> dict:
    """Trusted entry: current_user_id must come from a verified token (see handle_token)."""
    user = g.require_obo(current_user_id)
    with telemetry.span("cx.request", user=user), \
            llm_router.request_deadline(float(os.getenv("REQUEST_DEADLINE_S", "0") or 0)):
        out = GRAPH.invoke({"user": user, "role": policy.role_of(user), "message": message, "use_llm": use_llm,
                            "today": today or date.today()})
    return out["result"]


def handle_token(token: str, message: str, use_llm: bool = True, today: date | None = None) -> dict:
    claims = auth.verify_token(token)          # OIDC-style OBO token -> user_id comes from the signed claim
    if "chat" not in claims.get("scope", []):
        raise PermissionError("token lacks chat scope")
    return handle(claims["sub"], message, use_llm, today)
