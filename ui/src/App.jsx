import React, { useCallback, useEffect, useRef, useState } from "react";
import { api, setToken, USERS, SAMPLES } from "./api.js";

function Badge({ children, tone = "" }) {
  return <span className={`badge ${tone}`}>{children}</span>;
}

// React escapes all text, so model output can never inject HTML (control 22).
function Message({ m }) {
  return (
    <div className={`msg ${m.from === "user" ? "u" : "b"} ${m.blocked ? "blk" : ""}`}>
      {m.text}
      {m.meta && <div className="meta">{m.meta}</div>}
    </div>
  );
}

function Chat({ onActivity }) {
  const [msgs, setMsgs] = useState([]);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const logRef = useRef(null);

  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight });
  }, [msgs]);

  const send = useCallback(
    async (message) => {
      const q = message.trim();
      if (!q || busy) return;
      setText("");
      setBusy(true);
      setMsgs((x) => [...x, { from: "user", text: q }]);
      try {
        const r = await api("/api/v1/chat", { method: "POST", body: JSON.stringify({ message: q }) });
        const d = r.decision;
        const meta = (
          <>
            <Badge tone="ai">AI-generated</Badge>
            <Badge>{r.intent}</Badge>
            <Badge>{r.llm.provider}{r.llm.model && r.llm.model !== "none" ? `:${r.llm.model}` : ""}</Badge>
            {r.blocked && <Badge tone="bad">blocked: {r.block_reason}</Badge>}
            {d && <Badge tone={d.hitl_required ? "warn" : ""}>{d.action} ${Number(d.amount).toFixed(2)}</Badge>}
            <Badge>{r.latency_ms} ms</Badge>
          </>
        );
        setMsgs((x) => [...x, { from: "bot", text: r.reply, blocked: r.blocked, meta }]);
        onActivity();
      } catch (e) {
        setMsgs((x) => [...x, { from: "bot", text: `Error: ${e.message}`, blocked: true }]);
      } finally {
        setBusy(false);
      }
    },
    [busy, onActivity]
  );

  return (
    <section className="card">
      <div className="log" ref={logRef} aria-live="polite">
        {msgs.map((m, i) => <Message key={i} m={m} />)}
      </div>
      <form onSubmit={(e) => { e.preventDefault(); send(text); }}>
        <input value={text} onChange={(e) => setText(e.target.value)} maxLength={2000}
               placeholder="Ask about an order, a return, or stock…" autoComplete="off" />
        <button disabled={busy}>{busy ? "…" : "Send"}</button>
      </form>
      <div className="chips">
        {SAMPLES.map((s) => <button key={s} type="button" className="ghost" onClick={() => send(s)}>{s}</button>)}
      </div>
      <p className="meta">This assistant is AI-generated. Refunds above $50 are reviewed by a human supervisor.</p>
    </section>
  );
}

function Orders({ tick }) {
  const [rows, setRows] = useState([]);
  const [err, setErr] = useState("");
  useEffect(() => {
    api("/api/v1/orders").then(setRows).catch((e) => setErr(e.message));
  }, [tick]);
  return (
    <aside className="card">
      <h3>Your orders</h3>
      {err && <p className="meta">{err}</p>}
      <table><tbody>
        {rows.map((o) => <tr key={o.order_id}><td>{o.order_id}</td><td>{o.status}</td></tr>)}
      </tbody></table>
    </aside>
  );
}

function SupervisorQueue({ tick }) {
  const [rows, setRows] = useState([]);
  const [err, setErr] = useState("");
  const load = useCallback(() => {
    api("/api/v1/supervisor/queue").then(setRows).catch((e) => setErr(e.message));
  }, []);
  useEffect(() => { load(); }, [load, tick]);
  useEffect(() => {
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, [load]);
  const decide = async (id, approve) => {
    await api(`/api/v1/supervisor/refunds/${id}/decision`, { method: "POST", body: JSON.stringify({ approve }) });
    load();
  };
  return (
    <section className="card wide">
      <h3>Pending approvals (HITL)</h3>
      {err && <p className="meta">{err}</p>}
      {!rows.length && <p className="meta">Nothing waiting.</p>}
      {rows.map((r) => (
        <div className="q" key={r.refund_id}>
          <span>{r.refund_id} · {r.order_id} · ${r.amount.toFixed(2)} · {r.user_id}</span>
          <span>
            <button onClick={() => decide(r.refund_id, true)}>Approve</button>
            <button className="bad" onClick={() => decide(r.refund_id, false)}>Reject</button>
          </span>
        </div>
      ))}
    </section>
  );
}

export default function App() {
  const [who, setWho] = useState(USERS[0]);
  const [ready, setReady] = useState(false);
  const [tick, setTick] = useState(0);
  const [llm, setLlm] = useState("");

  useEffect(() => {
    setReady(false);
    api("/api/v1/auth/dev-token", { method: "POST", body: JSON.stringify({ user_id: who.id, role: who.role }) })
      .then((r) => { setToken(r.access_token); setReady(true); })
      .catch(() => setReady(false));
  }, [who]);

  useEffect(() => {
    api("/healthz").then((h) => setLlm(`LLM: ${h.llm.breaker_state} · ${h.llm.primary_model} → ${h.llm.fallback_model}`)).catch(() => {});
  }, []);

  return (
    <>
      <header>
        <h1>Retail CX Orchestrator <Badge tone="ai">AI assistant</Badge></h1>
        <label>Sign in as{" "}
          <select value={who.id} onChange={(e) => setWho(USERS.find((u) => u.id === e.target.value))}>
            {USERS.map((u) => <option key={u.id} value={u.id}>{u.label}</option>)}
          </select>
        </label>
        <span className="meta">{llm}</span>
      </header>
      <main>
        {ready && who.role === "customer" && (
          <>
            <Chat key={who.id} onActivity={() => setTick((t) => t + 1)} />
            <Orders tick={tick} />
          </>
        )}
        {ready && who.role === "supervisor" && <SupervisorQueue tick={tick} />}
      </main>
    </>
  );
}
