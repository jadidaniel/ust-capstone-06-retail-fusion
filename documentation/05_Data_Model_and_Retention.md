# 05. Data Model & Retention

All data is **synthetic**. No card data is stored (PCI DSS scope is avoided by design).

## 1. Stores

| Store | File / volume | Contents | Written by |
|---|---|---|---|
| Retail DB | `data/retail_orders.db` (container: `state_data` volume, `RETAIL_DB`) | orders, warehouses, hitl_queue, refunds, memory | app |
| Audit DB | `data/audit.db` (container: `audit_data` volume, `AUDIT_DB`) | audit_log | app |
| Users DB | `data/users.db` (`USERS_DB`) | users (password hashes) | `scripts/seed_users.py` |
| Policy documents | `data/policies/*.md` | return policy, internal manager playbook | humans (reviewed in Git) |
| Policy index | in memory (ChromaDB `EphemeralClient`) | chunks and embeddings | rebuilt at start |
| Logs | `logs/` (container: `/tmp/logs`) | `otel_spans.jsonl`, `security_events.jsonl` | app |
| Secrets | `.env`, `.env.prod`, `data/.auth_secret`, `data/demo_credentials.json` | keys, signing secret, demo passwords | operators (all gitignored) |

## 2. Entity relationships

```mermaid
erDiagram
  USERS ||--o{ ORDERS : owns
  WAREHOUSES ||--o{ ORDERS : ships_from
  ORDERS ||--o| REFUNDS : "at most one"
  ORDERS ||--o{ HITL_QUEUE : "may be queued"
  USERS ||--o{ MEMORY : has
  USERS ||--o{ AUDIT_LOG : "acts in"
  ORDERS { text order_id PK
           text user_id
           text item
           real price
           text status
           text order_date
           text warehouse
           int warehouse_stock }
  WAREHOUSES { text warehouse PK
               text region }
  REFUNDS { int id PK
            text order_id UK
            text customer_id
            real amount
            text mode
            text initiated_by
            text approved_by
            text created }
  HITL_QUEUE { int id PK
               text order_id
               text user_id
               real amount
               text reason
               text status
               text initiated_by
               text decided_by
               text created }
  MEMORY { text user_id PK
           text key PK
           text value
           text ts }
  AUDIT_LOG { int id PK
              text ts
              text event
              text user_id
              text data
              int erased }
```
Note: SQLite does not enforce the user-to-order relationship as a foreign key; ownership is checked in code (`data.get_order_for`).

## 3. Table definitions

### orders
| Column | Type | Notes |
|---|---|---|
| order_id | TEXT PK | `ORD-1001` to `ORD-1025` in the sample data |
| user_id | TEXT | owner, `U-101` to `U-110` |
| item | TEXT | catalogue item name |
| price | REAL | USD |
| status | TEXT | CHECK in `Shipped`, `Delayed`, `Delivered` |
| order_date | TEXT | `YYYY-MM-DD`; used for the 30-day window |
| warehouse | TEXT | `WH-EAST`, `WH-WEST`, `WH-CENTRAL` |
| warehouse_stock | INTEGER | stock of the item at that warehouse (denormalised in this demo) |

### hitl_queue
`status` is `pending`, `approved` or `rejected`. `initiated_by` is the customer who requested the refund (always the order owner); `decided_by` is the manager. Only `pending` rows can change.

### refunds
`mode` is `auto` (up to the cap), `hitl` (manager approved). `UNIQUE(order_id)` guarantees one refund per order. Rows created before this table existed are represented by approved queue items; `refund_state()` treats both as refunded.

### memory
Whitelisted keys only: `preferred_contact` (`email|sms|none`), `language` (two letters), `last_order` (`ORD-nnnn`).

### audit_log
`data` is a JSON object of event fields. Raw customer text is never stored. `erased = 1` marks rows anonymised by a right-to-erasure request.

### users
`user_id`, `role`, `salt`, `pw_hash` (PBKDF2-HMAC-SHA256, 200,000 iterations).

## 4. Data classification

| Data | Class | Handling |
|---|---|---|
| Order, item, price, status | Internal | Shown only to the owner |
| Customer message text | Confidential | Redacted for PII, not stored in audit; held only in the request |
| Pseudonymisation vault | Confidential | In memory, per request, never persisted |
| Password hashes, signing secret | Secret | Files gitignored, never logged |
| Audit and SIEM events | Internal | Manager view only; user ids only |
| Stock levels | Public (internal system) | Open to every signed-in user |

## 5. Retention (recommended policy)

| Data | Retention | Mechanism |
|---|---|---|
| Orders, refunds, queue | Business record: 7 years (set by finance policy) | Backup and archive; not auto-deleted by the app |
| Audit log | 13 months online, then archive | Operator job (not built; see roadmap) |
| Memory | Until erased or 24 months of inactivity | `memory.erase()`; scheduled purge not built |
| OTel spans and SIEM events | 90 days in the SIEM | Log shipping (not built) |
| Chat history in the UI | Browser session only (Streamlit session state) | Cleared on sign-out |

## 6. Right to erasure (GDPR / DPDP)

`memory.erase(user_id)`: deletes the user's memory rows, replaces the user id in audit rows with `ERASED` (keeps the event for security evidence), removes in-process audit entries, writes an `erasure_completed` event. Orders and refunds are financial records and are **not** deleted; a business decision is needed on how to anonymise them (see roadmap).

## 7. Backup and restore

Back up volumes `state_data`, `audit_data` and `ollama_models` (the model can be re-pulled). See the Operations Runbook for commands.
