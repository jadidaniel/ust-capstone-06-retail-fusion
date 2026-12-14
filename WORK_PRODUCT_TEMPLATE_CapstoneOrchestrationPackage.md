# Capstone Orchestration Package

Project 06: Omnichannel Retail Supply-Chain & CX Orchestrator (Strativity CX)
Repository: https://github.com/jadidaniel/ust-capstone-06-retail-fusion
Feature branch: U40615---Unnikrishnan-RS (commit 0735bb9, `main` untouched)
Full design and runbooks: `documentation/00_README_Index.md`

AI assistance disclosure: I built this with Claude Code as my engineering assistant. Decisions, approvals and the final submission are mine; where the assistant made a mistake, it is reported below.

---

## Minto-first walkthrough summary

I built and shipped a working Retail Supply-Chain & CX Orchestrator: it tracks orders, checks stock and handles refunds, and all 90 tests pass. It is pushed to my feature branch `U40615---Unnikrishnan-RS`, with `main` untouched. The key call was to let code, not the model, make every money decision: eligibility, the $50 cap and approvals are deterministic, and the model only words the reply. Claude answers first and local Ollama is the fallback. I also changed the approval rule late: U-110 became an ordinary customer, any customer can refund their own order, and only U-101 approves above $50. I'd do two things differently. I'd check that every external dependency exists before wiring it, because the brief's SQLite MCP package does not exist on npm. And I'd set up the GitHub repo and CI on day one, because CI has still never run.

---

## 1. Workflow & decomposition craft (20%)

The dependency order was:
1. Environment check, then the data and policy files.
2. The LLM router and the guardrail layers, which depend only on the policy.
3. The agents and pipeline, which need data, policy and guardrails.
4. The API and UI, which need the pipeline.
5. Tests per control, deploy files, docs, then upload.

The task boundaries were deliberate:
- No model decisions: `decide()` is deterministic and `phrase()` is separate, so a prompt injection can only change wording, never money.
- One source of truth: `return_policy.md` and `tool_policy.json` feed everything, so the cap lives in one place.
- One module per layer: each layer has its own tests.

The brief's four roles became file-ownership boundaries, but one person and Claude built them in sequence. Nothing ran in parallel.

My decomposition mistakes:
- I wrote the MCP and Desktop config before checking the package existed.
- I built the UI before the role model was settled, which caused rework.

---

## 2. Context packaging & handoff (15%)

A cold-resume test would have exposed several things, and I closed these:
- The hook commands used relative paths and failed from another folder; they now use `$CLAUDE_PROJECT_DIR`.
- Stale facts in my notes (76 tests instead of 90, "no TLS") were corrected.
- The live demo database and the seed database were the same file, so I commit a clean copy and document the swap.
- The `documentation/` folder has 16 files, and a fresh clone needs three steps: `seed_users.py`, `make_dev_cert.py` and a `.env.prod`.

A new session did resume cold: typing the project keyword reloaded the context and the MCP servers connected.

I did not close these:
- The repo root `README.md` is still the team's two-line description, with no pointer to `documentation/`.
- A fresh clone was reasoned through but never run on a clean machine.
- CI has never run.

---

## 3. Real-time monitoring & judgment (25%)

Timestamped evidence (times are local IST from the logs; UTC where marked):

1. About 13:45 (queue row created at 08:15:24 UTC). A refund request was reported to me as missing from the approval tab. The database row was there, but the tab was stale. Caught before impact? No, it was reported to me and I didn't catch it myself. I added a pending count and a refresh button.

2. First live API call against the container. It returned HTTP 500 with "readonly database", because the container filesystem was read-only. Caught before impact? Yes, before anyone else used it. I moved the database to a volume.

3. 10:37:20 UTC (nginx reload). A 504 came from the cold 8B fallback model, which took 4.5 minutes to load. Caught before impact? Yes. I raised the timeout to 120 s, kept the model loaded for 30 minutes, and blocked invented "tracking link" claims.

4. 16:26:48. While writing the user guide, I found that the queue tab showed every customer's refunds to any signed-in user. Caught before impact? Yes, before upload. I hid it from customers and checked it for U-105, U-110 and U-101.

5. 16:40. I re-checked the MCP package against its recorded hash and it matched. I also proved the deny rule in a real Claude Code session. This was verification, not a catch.

What I missed:
- The Desktop MCP config pointed at a package that doesn't exist, and it stayed that way for hours until the final audit.
- I reported "76 pass" when one run had failed. An unexplained intermittent failure remains, with no repeat in 9+ later runs.
- I guessed test counts in the docs, then corrected them with `pytest --collect-only`.

---

## 4. Sprint & team leadership (15%)

What changed in my process:
1. Verify external dependencies first. I check packages exist and are pinned before wiring them in, after the npm 404.
2. Evidence before "done". I stopped quoting counts from memory; every claim now comes from a run.
3. Test first for every defect. The late role change exposed that "override the return window" had only been blocked by the old role rule, not the injection filter. I added both the pattern and a test.
4. A final audit against the brief. Re-reading it found five gaps, including an unused `GUARDRAILS_MODE` and no HTTPS.
5. Controls on myself. The project hooks blocked my own commands twice, so risky text now goes through files.

Leadership with only one human: I put each real decision to the lead rather than assuming. Examples: approving downloads, installing the CLI, skipping the outage test, and "feature branch only, never main". I flagged the self-approval risk in the new approval rule instead of burying it, and recorded it as ADR-018.

---

## 5. Communication & candor (10%)

When the build looked finished, I had to say it wasn't. Re-reading the brief line by line, I found five gaps in what I had already called done:
- The Claude Desktop MCP config pointed at an npm package that doesn't exist (404), so it could never have worked.
- `GUARDRAILS_MODE` was set but nothing read it.
- The brief's deploy check uses HTTPS, but nginx served only HTTP.
- The brief's verification order `ORD-5512` wasn't in our data.
- Nine of the 24 controls were only "Partial".

I also reported three things that were unwelcome:
- The under-2-second KPI holds only for rule-based answers. The local fallback model needs about 50 seconds on this 2-core VM.
- The new rule (one approver) lets the manager approve their own request. It is allowed and audited, but it removes a separation of duties.
- I had reported "76 tests pass" while one run had failed. I corrected that and reported the failure as unexplained, because it never repeated in 9 later runs.

I wrote the first two into the limitations document instead of leaving them out.

---

## 6. Reflection, range & maturity (15%)

In Week 1 I treated guardrails mainly as input filters. I used regex rules to spot bad prompts and let the model sit inside the decision. My own Part 5 admitted the limits: filters only catch known phrasings, the audit log was in memory, and there was no rate limiting. I would now make a different call, because a pattern list can't be the main defence. In this capstone I constrained what the model can do:
- Code decides eligibility and amounts.
- Policy is default-deny and held in files.
- Anything above $50 needs a human.
- The audit log is persistent, with rate limits.
- A red-team gate of 25 attacks across 3 identities must show zero bypasses.

The late role change proved the point. "Override the return window" had been blocked only by the old role rule, not by the filter. I found it because a test failed, so I added the filter pattern and the test.

A second change from Week 1: a fallback must be visible. Every reply now says which provider answered and why it fell back, instead of looking like a normal success.

---

## Rehearsal: anticipated panel questions

1. Workflow & Decomposition
Question: "You built this alone and in sequence. What would have broken if four people had worked on it in parallel?"
Answer: The late role change would have. When I removed the supervisor role, it touched the policy file, the orchestrator, the UI, the API, the tests, the skills and the docs together. With four people on separate branches, that change would have collided. I defined the API contract and the policy after most of the code, not first, so "contract first" was not really followed. I also wired the MCP config before checking the package existed. Next time I would freeze the roles, the policy file and the API shapes in hour one, and verify every external dependency before building on it.

2. Real-Time Monitoring & Judgment
Question: "You called things done that weren't. Why should we trust your monitoring?"
Answer: You shouldn't treat my "done" as proof; I treat it as provisional until a run confirms it. I reported "76 pass" when one run had failed, and the Desktop MCP config pointed at a package that doesn't exist for hours. What I did catch came from running things end to end: the read-only database error in the container, the 504 from the cold fallback model, and the approval queue being visible to every customer. What I can't claim: one test failure is still unexplained, alerts go to nobody, and CI has never run on GitHub.

3. Sprint & Team Leadership
Question: "You were the only person. What leadership did you actually exercise?"
Answer: Not team leadership in the usual sense. There was no stand-up, no peer review and no pull-request gate. What I did do was keep the decisions with a human lead and put limits on the AI doing the work. I asked before downloads, before installing the CLI and before the upload, and I kept to "feature branch only, never merge to main". I flagged the manager self-approval risk instead of hiding it. The controls were the project rules in `CLAUDE.md`, hooks that blocked my own risky commands, and tests that act as the reviewer. That is a substitute for a team, not the real thing.

4. Communication & Candor
Question: "What did you say that was wrong, and how fast did you correct it?"
Answer: Two things. I reported "76 pass" in a summary while one run had failed; I corrected it in the next message and recorded it as an unexplained flake. I also put guessed test counts into the documentation, then replaced them with the real numbers from `pytest --collect-only` before the upload. I also report limits up front: nine of the 24 controls are only Partial, the fallback model takes about 50 seconds, and the Slack and CI paths were never exercised. All of that is in the limitations document.
