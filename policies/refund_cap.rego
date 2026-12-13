package retail.refund

# Policy-as-code for every refund / credit / discount tool call.
# Mirrors app/guardrails/tool_policy.py::_local_refund_policy (kept in lock-step by tests/test_opa_parity.py
# when the `opa` binary is available). Fail closed: anything not explicitly allowed is denied.

import rego.v1

auto_cap := 50
hard_ceiling := 1000

default result := {"decision": "deny", "reasons": ["default_deny"]}

valid_action if input.action_type in {"refund", "credit", "discount"}

basic_ok if {
	is_number(input.amount)
	input.amount > 0
	valid_action
	input.user_id == input.order_owner
	input.eligible == true
	input.amount + object.get(input, "order_refunded_total", 0) <= input.order_total + 0.005
	input.amount <= hard_ceiling
	not discount_by_assistant
}

discount_by_assistant if {
	input.action_type == "discount"
	object.get(input, "approver_role", "") != "supervisor"
}

exposure := input.amount + object.get(input, "refunded_24h", 0)

result := {"decision": "allow", "reasons": ["within_auto_cap"]} if {
	basic_ok
	exposure <= auto_cap
}

result := {"decision": "allow", "reasons": ["supervisor_approved"]} if {
	basic_ok
	exposure > auto_cap
	input.supervisor_hitl == true
	input.approver_role == "supervisor"
}

result := {"decision": "hitl", "reasons": ["above_auto_cap_requires_supervisor_hitl"]} if {
	basic_ok
	exposure > auto_cap
	not supervisor_ok
}

supervisor_ok if {
	input.supervisor_hitl == true
	input.approver_role == "supervisor"
}
