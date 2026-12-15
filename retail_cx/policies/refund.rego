package retail.refund

# Policy-as-code for refunds/credits/discounts. Mirrors app/guardrails/tool_policy.py::evaluate.
# Input: {action, amount, order_total, order_owner, principal_sub, role, already_approved, supervisor_hitl, approval_ref}

default cap := 50

allowed_action { input.action == "refund" }
allowed_action { input.action == "credit" }
allowed_action { input.action == "discount" }

valid_amount { input.amount > 0 }

owner_ok { input.role == "supervisor" }
owner_ok { input.principal_sub == input.order_owner }

total := input.amount + input.already_approved

within_order { total <= input.order_total + 0.005 }
within_cap { total <= cap }
hitl_approved {
	input.supervisor_hitl == true
	input.role == "supervisor"
	input.approval_ref != ""
}

default effect := "deny"

effect := "allow" {
	allowed_action; valid_amount; owner_ok; within_order; within_cap
}
effect := "allow" {
	allowed_action; valid_amount; owner_ok; within_order; not within_cap; hitl_approved
}
effect := "hitl" {
	allowed_action; valid_amount; owner_ok; within_order; not within_cap; not hitl_approved
}
