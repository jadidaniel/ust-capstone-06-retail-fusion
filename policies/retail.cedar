// Retail CX Orchestrator: Cedar policy set (control 13). Default deny.
// {{CAP_CENTS}} is filled from data/policies/return_policy.md (the single source of truth for the refund cap).
// Actions belong to the groups Action::"read" and Action::"write" (see app/policy.py).

// ---------- read actions ----------
// Everyone may track only their OWN orders (OBO / ReBAC owner relation).
permit(principal, action == Action::"track_order", resource)
  when { resource.owner == principal };

// Stock levels are public to any signed-in user.
permit(principal, action == Action::"stock_check", resource);

// Policy documents: public ones to everyone, internal ones to the manager only.
permit(principal, action == Action::"read_policy_doc", resource)
  when { resource.audience == "all" };
permit(principal, action == Action::"read_policy_doc", resource)
  when { resource.audience == "internal" && principal.role == "manager" };

// ---------- write actions ----------
// Any customer may start a refund, but only on an order they own.
permit(principal, action == Action::"initiate_refund", resource)
  when { resource.owner == principal };

// Automatic execution only up to the dollar cap.
permit(principal, action == Action::"execute_refund_auto", resource)
  when { resource.owner == principal && context.amount_cents <= {{CAP_CENTS}} };
forbid(principal, action == Action::"execute_refund_auto", resource)
  when { context.amount_cents > {{CAP_CENTS}} };

// Human-in-the-loop: only the manager decides queued refunds.
permit(principal, action == Action::"approve_hitl", resource)
  when { principal.role == "manager" };

// Read-only credentials (for example MCP tokens) can never perform a write action.
forbid(principal, action in Action::"write", resource)
  when { context.read_only };
