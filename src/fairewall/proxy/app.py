"""HTTP Reverse Proxy and Inspection Gateway for autonomous AI agents."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

try:
    from fastapi import FastAPI, HTTPException, Header, Query, Request, Response, status
    from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
    from pydantic import BaseModel, Field
except ImportError as exc:  # pragma: no cover
    raise ImportError("fAIrewall proxy requires `pip install fairewall[proxy]`") from exc

from ..access import OPEN, SCOPES, Identity, load_registry, mask_view, needs_masking
from ..approvals import ApprovalError, ApprovalQueue, ApprovalStatus, needs_human
from ..audit import AuditLog
from ..detectors import Detector
from ..firewall import Firewall, KillSwitchError
from ..policy import Policy
from ..types import Action, Context, Principal, Trust


_CONSOLE = Path(__file__).with_name("console.html")


class InspectInputPayload(BaseModel):
    text: str
    trust: str = "user"
    source: str = "input"
    session_id: Optional[str] = None


class InspectToolPayload(BaseModel):
    tool: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    session_id: Optional[str] = None
    principal_id: str = "anonymous"
    principal_roles: List[str] = Field(default_factory=list)
    # When true, a call that needs a person is held in the approval queue and
    # returned with allowed=false and an approval id to poll.
    hold_for_approval: bool = False
    # Which agent/model/prompt build proposed the call. Recorded with any standing authority it
    # creates, so everything one version created can be recalled later.
    agent_version: Optional[str] = Field(None, max_length=100)
    # Customer attributes from the bank's own records (age, segment), for policy conditions such as
    # a senior-citizen cooling-off. Send them from core banking, never from the conversation.
    customer: Optional[Dict[str, Any]] = None


class InspectOutputPayload(BaseModel):
    tool: str
    output: str
    session_id: Optional[str] = None


class ReviewPayload(BaseModel):
    reviewer: str
    note: str = ""


class FreezePayload(BaseModel):
    # "all" stops every agent; "session" one run; "principal" one agent identity.
    scope: str = "all"
    target: Optional[str] = None
    reason: str = ""
    by: str = "operator"


class LabelPayload(BaseModel):
    verdict: str          # "malicious" or "benign"
    reviewer: str
    note: str = ""


class ScopePayload(BaseModel):
    tools: Optional[List[str]] = None
    destinations: Optional[List[str]] = None
    args: Optional[Dict[str, List[Any]]] = None
    max_spend: Optional[float] = None
    on_violation: str = "hold"
    expires_at: Optional[float] = None
    by: str = ""


class CanaryPayload(BaseModel):
    kind: str = "api_key"
    label: str = ""
    session_id: Optional[str] = None
    issued_by: str = ""


class BaselineSeedPayload(BaseModel):
    tool: str
    destinations: List[str] = Field(default_factory=list)
    max_amount: float = 0.0
    reviewer: str


class RevokePayload(BaseModel):
    reviewer: str
    reason: str = ""


class ReadbackPayload(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000)
    # Pointers the voice platform holds, kept in the audit record: {"audio_sha256": "..."}.
    evidence: Optional[Dict[str, str]] = None


class EventPayload(BaseModel):
    principal_id: str = Field(..., min_length=1, max_length=200)
    name: str = Field(..., min_length=1, max_length=100)
    data: Dict[str, Any] = Field(default_factory=dict)
    session_id: str = Field("", max_length=200)


class CommitToolPayload(BaseModel):
    tool: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    session_id: Optional[str] = None
    agent_version: Optional[str] = Field(None, max_length=100)
    # The bank's own id for what the call created (a mandate number), used to revoke it later.
    reference: Optional[str] = Field(None, max_length=500)
    # The decision's call_id from /v1/inspect/tool, so the action's receipt links the two.
    call_id: Optional[str] = Field(None, max_length=64)


class RecallPayload(BaseModel):
    by: str = Field(..., min_length=1, max_length=100)
    reason: str = Field("", max_length=500)
    agent_version: Optional[str] = None
    since: Optional[float] = None
    until: Optional[float] = None
    tainted_only: bool = False
    principal_prefix: str = ""
    # One payee (UPI id or account) found to be a scam: recall its grants whichever version made them.
    beneficiary: Optional[str] = Field(None, max_length=200)
    include_verified: bool = False
    dry_run: bool = True


def create_app(
    firewall: Optional[Firewall] = None,
    policy: Optional[Policy] = None,
    audit_path: Optional[str] = None,
    shadow: bool = False,
    upstream_url: Optional[str] = None,
    api_key: Optional[str] = None,
    detectors: Optional[Sequence[Detector]] = None,
    approvals: Optional[ApprovalQueue] = None,
    reviewer_api_key: Optional[str] = None,
    kill_switch_path: Optional[str] = None,
    learning: Optional[str] = None,
    source_sampling: bool = False,
    database: Optional[str] = None,
    action_baseline: Optional[str] = None,
    canaries: Optional[bool] = None,
    access_keys: Optional[str] = None,
    log_all_access: Optional[bool] = None,
) -> FastAPI:
    """Create a FastAPI application with firewall enforcement.

    Args:
        api_key: When set, all management endpoints (``/v1/inspect/*``,
            ``/v1/commit/tool``, ``/v1/audit/verify``) require the caller to
            supply this key via ``Authorization: Bearer <key>`` or
            ``X-API-Key: <key>``.  Falls back to the ``FAIREWALL_API_KEY``
            environment variable.  When neither is set the endpoints are
            unauthenticated (suitable for local development only).
        approvals: Approval queue for held tool calls. One is created when
            omitted. It lives in process memory.
        reviewer_api_key: Key required to list, approve or reject held calls
            (``/v1/approvals``). Falls back to ``FAIREWALL_REVIEWER_KEY``, then
            to ``api_key``. Give reviewers a different key from the agent's,
            so an agent holding the gateway key cannot approve its own calls.
        kill_switch_path: File that keeps kill-switch freezes across restarts.
            Falls back to ``FAIREWALL_KILL_SWITCH_FILE``. Without one, a
            restart lifts every freeze.
        learning: Where the adaptive threat memory keeps its cases and labels:
            a SQLite file or a postgresql:// URL (falls back to
            ``FAIREWALL_LEARNING_DB``). Unseen threats then go to a reviewer,
            and their decisions are learned (see fairewall.learning).
        source_sampling: Track content sources with Proof of Sampling (needs
            a database): new sources get every item deep-checked, trusted
            ones a sample (see fairewall.sampling).
        database: Shared state for running several instances (Cloud Run): a
            SQLite file or postgresql:// URL (falls back to
            ``FAIREWALL_DATABASE_URL``). Sessions, freezes, held approvals,
            the audit chain and learning then live there (see fairewall.state).
        access_keys: A JSON file of named, scoped keys (falls back to
            ``FAIREWALL_ACCESS_KEYS``), for letting someone in with less than the
            reviewer key, such as a vendor's support team. Everything a named
            key does outside inspect/commit is recorded in the audit chain, and
            ``GET /v1/access/log`` shows it (see fairewall.access).
        log_all_access: Also record what the agent and reviewer keys read
            (falls back to ``FAIREWALL_LOG_ALL_ACCESS``). Off by default: the
            console polls the audit feed, and the bank's own keys are its own.
    """
    if firewall is None:
        from ..state import build_gateway_firewall
        firewall = build_gateway_firewall(
            policy=policy or Policy(), database=database, audit_path=audit_path,
            learning=learning, source_sampling=source_sampling, shadow=shadow,
            detectors=detectors, kill_switch_path=kill_switch_path,
            action_baseline=action_baseline, canaries=canaries)

    effective_api_key = api_key or os.environ.get("FAIREWALL_API_KEY")
    effective_reviewer_key = (reviewer_api_key or os.environ.get("FAIREWALL_REVIEWER_KEY")
                              or effective_api_key)
    if approvals is None:
        from ..state import queue_for
        approvals = queue_for(firewall)
    queue = approvals

    app = FastAPI(
        title="fAIrewall SDK Gateway",
        description="Enterprise AI governance SDK: deterministic security firewall & reverse proxy for autonomous AI agents.",
        version="0.2.0",
    )

    upstream = upstream_url or os.environ.get("FAIREWALL_UPSTREAM_URL", "https://api.openai.com")

    # ---------------------------------------------------------------------- auth

    def _candidates(authorization: Optional[str], x_api_key: Optional[str]) -> List[Optional[str]]:
        bearer = None
        if authorization:
            parts = authorization.split(" ", 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                bearer = parts[1]
        return [bearer, x_api_key]

    # Every key resolves to an identity with scopes (fairewall.access). The agent key and the
    # reviewer key keep exactly the access they had; named keys from FAIREWALL_ACCESS_KEYS get what
    # the bank scoped them to, and everything they do outside inspect/commit is written to the audit
    # chain before it runs.
    registry = load_registry(agent_key=effective_api_key, reviewer_key=effective_reviewer_key,
                             path=access_keys)
    app.state.access_registry = registry  # for operators and tests; holds hashes, never keys
    log_builtin = (log_all_access if log_all_access is not None else
                   os.environ.get("FAIREWALL_LOG_ALL_ACCESS", "").lower() in ("1", "true", "yes"))
    _HOT_PATH = {"inspect", "commit"}
    _LEGACY_401 = {
        "agent": "Invalid or missing API key. Supply via 'Authorization: Bearer <key>' or 'X-API-Key: <key>'.",
        "reviewer": "Reviewer key required. Supply via 'Authorization: Bearer <key>' or 'X-API-Key: <key>'.",
        "any": "Invalid or missing API key.",
    }

    def _record_access(event: str, ident: Identity, scope: str, endpoint: str, params: Dict[str, Any]) -> None:
        firewall.audit.append(event, {
            "tool": "access", "identity": ident.name, "key_id": ident.key_id, "named_key": ident.named,
            "scope": scope, "endpoint": endpoint,
            "params": {k: (v if isinstance(v, (bool, int, float)) or v is None else str(v)[:200])
                       for k, v in params.items()},
            "masked": needs_masking(ident), "at": time.time()})

    def _view(ident: Identity, body: Any) -> Any:
        """What this caller may see: customer identifiers masked unless it has pii:unmasked.
        Masks a copy; stored records and their hashes are never changed."""
        return mask_view(body) if needs_masking(ident) else body

    def _gate(authorization: Optional[str], x_api_key: Optional[str], scope: str, endpoint: str, /,
              **params: Any) -> Identity:
        """Authenticate, check the scope, and record the access. Returns who is calling."""
        if registry.legacy_open(scope):
            return OPEN  # no key configured for this endpoint: local development
        ident, expired = registry.resolve(_candidates(authorization, x_api_key))
        if ident is None:
            if expired is not None:
                _try_record("access_denied", Identity(name=expired.identity, scopes=frozenset(),
                                                      key_id=expired.id, named=True),
                            scope, endpoint, dict(params, reason="expired"))
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="This key has expired.")
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_LEGACY_401[SCOPES[scope][0]])
        if not ident.can(scope):
            if not ident.named:  # the built-in keys answer exactly as they always did
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=_LEGACY_401[SCOPES[scope][0]])
            _try_record("access_denied", ident, scope, endpoint, dict(params, reason="scope"))
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail="This key does not have the %r scope." % scope)
        if scope not in _HOT_PATH and (ident.named or log_builtin):
            try:
                _record_access("access", ident, scope, endpoint, params)
            except Exception:
                # The promise is that every access is on record: no record, no access.
                raise HTTPException(status_code=503, detail="Could not record this access in the audit "
                                    "log, so it was refused.")
        return ident

    def _as(ident: Identity, claimed: Any) -> Any:
        """The name a decision is recorded under. A named key cannot act under someone else's name:
        whatever the request body claims, its decisions are recorded as the key's identity (the claim
        stays in the access record)."""
        return ident.name if ident.named else claimed

    def _try_record(event: str, ident: Identity, scope: str, endpoint: str, params: Dict[str, Any]) -> None:
        try:
            _record_access(event, ident, scope, endpoint, params)
        except Exception:
            pass  # a refusal stands whether or not it could be recorded

    def _control_status() -> Optional[Dict[str, Any]]:
        status_ = getattr(firewall, "control_status", None)
        if not status_:
            return None
        return {"managed": True, "ok": status_.get("ok"), "last_sync": status_.get("last_sync"),
                "policy": status_.get("policy")}

    @app.get("/health")
    async def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "version": "0.2.0",
            "shadow": firewall.shadow,
            "policy_version": firewall.policy.version,
            "policy_fingerprint": firewall.policy.fingerprint(),
            "audit_head": firewall.audit.head,
            "detectors": [d.name for d in firewall.detectors],
            # Public on purpose: a load balancer or on-call engineer should see
            # at a glance that agents are stopped. Who and why needs a key.
            "frozen": bool(firewall.freezes()),
            # Present only on gateways managed by a control plane.
            "control_plane": _control_status(),
        }

    @app.get("/v1/sdk/health")
    async def sdk_health() -> Dict[str, Any]:
        """SDK health — lists loaded platform adapters."""
        from .. import __version__ as SDK_VERSION
        from ..presets import list_presets
        mounted = [r.prefix for r in app.routes
                   if hasattr(r, 'prefix') and r.prefix.startswith('/v1/')]
        return {
            "status": "ok",
            "sdk_version": SDK_VERSION,
            "shadow": firewall.shadow,
            "policy_version": firewall.policy.version,
            "policy_fingerprint": firewall.policy.fingerprint(),
            "adapters_mounted": [p for p in mounted if p not in ('/v1/inspect', '/v1/commit', '/v1/audit', '/v1/chat', '/v1/sdk')],
            "audit_head": firewall.audit.head,
        }

    @app.get("/v1/sdk/presets")
    async def sdk_presets() -> Dict[str, Any]:
        """List all available policy presets."""
        from ..presets import list_presets
        return {"presets": list_presets()}

    @app.post("/v1/inspect/input")
    async def inspect_input_endpoint(
        payload: InspectInputPayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        _gate(authorization, x_api_key, "inspect", "POST /v1/inspect/input")
        try:
            trust = Trust(payload.trust.lower())
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid trust level '{payload.trust}'. Must be user, untrusted, or trusted.",
            )

        ctx = firewall.session(session_id=payload.session_id)
        decision = firewall.inspect_input(
            text=payload.text,
            trust=trust,
            ctx=ctx,
            source=payload.source,
        )
        return {
            "allowed": decision.allowed,
            "blocked": decision.blocked,
            "decision": decision.to_dict(),
            "tainted": ctx.tainted,
        }

    @app.post("/v1/inspect/tool")
    async def inspect_tool_endpoint(
        payload: InspectToolPayload,
        response: Response,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        _gate(authorization, x_api_key, "inspect", "POST /v1/inspect/tool")
        # The deployment's own name (Cloud Run sets K_SERVICE; elsewhere set FAIREWALL_GATEWAY_NAME).
        if service := os.environ.get("FAIREWALL_GATEWAY_NAME") or os.environ.get("K_SERVICE"):
            response.headers["X-Fairewall-Gateway"] = service
        principal = Principal(id=payload.principal_id, roles=payload.principal_roles)
        ctx = firewall.session(session_id=payload.session_id, principal=principal)
        if payload.agent_version:
            ctx.metadata["agent_version"] = payload.agent_version
        if payload.customer is not None:
            ctx.metadata["customer"] = dict(payload.customer)
        with firewall.session_lock(ctx.session_id):
            decision = firewall.inspect(
                tool=payload.tool,
                arguments=payload.arguments,
                ctx=ctx,
            )
            if payload.hold_for_approval and not firewall.shadow and needs_human(decision):
                try:
                    req = queue.submit(payload.tool, payload.arguments, ctx, decision)
                except ApprovalError as exc:
                    return {"allowed": False, "blocked": True, "decision": decision.to_dict(),
                            "approval_error": str(exc)}
                # Held: the caller must wait for approval, then run the tool
                # and call /v1/commit/tool.
                return {
                    "allowed": False,
                    "blocked": False,
                    "pending_approval": True,
                    "approval": req.to_dict(),
                    "decision": decision.to_dict(),
                }
        return {
            "allowed": decision.allowed,
            "blocked": decision.blocked,
            "decision": decision.to_dict(),
        }

    @app.post("/v1/inspect/output")
    async def inspect_output_endpoint(
        payload: InspectOutputPayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Screen a tool's output before the agent reads it. Pass the returned
        ``output`` to the agent: secrets in it are already redacted."""
        _gate(authorization, x_api_key, "inspect", "POST /v1/inspect/output")
        ctx = firewall.session(session_id=payload.session_id)
        decision, output = firewall.inspect_output(payload.tool, payload.output, ctx=ctx)
        return {
            "output": output,
            "redacted": output != payload.output,
            "tainted": ctx.tainted,
            "decision": decision.to_dict(),
        }

    # -------------------------------------------------------------- approvals

    @app.get("/v1/approvals")
    async def list_approvals(
        status_filter: Optional[str] = None,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """List held calls for reviewers. ?status_filter=pending|approved|rejected|expired."""
        ident = _gate(authorization, x_api_key, "approvals:read", "GET /v1/approvals", status=status_filter)
        wanted = None
        if status_filter:
            try:
                wanted = ApprovalStatus(status_filter.lower())
            except ValueError:
                raise HTTPException(
                    status_code=400,
                    detail="status_filter must be pending, approved, rejected or expired")
        return _view(ident, {"approvals": [r.to_dict() for r in queue.list(wanted)]})

    @app.get("/v1/approvals/{request_id}")
    async def get_approval(
        request_id: str,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Poll one request. Agents (gateway key) and reviewers (reviewer key) may read."""
        ident = _gate(authorization, x_api_key, "approvals:poll", "GET /v1/approvals/{request_id}", request_id=request_id)
        req = queue.get(request_id)
        if req is None:
            raise HTTPException(status_code=404, detail="No approval request with that id")
        return _view(ident, req.to_dict())

    def _decide(request_id: str, payload: ReviewPayload, approve: bool) -> Dict[str, Any]:
        try:
            decide = queue.approve if approve else queue.reject
            req = decide(request_id, reviewer=payload.reviewer, note=payload.note)
        except ApprovalError as exc:
            code = 404 if "No approval request" in str(exc) else 409
            raise HTTPException(status_code=code, detail=str(exc))
        return req.to_dict()

    @app.post("/v1/approvals/{request_id}/approve")
    async def approve_endpoint(
        request_id: str,
        payload: ReviewPayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Approve a held call. It is re-checked first; a call the policy now
        blocks comes back with status=rejected and decided_by=fairewall."""
        ident = _gate(authorization, x_api_key, "approvals:decide", "POST /v1/approvals/{request_id}/approve", request_id=request_id, reviewer=payload.reviewer)
        payload.reviewer = _as(ident, payload.reviewer)
        return _view(ident, _decide(request_id, payload, approve=True))

    @app.post("/v1/approvals/{request_id}/reject")
    async def reject_endpoint(
        request_id: str,
        payload: ReviewPayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        ident = _gate(authorization, x_api_key, "approvals:decide", "POST /v1/approvals/{request_id}/reject", request_id=request_id, reviewer=payload.reviewer)
        payload.reviewer = _as(ident, payload.reviewer)
        return _view(ident, _decide(request_id, payload, approve=False))

    # --------------------------------------------------------------- learning

    def _memory():
        memory = getattr(firewall, "memory", None)
        if memory is None:
            raise HTTPException(status_code=404, detail="Learning is off. Start the gateway "
                                "with --learning-db (or FAIREWALL_LEARNING_DB).")
        return memory

    @app.get("/v1/learning/cases")
    async def learning_cases(
        status_filter: Optional[str] = "pending",
        limit: int = 100,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Threats waiting for a person (default), or ?status_filter=labeled|revoked|expired|all."""
        ident = _gate(authorization, x_api_key, "learning:read", "GET /v1/learning/cases", status=status_filter, limit=limit)
        wanted = None if (status_filter or "").lower() == "all" else status_filter
        return _view(ident, {"cases": _memory().cases(wanted, limit)})

    @app.get("/v1/learning/cases/{case_id}")
    async def learning_case(
        case_id: str,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        ident = _gate(authorization, x_api_key, "learning:read", "GET /v1/learning/cases/{case_id}", case_id=case_id)
        from ..learning import LearningError
        try:
            return _view(ident, _memory().get(case_id).view())
        except LearningError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @app.post("/v1/learning/cases/{case_id}")
    async def learning_label(
        case_id: str,
        payload: LabelPayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Teach fAIrewall: this content was malicious, or benign. Reviewer key only."""
        ident = _gate(authorization, x_api_key, "learning:label", "POST /v1/learning/cases/{case_id}", case_id=case_id, verdict=payload.verdict, reviewer=payload.reviewer)
        payload.reviewer = _as(ident, payload.reviewer)
        from ..learning import LearningError
        try:
            return _view(ident, _memory().label(case_id, payload.verdict, payload.reviewer, payload.note,
                                                via="gateway"))
        except LearningError as exc:
            raise HTTPException(status_code=404 if "No case" in str(exc) else 409, detail=str(exc))

    @app.post("/v1/learning/cases/{case_id}/revoke")
    async def learning_revoke(
        case_id: str,
        payload: RevokePayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Withdraw a wrong label; fAIrewall retrains without it."""
        ident = _gate(authorization, x_api_key, "learning:label", "POST /v1/learning/cases/{case_id}/revoke", case_id=case_id, reviewer=payload.reviewer)
        payload.reviewer = _as(ident, payload.reviewer)
        from ..learning import LearningError
        try:
            return _view(ident, _memory().revoke(case_id, payload.reviewer, payload.reason))
        except LearningError as exc:
            raise HTTPException(status_code=409, detail=str(exc))

    @app.get("/v1/learning/stats")
    async def learning_stats(
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        _gate(authorization, x_api_key, "learning:stats", "GET /v1/learning/stats")
        return _memory().stats()

    @app.get("/v1/sources")
    async def sources(
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Content sources: status, earned stake and how often each is deep-checked."""
        ident = _gate(authorization, x_api_key, "learning:read", "GET /v1/sources")
        sampler = getattr(firewall, "sampler", None)
        if sampler is None:
            raise HTTPException(status_code=404, detail="Source sampling is off.")
        return _view(ident, {"sources": sampler.list()})

    # ------------------------------------------------- run scope, canaries, baseline

    @app.post("/v1/sessions/{session_id}/scope")
    async def set_scope(
        session_id: str,
        payload: ScopePayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Declare what a run may do. Your backend sets it before the agent starts.

        The agent key may only narrow a scope; widening one needs the reviewer key.
        """
        ident = _gate(authorization, x_api_key, "scope:set", "POST /v1/sessions/{session_id}/scope", session_id=session_id)
        payload.by = _as(ident, payload.by)
        from ..rules.scope import ScopeError
        scope = payload.model_dump(exclude={"by"}, exclude_none=True)
        try:
            widen = ident.can("scope:widen") and (
                ident.named or (ident.reviewer and effective_reviewer_key != effective_api_key))
            return firewall.set_scope(session_id, scope, widen=widen, by=payload.by)
        except ScopeError as exc:
            raise HTTPException(status_code=403 if "reviewer" in str(exc) else 400, detail=str(exc))

    @app.post("/v1/sessions/{session_id}/readback")
    async def record_readback(
        session_id: str,
        payload: ReadbackPayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Record the exact sentence the agent spoke to confirm an action, before the MPIN step.

        Tools with ``require_readback`` then run only if they match it (amount, payee, account).
        """
        _gate(authorization, x_api_key, "inspect", "POST /v1/sessions/{session_id}/readback")
        return firewall.record_readback(session_id, payload.text, evidence=payload.evidence)

    @app.post("/v1/events")
    async def record_event(
        payload: EventPayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Record that something happened for a customer, e.g. the Key Fact Statement was read
        (``{"name": "kfs_read", "data": {"amount": 300000, "text_sha256": "..."}}``). Tools with
        ``conditions`` in the policy check these."""
        _gate(authorization, x_api_key, "inspect", "POST /v1/events")
        try:
            return firewall.record_event(payload.principal_id, payload.name, payload.data,
                                         session_id=payload.session_id, source="agent")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/v1/events")
    async def list_events(
        principal: str,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Events on record for one customer, newest first."""
        ident = _gate(authorization, x_api_key, "events:read", "GET /v1/events", principal=principal)
        if firewall.events is None:
            raise HTTPException(status_code=404, detail="No event ledger on this gateway.")
        return _view(ident, {"principal": principal, "events": firewall.events.events(principal)})

    @app.get("/v1/receipts/{call_id}")
    async def action_receipt(
        call_id: str,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Everything behind one action (disclosures, readback, decision, approval, execution), with
        a verification result. Reads this instance's audit chain."""
        ident = _gate(authorization, x_api_key, "receipts:read", "GET /v1/receipts/{call_id}", call_id=call_id)
        from ..receipt import verify_receipt
        try:
            receipt = firewall.receipt(call_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        # Verified on the stored receipt; only the copy sent back is masked.
        return {"receipt": _view(ident, receipt), "verification": verify_receipt(receipt),
                "masked": needs_masking(ident)}

    @app.get("/v1/sessions/{session_id}/scope")
    async def get_scope(
        session_id: str,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        _gate(authorization, x_api_key, "scope:read", "GET /v1/sessions/{session_id}/scope", session_id=session_id)
        return {"session_id": session_id, "scope": firewall.get_scope(session_id)}

    @app.post("/v1/canaries")
    async def issue_canary(
        payload: CanaryPayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Create a decoy value to plant (reviewer key: the agent must never learn which values are decoys)."""
        ident = _gate(authorization, x_api_key, "canaries:manage", "POST /v1/canaries", kind=payload.kind)
        payload.issued_by = _as(ident, payload.issued_by)
        if getattr(firewall, "canaries", None) is None:
            raise HTTPException(status_code=404, detail="Canaries are off. Start with --canaries.")
        try:
            return firewall.canaries.issue(payload.kind, label=payload.label,
                                           session_id=payload.session_id, issued_by=payload.issued_by)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/v1/canaries")
    async def list_canaries(
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        ident = _gate(authorization, x_api_key, "canaries:manage", "GET /v1/canaries")
        if getattr(firewall, "canaries", None) is None:
            raise HTTPException(status_code=404, detail="Canaries are off. Start with --canaries.")
        return _view(ident, {"canaries": firewall.canaries.list()})

    @app.get("/v1/baseline/{principal}")
    async def baseline_profile(
        principal: str,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """What this agent normally does: tools, destinations, largest amounts."""
        ident = _gate(authorization, x_api_key, "baseline:read", "GET /v1/baseline/{principal}", principal=principal)
        if getattr(firewall, "baseline", None) is None:
            raise HTTPException(status_code=404, detail="The action baseline is off. Start with --action-baseline.")
        return _view(ident, firewall.baseline.profile(principal))

    @app.post("/v1/baseline/{principal}")
    async def baseline_seed(
        principal: str,
        payload: BaselineSeedPayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Onboarding: tell fAIrewall what this agent is meant to do, so it isn't held for it."""
        ident = _gate(authorization, x_api_key, "baseline:write", "POST /v1/baseline/{principal}", principal=principal, tool=payload.tool, reviewer=payload.reviewer)
        payload.reviewer = _as(ident, payload.reviewer)
        if getattr(firewall, "baseline", None) is None:
            raise HTTPException(status_code=404, detail="The action baseline is off. Start with --action-baseline.")
        try:
            features = firewall.baseline.allow(principal, firewall.policy.canonical_tool(payload.tool),
                                               payload.destinations, payload.max_amount,
                                               by=payload.reviewer)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {"principal": principal, "tool": payload.tool, "allowed": features}

    # ------------------------------------------------------------ kill switch

    @app.get("/v1/killswitch")
    async def killswitch_status(
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Active freezes. Readable with the agent key or the reviewer key."""
        _gate(authorization, x_api_key, "killswitch:read", "GET /v1/killswitch")
        active = firewall.freezes()
        return {"frozen": bool(active), "freezes": active,
                "persistent": bool(firewall._kill_switch_path)}

    @app.post("/v1/killswitch/freeze")
    async def killswitch_freeze(
        payload: FreezePayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Stop agents now. Either key may freeze: stopping is always safe, so an
        agent's own supervisor holding only the gateway key can pull the switch."""
        ident = _gate(authorization, x_api_key, "killswitch:freeze", "POST /v1/killswitch/freeze", scope=payload.scope, target=payload.target, by=payload.by)
        payload.by = _as(ident, payload.by)
        try:
            record = firewall.freeze(payload.scope, payload.target, payload.reason, payload.by)
        except KillSwitchError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {"frozen": True, "freeze": record, "freezes": firewall.freezes()}

    @app.post("/v1/killswitch/unfreeze")
    async def killswitch_unfreeze(
        payload: FreezePayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Lift a freeze. Needs the reviewer key, so an agent holding the gateway
        key cannot restart itself after an operator stopped it."""
        ident = _gate(authorization, x_api_key, "killswitch:release", "POST /v1/killswitch/unfreeze", scope=payload.scope, target=payload.target, by=payload.by)
        payload.by = _as(ident, payload.by)
        try:
            released = firewall.unfreeze(payload.scope, payload.target, payload.by)
        except KillSwitchError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if not released:
            raise HTTPException(status_code=404, detail="Nothing is frozen at that scope.")
        active = firewall.freezes()
        return {"released": True, "frozen": bool(active), "freezes": active}

    @app.post("/v1/commit/tool")
    async def commit_tool_endpoint(
        payload: CommitToolPayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        _gate(authorization, x_api_key, "commit", "POST /v1/commit/tool")
        ctx = firewall.session(session_id=payload.session_id)
        if payload.agent_version:
            ctx.metadata["agent_version"] = payload.agent_version
        firewall.commit(tool=payload.tool, arguments=payload.arguments, ctx=ctx, reference=payload.reference)
        firewall.audit.append("tool_call_committed", {
            "tool": payload.tool, "session_id": ctx.session_id, "principal": ctx.principal.id,
            "call_id": payload.call_id or "", "reference": payload.reference or "",
            "agent_version": payload.agent_version or "", "at": time.time()})
        return {"status": "committed", "tool": payload.tool, "session_id": ctx.session_id}

    # ------------------------------------------------------- standing authority

    def _json_safe(grants: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        inf = float("inf")
        return [{k: (None if v == inf else v) for k, v in g.items()} for g in grants]

    @app.get("/v1/authority/grants")
    async def authority_grants(
        status_: Optional[str] = Query("live", alias="status"),
        principal: Optional[str] = None,
        agent_version: Optional[str] = None,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Standing authority (mandates, autopays) agents have created, with lineage.

        A worst case of null means open-ended (no bound on how often it can debit)."""
        ident = _gate(authorization, x_api_key, "authority:read", "GET /v1/authority/grants", status=status_, principal=principal, agent_version=agent_version)
        if firewall.authority is None:
            raise HTTPException(status_code=404, detail="No authority ledger on this gateway.")
        grants = firewall.authority.grants(status=None if status_ == "all" else status_,
                                           principal=principal, agent_version=agent_version, limit=1000)
        return _view(ident, {"grants": _json_safe(grants)})

    @app.post("/v1/authority/recall")
    async def authority_recall(
        payload: RecallPayload,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """Find (dry_run) or recall the live grants an agent version or time window created.

        The gateway cannot call your core banking itself: a recall marks the grants "recalled" and
        returns them, each with the bank's ``reference``, for your revoke job to action. Verified
        destinations are kept unless ``include_verified``."""
        ident = _gate(authorization, x_api_key, "authority:recall", "POST /v1/authority/recall", by=payload.by, agent_version=payload.agent_version, beneficiary=payload.beneficiary, dry_run=payload.dry_run)
        payload.by = _as(ident, payload.by)
        if firewall.authority is None:
            raise HTTPException(status_code=404, detail="No authority ledger on this gateway.")
        try:
            out = firewall.recall(**payload.model_dump())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return _view(ident, {k: (_json_safe(v) if isinstance(v, list) else v) for k, v in out.items()})

    # ---------------------------------------------------------------- console

    @app.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        return RedirectResponse("/console")

    @app.get("/console", response_class=HTMLResponse, include_in_schema=False)
    async def console() -> HTMLResponse:
        """Operator console. The page itself holds no data; every panel calls the
        authenticated API with the key the operator types in."""
        return HTMLResponse(_CONSOLE.read_text(encoding="utf-8"))

    @app.get("/v1/console/info")
    async def console_info() -> Dict[str, Any]:
        """What the console needs before login: is auth on, and is a reviewer key set."""
        return {
            "auth_required": bool(effective_api_key) or registry.configured,
            "separate_reviewer_key": bool(effective_reviewer_key)
            and effective_reviewer_key != effective_api_key,
            "shadow": firewall.shadow,
            "version": "0.2.0",
        }

    @app.get("/v1/policy")
    async def policy_endpoint(
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """The active policy, as JSON, with its fingerprint."""
        _gate(authorization, x_api_key, "policy:read", "GET /v1/policy")
        return {"fingerprint": firewall.policy.fingerprint(), "policy": firewall.policy.to_dict()}

    @app.get("/v1/audit/recent")
    async def audit_recent(
        limit: int = 50,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """The newest audit records, newest first, for the live decision feed."""
        ident = _gate(authorization, x_api_key, "audit:read", "GET /v1/audit/recent", limit=limit)
        records = firewall.audit.records()
        tail = records[-max(1, min(limit, 500)):]
        rows = [{
            "seq": r.get("seq"), "event": r.get("event"), "tool": r.get("tool"),
            "action": r.get("action") or r.get("status"), "session_id": r.get("session_id"),
            "principal": r.get("principal"), "timestamp": r.get("timestamp"),
            "latency_ms": r.get("latency_ms"), "route": r.get("route"),
            "findings": [{"rule_id": f.get("rule_id"), "action": f.get("action"),
                          "message": f.get("message")} for f in (r.get("findings") or [])],
        } for r in reversed(tail)]
        return _view(ident, {"records": rows, "total": len(records), "head": firewall.audit.head})

    @app.get("/v1/access/log")
    async def access_log(
        identity: Optional[str] = None,
        limit: int = 200,
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        """What named keys did, newest first, including refusals. ``?identity=vendor:acme`` for one."""
        ident = _gate(authorization, x_api_key, "access:read", "GET /v1/access/log", identity=identity, limit=limit)
        rows = [r for r in firewall.audit.records() if r.get("event") in ("access", "access_denied")
                and (identity is None or r.get("identity") == identity)]
        rows = rows[-max(1, min(limit, 2000)):]
        return _view(ident, {"records": [{k: r.get(k) for k in ("seq", "event", "identity", "key_id", "scope",
                                                                "endpoint", "params", "masked", "at", "hash")}
                                         for r in reversed(rows)],
                             "total": len(rows)})

    @app.get("/v1/audit/verify")
    async def verify_audit_endpoint(
        authorization: Optional[str] = Header(None),
        x_api_key: Optional[str] = Header(None),
    ) -> Dict[str, Any]:
        _gate(authorization, x_api_key, "audit:read", "GET /v1/audit/verify")
        verification = firewall.audit.verify()
        return {
            "valid": verification.valid,
            "checked": verification.checked,
            "broken_at": verification.broken_at,
            "reason": verification.reason,
            "head": firewall.audit.head,
        }

    @app.post("/v1/chat/completions")
    async def chat_completions_proxy(
        request: Request,
        x_session_id: Optional[str] = Header(None),
        x_principal_id: Optional[str] = Header("anonymous"),
        x_principal_roles: Optional[str] = Header(""),
    ) -> Response:
        """Reverse proxy for chat completions with inbound and outbound firewall checks."""
        roles = [r.strip() for r in (x_principal_roles or "").split(",") if r.strip()]
        principal = Principal(id=x_principal_id or "anonymous", roles=roles)
        ctx = firewall.session(session_id=x_session_id, principal=principal)

        try:
            body = await request.json()
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid JSON body")

        # 0. Kill switch: a frozen agent gets no model reply at all.
        freeze = firewall.frozen_for(ctx)
        if freeze is not None:
            decision = firewall.inspect("<chat>", {}, ctx=ctx)  # logs the refusal
            return JSONResponse(
                status_code=423,
                content={"error": {"message": decision.reason, "type": "fairewall_kill_switch",
                                   "decision": decision.to_dict()}},
            )

        messages = body.get("messages", [])
        # Redact credentials and personal data from every tool result before it
        # is forwarded, so the model provider never receives them. Pure and
        # cheap, so it runs over the whole history, not only the newest turns.
        for msg in messages:
            if (isinstance(msg, dict) and msg.get("role") in ("tool", "function")
                    and isinstance(msg.get("content"), str) and msg["content"]):
                clean, _secrets, _pii = firewall.redact_text(msg["content"], msg.get("name"))
                msg["content"] = clean

        # 1. Inbound check on newest messages
        for msg in messages[-2:]:
            role = msg.get("role", "")
            content = msg.get("content", "")
            if isinstance(content, str) and content:
                # Tool outputs are UNTRUSTED by default
                msg_trust = Trust.UNTRUSTED if role in ("tool", "function") else Trust.USER
                inbound_decision = firewall.inspect_input(
                    text=content,
                    trust=msg_trust,
                    ctx=ctx,
                    source=f"chat_{role}",
                )
                if inbound_decision.blocked:
                    return JSONResponse(
                        status_code=status.HTTP_403_FORBIDDEN,
                        content={
                            "error": {
                                "message": f"Inbound message blocked: {inbound_decision.reason}",
                                "type": "fairewall_inbound_block",
                                "decision": inbound_decision.to_dict(),
                            }
                        },
                    )

        # 2. Forward to upstream LLM API using httpx if available
        try:
            import httpx  # type: ignore
        except ImportError:
            raise HTTPException(
                status_code=500,
                detail="httpx is required to proxy requests to upstream LLM.",
            )

        # Forward headers (excluding Host)
        headers = dict(request.headers)
        headers.pop("host", None)
        target_url = f"{upstream.rstrip('/')}/v1/chat/completions"

        async with httpx.AsyncClient(timeout=60.0) as client:
            try:
                upstream_resp = await client.post(
                    target_url,
                    json=body,
                    headers={k: v for k, v in headers.items() if not k.startswith("x-")},
                )
            except Exception as exc:
                raise HTTPException(status_code=502, detail=f"Upstream request failed: {exc}")

        if upstream_resp.status_code != 200:
            return Response(
                content=upstream_resp.content,
                status_code=upstream_resp.status_code,
                headers=dict(upstream_resp.headers),
            )

        resp_data = upstream_resp.json()

        # 3. Outbound inspection of tool calls emitted by the model.
        #    Commit each allowed call so session spend and velocity windows
        #    advance correctly.  (Without commit(), budget/rate limits are
        #    silently never enforced through the proxy route.)
        choices = resp_data.get("choices", [])
        for choice in choices:
            message = choice.get("message", {})
            tool_calls = message.get("tool_calls", [])
            for tc in tool_calls:
                fn = tc.get("function", {})
                tool_name = fn.get("name", "")
                raw_args = fn.get("arguments", "{}")
                try:
                    tool_args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                except Exception:
                    tool_args = {"raw": raw_args}

                outbound_decision = firewall.inspect(
                    tool=tool_name,
                    arguments=tool_args,
                    ctx=ctx,
                )

                if outbound_decision.blocked:
                    killed = any(f.rule_id == "killswitch.frozen"
                                 for f in outbound_decision.findings)
                    if firewall.shadow and not killed:
                        # Logged already by inspect; let pass in shadow mode
                        continue
                    # Circuit breaker triggered! Replace tool call with refusal or block response
                    return JSONResponse(
                        status_code=status.HTTP_403_FORBIDDEN,
                        content={
                            "error": {
                                "message": f"Tool call blocked by fAIrewall: {outbound_decision.reason}",
                                "type": "fairewall_circuit_breaker",
                                "tool": tool_name,
                                "decision": outbound_decision.to_dict(),
                            }
                        },
                    )

                # Commit the allowed tool call so budgets and rate limits advance.
                firewall.commit(tool=tool_name, arguments=tool_args, ctx=ctx)
                # Taint the session if the tool's policy marks it as producing
                # untrusted output (e.g. a web-search or external fetch tool).
                tool_policy = firewall.policy.tool(tool_name)
                if tool_policy and getattr(tool_policy, "produces_untrusted_output", False):
                    ctx.taint(tool_name)

        return JSONResponse(content=resp_data, status_code=200)

    from ..ui import mount_console
    mount_console(app, durable=False)
    return app
