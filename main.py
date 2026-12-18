"""Security Bouncer - application entry point and HTTP API.

Run locally with:
    python -m uvicorn main:create_app --factory --reload
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from logging.handlers import RotatingFileHandler

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session, selectinload

from database.bootstrap import bootstrap_simulated_world
from database.db import Database, utcnow
from database.models import (
    Agent,
    Approval,
    Artifact,
    AuditLog,
    ToolRequest,
)
from database.schemas import (
    AgentStatusUpdate,
    ApprovalDecisionRequest,
    ArtifactCreate,
    ExternalIngestRequest,
    InternalIngestRequest,
    LoginRequest,
    ToolRequestCreate,
)
from gatekeeper.agent_auth import (
    SESSION_COOKIE_NAME,
    SESSION_HINT_COOKIE_NAME,
    AuthenticatedHuman,
    authenticate_human,
    cleanup_sessions,
    create_human_session,
    get_current_agent,
    get_current_human,
    get_db,
    require_human_permission,
    seed_identities,
)
from gatekeeper.config import Settings
from gatekeeper.middleware import (
    BodySizeLimitMiddleware,
    DocsAccessMiddleware,
    SecurityHeadersMiddleware,
)
from gatekeeper.request_handler import RequestHandler
from gatekeeper.tool_executor import ToolExecutor
from security.approval_manager import ApprovalManager
from security.audit_logger import AuditLogger
from security.dlp import DLPScanner
from security.policy_engine import PolicyEngine
from security.provenance import ProvenanceService
from security.rate_limit import (
    LoginFailureLimiter,
    RateLimitMiddleware,
    SlidingWindowLimiter,
)
from security.serializers import (
    agent_summary,
    artifact_detail,
    artifact_summary,
    audit_summary,
    human_summary,
    iso,
    request_summaries,
    request_summary,
    validation_error_payload,
)
from security.state_history import StateHistoryService
from security.taint_tracker import TaintTracker
from security.task_context import TaskContextService
from tools.mock_company_db import MockCompanyDB
from tools.mock_documents import MockDocumentService
from tools.mock_email import MockEmailService
from tools.mock_files import MockFileService

logger = logging.getLogger("bouncer.app")


def configure_logging(settings: Settings) -> None:
    package_logger = logging.getLogger("bouncer")
    package_logger.setLevel(getattr(logging, settings.log_level.upper(), logging.INFO))
    package_logger.propagate = False
    for handler in list(package_logger.handlers):
        package_logger.removeHandler(handler)
        handler.close()

    formatter = logging.Formatter("%(asctime)sZ %(levelname)s %(name)s %(message)s", "%Y-%m-%dT%H:%M:%S")
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    package_logger.addHandler(stream_handler)

    if settings.log_file is not None:
        settings.log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(settings.log_file, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
        file_handler.setFormatter(formatter)
        package_logger.addHandler(file_handler)


def _count(session: Session, model, *conditions) -> int:
    statement = select(func.count()).select_from(model)
    if conditions:
        statement = statement.where(*conditions)
    return int(session.scalar(statement) or 0)


def create_app(settings: Settings | None = None) -> FastAPI:
    active_settings = settings or Settings.from_env()
    configure_logging(active_settings)

    database = Database(active_settings.database_url)
    policy_engine = PolicyEngine.from_file(active_settings.policy_path)
    taint_tracker = TaintTracker()
    provenance = ProvenanceService()
    audit = AuditLogger()
    dlp = DLPScanner(active_settings.dlp_policy_path)
    task_contexts = TaskContextService()
    state_history = StateHistoryService(active_settings.approval_hmac_key)
    mock_email = MockEmailService()
    mock_files = MockFileService()
    mock_documents = MockDocumentService()
    mock_company_db = MockCompanyDB()
    tool_executor = ToolExecutor(mock_email, mock_files, mock_documents, mock_company_db, taint_tracker)
    approval_manager = ApprovalManager(
        active_settings.approval_hmac_key,
        active_settings.approval_ttl_seconds,
        audit,
        state_history,
    )
    handler = RequestHandler(
        settings=active_settings,
        policy_engine=policy_engine,
        tool_executor=tool_executor,
        approval_manager=approval_manager,
        taint_tracker=taint_tracker,
        provenance=provenance,
        audit=audit,
        mock_email=mock_email,
        mock_files=mock_files,
        mock_documents=mock_documents,
        mock_company_db=mock_company_db,
        dlp=dlp,
        task_contexts=task_contexts,
        state_history=state_history,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.db.initialize()
        with app.state.db.session_scope() as session:
            seed_identities(session, active_settings)
            cleanup_sessions(session, active_settings.session_cleanup_retention_days)
        with app.state.db.session_scope() as session:
            bootstrap_simulated_world(
                session,
                provenance=provenance,
                audit=audit,
                mock_email=mock_email,
                mock_files=mock_files,
                mock_documents=mock_documents,
            )
        with app.state.db.session_scope() as session:
            # Expire stale approvals at startup. Nothing is executed automatically.
            app.state.approvals.expire_overdue(session)
        logger.info("Security Bouncer started (database=%s)", active_settings.database_url)
        try:
            yield
        finally:
            app.state.db.dispose()
            logger.info("Security Bouncer stopped")

    app = FastAPI(
        title="Security Bouncer",
        version="1.0.0",
        description=(
            "Provenance-aware security gateway for multi-agent AI systems. "
            "AI agents authenticate with Bearer API keys and can only act through this gateway."
        ),
        lifespan=lifespan,
        docs_url="/docs" if active_settings.enable_docs else None,
        redoc_url="/redoc" if active_settings.enable_docs else None,
        openapi_url="/openapi.json" if active_settings.enable_docs else None,
    )
    app.state.settings = active_settings
    app.state.db = database
    app.state.policy_engine = policy_engine
    app.state.provenance = provenance
    app.state.audit = audit
    app.state.dlp = dlp
    app.state.task_contexts = task_contexts
    app.state.state_history = state_history
    app.state.mock_email = mock_email
    app.state.mock_files = mock_files
    app.state.mock_documents = mock_documents
    app.state.mock_company_db = mock_company_db
    app.state.tool_executor = tool_executor
    app.state.approvals = approval_manager
    app.state.handler = handler

    rate_limiter = SlidingWindowLimiter()
    login_failures = LoginFailureLimiter()
    app.state.rate_limiter = rate_limiter
    app.state.login_failures = login_failures

    # Pure ASGI middleware. add_middleware prepends, so the last one added is
    # the outermost layer: headers are applied to every response, including
    # 413/429/500 responses generated by the layers below.
    app.add_middleware(DocsAccessMiddleware, allow_remote=active_settings.docs_allow_remote)
    app.add_middleware(
        BodySizeLimitMiddleware, max_bytes=active_settings.max_request_body_bytes
    )
    app.add_middleware(
        RateLimitMiddleware,
        limiter=rate_limiter,
        login_limit=active_settings.login_rate_limit_attempts,
        login_window=active_settings.login_rate_limit_window_seconds,
        api_limit=active_settings.api_rate_limit_requests,
        api_window=active_settings.api_rate_limit_window_seconds,
        trusted_proxy_headers=active_settings.trusted_proxy_headers,
    )
    app.add_middleware(
        SecurityHeadersMiddleware, production=active_settings.environment == "production"
    )

    # ------------------------------------------------------------------
    # Middleware and exception handling
    # ------------------------------------------------------------------

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(_request: Request, exc: RequestValidationError):
        # Do not echo rejected input values; they might contain sensitive data.
        payload = validation_error_payload(exc.errors(), "Request validation failed")
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": payload},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception):
        logger.error("Unhandled server error: %s", type(exc).__name__)
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    # ------------------------------------------------------------------
    # Health
    # ------------------------------------------------------------------

    @app.get("/health", tags=["health"])
    def health(request: Request):
        try:
            with request.app.state.db.engine.connect() as connection:
                connection.execute(text("SELECT 1"))
        except Exception:
            return JSONResponse(status_code=503, content={"status": "unavailable"})
        return {"status": "ok", "service": "security-bouncer"}

    # ------------------------------------------------------------------
    # Agent-facing API (Bearer API key)
    # ------------------------------------------------------------------

    @app.post("/api/v1/ingest/external", status_code=201, tags=["ingestion"])
    def ingest_external(
        payload: ExternalIngestRequest,
        request: Request,
        agent: Agent = Depends(get_current_agent),
        session: Session = Depends(get_db),
    ):
        return request.app.state.handler.ingest_external(session, agent, payload)

    @app.post("/api/v1/ingest/internal", status_code=201, tags=["ingestion"])
    def ingest_internal(
        payload: InternalIngestRequest,
        request: Request,
        agent: Agent = Depends(get_current_agent),
        session: Session = Depends(get_db),
    ):
        return request.app.state.handler.ingest_internal(session, agent, payload)

    @app.post("/api/v1/artifacts", status_code=201, tags=["artifacts"])
    def create_artifact(
        payload: ArtifactCreate,
        request: Request,
        agent: Agent = Depends(get_current_agent),
        session: Session = Depends(get_db),
    ):
        return request.app.state.handler.create_artifact(session, agent, payload)

    @app.get("/api/v1/artifacts", tags=["artifacts"])
    def list_artifacts(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        agent: Agent = Depends(get_current_agent),
        session: Session = Depends(get_db),
    ):
        return request.app.state.handler.list_artifacts_for_agent(
            session, agent, limit, task_id=request.headers.get("X-Task-Context")
        )

    @app.get("/api/v1/artifacts/{artifact_id}", tags=["artifacts"])
    def get_artifact(
        artifact_id: str,
        request: Request,
        response: Response,
        agent: Agent = Depends(get_current_agent),
        session: Session = Depends(get_db),
    ):
        task_id = request.headers.get("X-Task-Context")
        payload = request.app.state.handler.get_artifact_for_agent(
            session, agent, artifact_id, task_id=task_id
        )
        if task_id:
            response.headers["X-Task-Context"] = task_id
        return payload

    @app.post("/api/v1/tool-requests", status_code=201, tags=["tool requests"])
    def create_tool_request(
        payload: ToolRequestCreate,
        request: Request,
        response: Response,
        agent: Agent = Depends(get_current_agent),
        session: Session = Depends(get_db),
    ):
        result = request.app.state.handler.submit_tool_request(
            session,
            agent,
            payload,
            task_id=request.headers.get("X-Task-Context"),
            client_ip=request.client.host if request.client else None,
        )
        if result.get("task_id"):
            response.headers["X-Task-Context"] = result["task_id"]
        return result

    @app.get("/api/v1/tool-requests/{request_id}", tags=["tool requests"])
    def get_own_tool_request(
        request_id: str,
        request: Request,
        agent: Agent = Depends(get_current_agent),
        session: Session = Depends(get_db),
    ):
        tool_request = session.scalar(
            select(ToolRequest)
            .where(ToolRequest.id == request_id)
            .options(selectinload(ToolRequest.agent))
        )
        # Agents can only inspect their own requests. Do not reveal other ids.
        if tool_request is None or tool_request.agent_id != agent.id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tool request not found")
        return request_summary(session, tool_request)

    # ------------------------------------------------------------------
    # Human authentication (dashboard)
    # ------------------------------------------------------------------

    @app.post("/api/v1/auth/login", tags=["authentication"])
    def login(payload: LoginRequest, request: Request, session: Session = Depends(get_db)):
        settings = request.app.state.settings
        client_ip = request.client.host if request.client else "unknown"
        blocked, retry_after = request.app.state.login_failures.is_blocked(
            client_ip,
            payload.username,
            settings.login_rate_limit_attempts,
            settings.login_rate_limit_window_seconds,
        )
        if blocked:
            request.app.state.audit.log(
                session,
                event_type="auth.login_rate_limited",
                outcome="BLOCKED",
                actor_type="human_guest",
                actor_id=payload.username[:80],
                severity="warning",
                client_ip=client_ip,
                details={"reason": "too_many_failed_attempts", "retry_after": retry_after},
            )
            session.commit()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts; retry later",
                headers={"Retry-After": str(retry_after)},
            )
        user = authenticate_human(session, payload.username, payload.password)
        if user is None:
            request.app.state.login_failures.record_failure(client_ip, payload.username)
            request.app.state.audit.log(
                session,
                event_type="auth.login_failed",
                outcome="DENIED",
                actor_type="human_guest",
                actor_id=payload.username[:80],
                severity="warning",
                client_ip=client_ip,
                details={"reason": "invalid_credentials"},
            )
            session.commit()
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
        request.app.state.login_failures.reset(client_ip, payload.username)
        raw_token, csrf_token, expires_at = create_human_session(
            session, user, request.app.state.settings.session_ttl_seconds
        )
        request.app.state.audit.log(
            session,
            event_type="auth.login",
            outcome="SUCCESS",
            actor_type="human",
            actor_id=user.username,
            resource_type="human_user",
            resource_id=str(user.id),
            client_ip=client_ip,
            details={"role": user.role},
        )
        session.commit()
        response = JSONResponse(
            {
                "user": human_summary(user),
                "csrf_token": csrf_token,
                "expires_at": iso(expires_at),
                "session_ttl_seconds": request.app.state.settings.session_ttl_seconds,
            }
        )
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=raw_token,
            max_age=request.app.state.settings.session_ttl_seconds,
            httponly=True,
            secure=request.app.state.settings.session_cookie_secure,
            samesite="strict",
            path="/",
        )
        # Non-credential hint so the SPA can avoid probing /auth/me (and a
        # noisy 401 in the browser console) when nobody is signed in.
        response.set_cookie(
            key=SESSION_HINT_COOKIE_NAME,
            value="1",
            max_age=request.app.state.settings.session_ttl_seconds,
            httponly=False,
            secure=request.app.state.settings.session_cookie_secure,
            samesite="strict",
            path="/",
        )
        return response

    @app.post("/api/v1/auth/logout", tags=["authentication"])
    def logout(
        request: Request,
        human: AuthenticatedHuman = Depends(require_human_permission("dashboard:read", csrf=True)),
        session: Session = Depends(get_db),
    ):
        human.session.revoked_at = utcnow()
        request.app.state.audit.log(
            session,
            event_type="auth.logout",
            outcome="SUCCESS",
            actor_type="human",
            actor_id=human.user.username,
            resource_type="human_user",
            resource_id=str(human.user.id),
            details={},
        )
        session.commit()
        response = JSONResponse({"status": "logged_out"})
        response.delete_cookie(
            key=SESSION_COOKIE_NAME,
            path="/",
            secure=request.app.state.settings.session_cookie_secure,
            httponly=True,
            samesite="strict",
        )
        response.delete_cookie(
            key=SESSION_HINT_COOKIE_NAME,
            path="/",
            secure=request.app.state.settings.session_cookie_secure,
            httponly=False,
            samesite="strict",
        )
        return response

    @app.get("/api/v1/auth/me", tags=["authentication"])
    def me(human: AuthenticatedHuman = Depends(get_current_human)):
        return {
            "user": human_summary(human.user),
            "csrf_token": human.session.csrf_token,
            "expires_at": iso(human.session.expires_at),
        }

    # ------------------------------------------------------------------
    # Dashboard API (human session cookie)
    # ------------------------------------------------------------------

    @app.get("/api/v1/dashboard/overview", tags=["dashboard"])
    def dashboard_overview(
        request: Request,
        human: AuthenticatedHuman = Depends(require_human_permission("dashboard:read")),
        session: Session = Depends(get_db),
    ):
        handler = request.app.state.handler
        handler.approvals.expire_overdue(session)

        request_counts = dict(
            session.execute(select(ToolRequest.agent_id, func.count()).group_by(ToolRequest.agent_id)).all()
        )
        agents = [
            {**agent_summary(agent), "request_count": int(request_counts.get(agent.id, 0))}
            for agent in session.scalars(select(Agent).order_by(Agent.id)).all()
        ]
        recent_requests = request_summaries(
            session,
            list(
                session.scalars(
                    select(ToolRequest)
                    .order_by(ToolRequest.created_at.desc())
                    .limit(8)
                ).all()
            ),
            include_result=False,
        )
        recent_alerts = [
            audit_summary(item)
            for item in session.scalars(
                select(AuditLog)
                .where(AuditLog.severity.in_(["warning", "critical", "error"]))
                .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
                .limit(8)
            ).all()
        ]
        stats = {
            "total_requests": _count(session, ToolRequest),
            "allowed_actions": _count(session, ToolRequest, ToolRequest.policy_decision == "ALLOW"),
            "blocked_actions": _count(session, ToolRequest, ToolRequest.policy_decision == "BLOCK"),
            "executed_requests": _count(session, ToolRequest, ToolRequest.status == "executed"),
            "failed_requests": _count(session, ToolRequest, ToolRequest.status == "failed"),
            "pending_approvals": _count(session, Approval, Approval.status == "PENDING"),
            "approved_actions": _count(session, Approval, Approval.status == "APPROVED"),
            "denied_actions": _count(session, Approval, Approval.status == "DENIED"),
            "expired_approvals": _count(session, Approval, Approval.status == "EXPIRED"),
            "invalidated_approvals": _count(session, Approval, Approval.status == "INVALIDATED"),
            "artifacts_total": _count(session, Artifact),
            "tainted_artifacts": _count(session, Artifact, Artifact.contains_untrusted.is_(True)),
            "confirmed_malicious_artifacts": _count(
                session, Artifact, Artifact.contains_confirmed_malicious.is_(True)
            ),
            "active_agents": _count(session, Agent, Agent.is_active.is_(True)),
            "total_agents": _count(session, Agent),
            "audit_events": _count(session, AuditLog),
            "simulated_emails_sent": len(request.app.state.mock_email.outbox()),
        }
        return {
            "stats": stats,
            "agents": agents,
            "recent_requests": recent_requests,
            "recent_alerts": recent_alerts,
            "outbox": request.app.state.mock_email.outbox(),
            "generated_at": iso(utcnow()),
        }

    @app.get("/api/v1/dashboard/agents", tags=["dashboard"])
    def dashboard_agents(
        human: AuthenticatedHuman = Depends(require_human_permission("dashboard:read")),
        session: Session = Depends(get_db),
    ):
        counts = dict(
            session.execute(select(ToolRequest.agent_id, func.count()).group_by(ToolRequest.agent_id)).all()
        )
        return {
            "agents": [
                {**agent_summary(agent), "request_count": int(counts.get(agent.id, 0))}
                for agent in session.scalars(select(Agent).order_by(Agent.id)).all()
            ]
        }

    @app.patch("/api/v1/agents/{agent_id}/status", tags=["dashboard"])
    def update_agent_status(
        agent_id: str,
        payload: AgentStatusUpdate,
        request: Request,
        human: AuthenticatedHuman = Depends(require_human_permission("agents:manage", csrf=True)),
        session: Session = Depends(get_db),
    ):
        return request.app.state.handler.set_agent_status(session, human.user, agent_id, payload.is_active)

    @app.get("/api/v1/dashboard/requests", tags=["dashboard"])
    def dashboard_requests(
        status_filter: str | None = Query(default=None, alias="status", max_length=30),
        limit: int = Query(default=100, ge=1, le=500),
        human: AuthenticatedHuman = Depends(require_human_permission("dashboard:read")),
        session: Session = Depends(get_db),
    ):
        statement = (
            select(ToolRequest)
            .order_by(ToolRequest.created_at.desc())
            .limit(limit)
        )
        if status_filter:
            statement = statement.where(ToolRequest.status == status_filter)
        requests = request_summaries(session, list(session.scalars(statement).all()))
        return {"requests": requests, "count": len(requests)}

    @app.get("/api/v1/dashboard/requests/{request_id}", tags=["dashboard"])
    def dashboard_request_detail(
        request_id: str,
        request: Request,
        human: AuthenticatedHuman = Depends(require_human_permission("dashboard:read")),
        session: Session = Depends(get_db),
    ):
        tool_request = session.scalar(
            select(ToolRequest)
            .where(ToolRequest.id == request_id)
            .options(selectinload(ToolRequest.agent))
        )
        if tool_request is None:
            raise HTTPException(status_code=404, detail="Tool request not found")
        payload = request_summary(session, tool_request)
        payload["state_history"] = [
            {
                "from_status": row.from_status,
                "to_status": row.to_status,
                "reason": row.reason,
                "actor_type": row.actor_type,
                "actor_id": row.actor_id,
                "occurred_at": iso(row.occurred_at),
                "integrity_ok": request.app.state.state_history.verify(row),
            }
            for row in request.app.state.state_history.rows(session, request_id)
        ]
        return payload

    @app.get("/api/v1/approvals", tags=["approvals"])
    def list_approvals(
        request: Request,
        human: AuthenticatedHuman = Depends(require_human_permission("dashboard:read")),
        session: Session = Depends(get_db),
    ):
        return request.app.state.handler.list_approvals(session)

    @app.post("/api/v1/approvals/{approval_id}/decision", tags=["approvals"])
    def decide_approval(
        approval_id: str,
        payload: ApprovalDecisionRequest,
        request: Request,
        human: AuthenticatedHuman = Depends(require_human_permission("approvals:decide", csrf=True)),
        session: Session = Depends(get_db),
    ):
        return request.app.state.handler.decide_approval(
            session, human.user, approval_id, payload.decision, payload.note
        )

    @app.get("/api/v1/dashboard/artifacts", tags=["dashboard"])
    def dashboard_artifacts(
        limit: int = Query(default=100, ge=1, le=500),
        human: AuthenticatedHuman = Depends(require_human_permission("dashboard:read")),
        session: Session = Depends(get_db),
    ):
        items = [
            artifact_summary(item)
            for item in session.scalars(
                select(Artifact).order_by(Artifact.created_at.desc()).limit(limit)
            ).all()
        ]
        return {"artifacts": items, "count": len(items)}

    @app.get("/api/v1/dashboard/artifacts/{artifact_id}", tags=["dashboard"])
    def dashboard_artifact_detail(
        artifact_id: str,
        request: Request,
        human: AuthenticatedHuman = Depends(require_human_permission("dashboard:read")),
        session: Session = Depends(get_db),
    ):
        artifact = request.app.state.provenance.get_with_lineage(session, artifact_id)
        if artifact is None:
            raise HTTPException(status_code=404, detail="Artifact not found")
        return artifact_detail(session, artifact)

    @app.get("/api/v1/dashboard/policies", tags=["dashboard"])
    def dashboard_policies(
        request: Request,
        human: AuthenticatedHuman = Depends(require_human_permission("dashboard:read")),
    ):
        return {
            "policy_file": "config/policies.json",
            "config": request.app.state.policy_engine.snapshot(),
        }

    @app.get("/api/v1/audit-logs", tags=["audit"])
    def audit_logs(
        limit: int = Query(default=200, ge=1, le=1000),
        event_type: str | None = Query(default=None, max_length=80),
        outcome: str | None = Query(default=None, max_length=30),
        human: AuthenticatedHuman = Depends(require_human_permission("audit:read")),
        session: Session = Depends(get_db),
    ):
        statement = select(AuditLog).order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).limit(limit)
        if event_type:
            statement = statement.where(AuditLog.event_type == event_type)
        if outcome:
            statement = statement.where(AuditLog.outcome == outcome)
        logs = [audit_summary(item) for item in session.scalars(statement).all()]
        return {"logs": logs, "count": len(logs)}

    @app.get("/api/v1/mock/email/outbox", tags=["dashboard"])
    def mock_email_outbox(
        request: Request,
        human: AuthenticatedHuman = Depends(require_human_permission("dashboard:read")),
    ):
        outbox = request.app.state.mock_email.outbox()
        return {"outbox": outbox, "count": len(outbox), "simulated": True}

    # ------------------------------------------------------------------
    # Dashboard static files
    # ------------------------------------------------------------------

    @app.get("/", include_in_schema=False)
    def dashboard_index(request: Request):
        return FileResponse(request.app.state.settings.dashboard_dir / "index.html")

    app.mount(
        "/static",
        StaticFiles(directory=str(active_settings.dashboard_dir)),
        name="static",
    )
    return app
