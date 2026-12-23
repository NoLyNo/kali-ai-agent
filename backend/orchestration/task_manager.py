"""Persistent mission and task lifecycle with dependencies, retries and checkpoints.

Every state change is validated (contracts), persisted and checkpointed, so a
backend restart never loses resumable work. Re-eligible retries must not blindly
repeat sensitive operations: callers check the checkpoint/idempotence before
resuming (see `resume_state`).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from backend.contracts import AgentTask as AgentTaskContract
from backend.contracts import MissionStatus, assert_transition
from backend.core.errors import Conflict, NotFound, ValidationError
from backend.database.models import Mission, MissionCheckpoint, MissionTask

TASK_STATUSES = ("PENDING", "READY", "RUNNING", "COMPLETED", "FAILED", "CANCELLED", "SKIPPED")

TASK_TRANSITIONS: dict[str, set[str]] = {
    "PENDING": {"READY", "CANCELLED", "SKIPPED"},
    "READY": {"RUNNING", "CANCELLED", "SKIPPED"},
    "RUNNING": {"COMPLETED", "FAILED", "CANCELLED"},
    "FAILED": {"READY", "CANCELLED"},  # retry eligible
    "COMPLETED": set(),
    "CANCELLED": set(),
    "SKIPPED": set(),
}

TERMINAL_TASK_STATUSES = {"COMPLETED", "CANCELLED", "SKIPPED"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _validate_task_transition(current: str, target: str) -> None:
    if target not in TASK_TRANSITIONS.get(current, set()):
        raise ValidationError("Task status transition not allowed", {"from": current, "to": target, "allowed": sorted(TASK_TRANSITIONS.get(current, set()))})


class TaskManager:
    # ── missions ────────────────────────────────────────────────────────────
    def create_mission(
        self,
        db: Session,
        *,
        objective: str,
        scope: str = "",
        owner: str = "system",
        engine: str = "python",
        engine_reason: str = "",
        risk_level: str = "low",
        plan: dict[str, Any] | None = None,
    ) -> Mission:
        mission = Mission(
            objective=objective[:4000],
            scope=scope,
            status=MissionStatus.PENDING.value,
            engine=engine,
            engine_reason=engine_reason[:256],
            risk_level=risk_level,
            owner_id=owner,
            plan=plan or {},
        )
        db.add(mission)
        db.commit()
        db.refresh(mission)
        return mission

    def get_mission(self, db: Session, mission_id: str) -> Mission:
        mission = db.get(Mission, mission_id)
        if mission is None:
            raise NotFound("Mission not found", {"mission_id": mission_id})
        return mission

    def transition_mission(self, db: Session, mission: Mission, target: MissionStatus | str, note: str = "") -> Mission:
        new_status = assert_transition(mission.status, target)
        mission.status = new_status.value
        if new_status == MissionStatus.RUNNING and mission.started_at is None:
            mission.started_at = _now()
        if new_status in {MissionStatus.COMPLETED, MissionStatus.CANCELLED}:
            mission.finished_at = _now()
        if note:
            mission.summary = {**(mission.summary or {}), "last_note": note[:500]}
        db.commit()
        db.refresh(mission)
        self.checkpoint(db, mission, {"mission_status": mission.status, "note": note[:500]})
        return mission

    # ── tasks ───────────────────────────────────────────────────────────────
    def add_tasks(self, db: Session, mission: Mission, tasks: list[AgentTaskContract]) -> list[MissionTask]:
        from backend.agents.orchestrator import AUTHORIZED_AGENT_ACTIONS

        if not tasks:
            raise ValidationError("At least one task is required", {"mission_id": mission.id})
        planned_ids = {t.task_id for t in tasks}
        rows: list[MissionTask] = []
        for contract in tasks:
            allowed = AUTHORIZED_AGENT_ACTIONS.get(contract.agent_id)
            if allowed is None:
                raise ValidationError("Unknown agent", {"agent_id": contract.agent_id})
            if contract.task_type not in allowed:
                raise ValidationError("Action not allowed for this agent", {"agent_id": contract.agent_id, "action": contract.task_type, "allowed": list(allowed)})
            missing = [dep for dep in contract.input.get("depends_on", []) if dep not in planned_ids]
            if missing:
                raise ValidationError("Dependency outside the plan", {"missing": missing})
            if db.get(MissionTask, contract.task_id) is not None:
                raise Conflict("Task id already exists", {"task_id": contract.task_id})
            rows.append(
                MissionTask(
                    id=contract.task_id,
                    mission_id=mission.id,
                    agent_id=contract.agent_id,
                    task_type=contract.task_type,
                    priority=contract.priority,
                    depends_on=list(contract.input.get("depends_on", [])),
                    status="PENDING",
                    timeout_seconds=contract.timeout_seconds,
                    approval_id=contract.input.get("approval_id"),
                    task_input={k: v for k, v in contract.input.items() if k not in {"depends_on", "approval_id"}},
                )
            )
        db.add_all(rows)
        db.commit()
        for row in rows:
            db.refresh(row)
        self.checkpoint(db, mission, {"tasks": [{"id": r.id, "agent": r.agent_id, "action": r.task_type, "depends_on": r.depends_on} for r in rows]})
        return rows

    def ready_tasks(self, db: Session, mission_id: str) -> list[MissionTask]:
        """PENDING tasks whose dependencies are all COMPLETED, highest priority first."""
        tasks = db.query(MissionTask).filter(MissionTask.mission_id == mission_id).all()
        by_id = {t.id: t for t in tasks}
        ready = [
            t
            for t in tasks
            # READY tasks are retry-eligible ones (failed once but attempts remain).
            if t.status in {"PENDING", "READY"} and all(by_id.get(dep) is not None and by_id[dep].status == "COMPLETED" for dep in (t.depends_on or []))
        ]
        return sorted(ready, key=lambda t: (-t.priority, t.created_at or _now()))

    def start_task(self, db: Session, task: MissionTask) -> MissionTask:
        if task.status == "PENDING":
            # A dependency-free task goes through READY before RUNNING (state machine).
            _validate_task_transition("PENDING", "READY")
            task.status = "READY"
        _validate_task_transition(task.status, "RUNNING")
        task.status = "RUNNING"
        task.attempts = (task.attempts or 0) + 1
        task.started_at = _now()
        db.commit()
        db.refresh(task)
        return task

    def complete_task(self, db: Session, task: MissionTask, result: dict[str, Any]) -> MissionTask:
        _validate_task_transition(task.status, "COMPLETED")
        task.status = "COMPLETED"
        task.result = result
        task.finished_at = _now()
        db.commit()
        db.refresh(task)
        return task

    def fail_task(self, db: Session, task: MissionTask, error: str) -> MissionTask:
        _validate_task_transition(task.status, "FAILED")
        task.status = "FAILED"
        task.error = (error or "")[:2000]
        task.finished_at = _now()
        retry = (task.attempts or 0) < (task.max_attempts or 1)
        if retry:
            _validate_task_transition("FAILED", "READY")
            task.status = "READY"
            task.finished_at = None
        db.commit()
        db.refresh(task)
        return task

    def cancel_mission(self, db: Session, mission: Mission, actor: str = "system") -> Mission:
        for task in db.query(MissionTask).filter(MissionTask.mission_id == mission.id, MissionTask.status.in_(["PENDING", "READY", "RUNNING", "FAILED"])).all():
            task.status = "CANCELLED"
            task.finished_at = _now()
        db.commit()
        return self.transition_mission(db, mission, MissionStatus.CANCELLED, note=f"annulée par {actor}")

    # ── checkpoints / resume ───────────────────────────────────────────────
    def checkpoint(self, db: Session, mission: Mission, state: dict[str, Any], task_id: str | None = None, engine: str | None = None) -> MissionCheckpoint:
        entry = MissionCheckpoint(mission_id=mission.id, task_id=task_id, engine=engine or mission.engine, state=state)
        db.add(entry)
        db.commit()
        db.refresh(entry)
        return entry

    def latest_checkpoint(self, db: Session, mission_id: str) -> MissionCheckpoint | None:
        return db.query(MissionCheckpoint).filter(MissionCheckpoint.mission_id == mission_id).order_by(MissionCheckpoint.created_at.desc()).first()

    def resume_state(self, db: Session, mission_id: str) -> dict[str, Any]:
        """State needed to resume without repeating finished tasks."""
        mission = self.get_mission(db, mission_id)
        tasks = db.query(MissionTask).filter(MissionTask.mission_id == mission_id).all()
        checkpoint = self.latest_checkpoint(db, mission_id)
        return {
            "mission_id": mission.id,
            "mission_status": mission.status,
            "completed": [t.id for t in tasks if t.status == "COMPLETED"],
            "pending": [t.id for t in tasks if t.status == "PENDING"],
            "running": [t.id for t in tasks if t.status == "RUNNING"],
            "failed": [t.id for t in tasks if t.status == "FAILED"],
            "last_checkpoint": {"id": checkpoint.id, "at": checkpoint.created_at.isoformat(), "state": checkpoint.state} if checkpoint else None,
            "note": "Les tâches RUNNING au moment d'un arrêt doivent être vérifiées avant reprise (idempotence).",
        }

    def mission_summary(self, db: Session, mission_id: str) -> dict[str, Any]:
        mission = self.get_mission(db, mission_id)
        tasks = db.query(MissionTask).filter(MissionTask.mission_id == mission_id).all()
        counts: dict[str, int] = {}
        for task in tasks:
            counts[task.status] = counts.get(task.status, 0) + 1
        return {
            "mission_id": mission.id,
            "objective": mission.objective,
            "status": mission.status,
            "engine": mission.engine,
            "risk_level": mission.risk_level,
            "tasks_total": len(tasks),
            "tasks_by_status": counts,
            "started_at": mission.started_at,
            "finished_at": mission.finished_at,
        }


task_manager = TaskManager()
