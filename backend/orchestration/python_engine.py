"""Python Custom Engine: deterministic, dependency-aware mission execution.

Runs one task at a time through the existing agent orchestrator (so every task
keeps its Task/AgentRun trace and audit entry), honours the mission stop flag
between tasks and recovers from an interrupted run without blindly repeating it.
"""

from __future__ import annotations

import threading
from typing import Any

from sqlalchemy.orm import Session

from backend.contracts import MissionStatus
from backend.core.errors import Conflict
from backend.database.models import Mission, MissionTask
from backend.orchestration.task_manager import task_manager


def run_single_task(db: Session, task: MissionTask, actor: str) -> dict[str, Any]:
    """Gate + execute one task (used by the LangGraph nodes)."""
    from backend.orchestration.execution_engine import secure_execution_engine

    decision = secure_execution_engine.authorize_task(db, task, actor)
    if not decision["allowed"]:
        return {
            "task_id": task.id,
            "agent": task.agent_id,
            "status": "waiting_approval" if decision.get("waiting_approval") else "denied",
            "error": decision["reason"][:300],
            "waiting_approval": bool(decision.get("waiting_approval")),
        }
    return secure_execution_engine.execute_authorized_task(db, task, actor)


class PythonEngine:
    name = "python"

    def execute_mission(
        self,
        db: Session,
        mission_id: str,
        actor: str = "system",
        stop_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        mission = task_manager.get_mission(db, mission_id)
        if mission.status == MissionStatus.WAITING_APPROVAL.value:
            raise Conflict("Mission is waiting for human approval", {"mission_id": mission_id})
        if mission.status not in {MissionStatus.READY.value, MissionStatus.PAUSED.value, MissionStatus.RUNNING.value}:
            raise Conflict("Mission is not runnable in its current state", {"status": mission.status})
        if mission.status in {MissionStatus.READY.value, MissionStatus.PAUSED.value}:
            task_manager.transition_mission(db, mission, MissionStatus.RUNNING)

        # Crash recovery: a task left RUNNING by a restart is re-queued with an
        # explicit idempotence warning instead of being repeated blindly.
        stuck = db.query(MissionTask).filter(MissionTask.mission_id == mission_id, MissionTask.status == "RUNNING").all()
        for task in stuck:
            task.status = "READY"
            task.error = "Interrompu par un arrêt du backend : vérifier l'idempotence avant reprise"
        if stuck:
            db.commit()
            task_manager.checkpoint(db, mission, {"requeued": [t.id for t in stuck], "reason": "crash recovery"})

        from backend.orchestration.execution_engine import secure_execution_engine

        executed: list[dict[str, Any]] = []
        while True:
            db.refresh(mission)
            if mission.status == MissionStatus.CANCELLED.value:
                return {"mission_id": mission.id, "status": "cancelled", "executed": executed}
            if mission.status == MissionStatus.PAUSED.value:
                return {"mission_id": mission.id, "status": "paused", "executed": executed}
            if stop_event is not None and stop_event.is_set():
                task_manager.transition_mission(db, mission, MissionStatus.PAUSED, note="arrêt demandé par l'utilisateur")
                return {"mission_id": mission.id, "status": "paused", "executed": executed}

            ready = task_manager.ready_tasks(db, mission_id)
            if not ready:
                break
            candidate = ready[0]

            # Mandatory gate: policy -> scope -> permission -> approval (before
            # consuming an attempt).
            decision = secure_execution_engine.authorize_task(db, candidate, actor)
            if not decision["allowed"]:
                if decision.get("waiting_approval"):
                    executed.append({"task_id": candidate.id, "agent": candidate.agent_id, "status": "waiting_approval", "error": decision["reason"]})
                    task_manager.transition_mission(db, mission, MissionStatus.PAUSED, note=decision["reason"])
                    break
                task = task_manager.start_task(db, candidate)
                task_manager.fail_task(db, task, decision["reason"])
                executed.append({"task_id": task.id, "agent": task.agent_id, "status": "denied", "error": decision["reason"]})
                continue

            task = task_manager.start_task(db, candidate)
            executed.append(secure_execution_engine.execute_authorized_task(db, task, actor))
            task_manager.checkpoint(db, mission, {"last_task": executed[-1]}, task_id=task.id)

        db.refresh(mission)
        if mission.status == MissionStatus.PAUSED.value:
            return {"mission_id": mission.id, "status": "paused", "executed": executed}

        tasks = db.query(MissionTask).filter(MissionTask.mission_id == mission_id).all()
        failed = [t for t in tasks if t.status == "FAILED"]
        unfinished = [t for t in tasks if t.status in {"PENDING", "READY", "RUNNING"}]
        for task in unfinished:
            task.status = "SKIPPED"
            task.error = "Dépendance échouée ou mission interrompue"
        if unfinished:
            db.commit()

        db.refresh(mission)
        if mission.status == MissionStatus.CANCELLED.value:
            return {"mission_id": mission.id, "status": "cancelled", "executed": executed}

        not_completed = [t for t in tasks if t.status != "COMPLETED"]
        if not_completed:
            task_manager.transition_mission(
                db,
                mission,
                MissionStatus.FAILED,
                note=f"{len(not_completed)} tâche(s) non terminée(s) (échec ou dépendance échouée)",
            )
            final_status = "failed"
        else:
            task_manager.transition_mission(db, mission, MissionStatus.VALIDATING)
            task_manager.transition_mission(db, mission, MissionStatus.COMPLETED, note="toutes les tâches sont terminées")
            final_status = "completed"
        return {"mission_id": mission.id, "status": final_status, "executed": executed}
