"""LangGraph Engine: optional advanced workflow engine.

EXPERIMENTAL: LangGraph is not installed on the reference host, so this engine
has not been executed there. It is only selected when `langgraph` is importable
(see engine_selector) and it falls back with an explicit error otherwise.
The graph is a topological chain of the mission tasks: each node executes one
task with the same validated Task Manager / agent orchestrator path as the
Python engine, and a failure stops the chain (no blind repetition).
"""

from __future__ import annotations

import threading
from typing import Any, TypedDict

from sqlalchemy.orm import Session

from backend.core.errors import ToolUnavailable
from backend.database.models import MissionTask
from backend.orchestration.python_engine import run_single_task
from backend.orchestration.task_manager import task_manager


class MissionGraphState(TypedDict, total=False):
    mission_id: str
    executed: list[str]
    failed: bool


def _topological_order(tasks: list[MissionTask]) -> list[MissionTask]:
    remaining = {t.id: t for t in tasks}
    ordered: list[MissionTask] = []
    done: set[str] = set()
    while remaining:
        progressed = False
        for task_id, task in list(remaining.items()):
            if all(dep in done for dep in (task.depends_on or [])):
                ordered.append(task)
                done.add(task_id)
                remaining.pop(task_id)
                progressed = True
        if not progressed:  # dependency cycle: refuse rather than guess
            raise ToolUnavailable("Cycle de dépendances détecté dans le plan", {"remaining": sorted(remaining)})
    return ordered


class LangGraphEngine:
    name = "langgraph"

    def execute_mission(
        self,
        db: Session,
        mission_id: str,
        actor: str = "system",
        stop_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        try:
            from langgraph.graph import END, StateGraph
        except ImportError as exc:
            raise ToolUnavailable(
                "LangGraph n'est pas installé : pip install langgraph (moteur Python disponible)",
                {"engine": "langgraph"},
            ) from exc

        from backend.contracts import MissionStatus

        mission = task_manager.get_mission(db, mission_id)
        if mission.status not in {MissionStatus.READY.value, MissionStatus.PAUSED.value, MissionStatus.RUNNING.value}:
            from backend.core.errors import Conflict

            raise Conflict("Mission is not runnable in its current state", {"status": mission.status})
        if mission.status in {MissionStatus.READY.value, MissionStatus.PAUSED.value}:
            task_manager.transition_mission(db, mission, MissionStatus.RUNNING)

        tasks = db.query(MissionTask).filter(MissionTask.mission_id == mission_id).all()
        ordered = _topological_order(tasks)

        graph: StateGraph = StateGraph(MissionGraphState)

        def make_node(task: MissionTask):
            def node(state: MissionGraphState) -> MissionGraphState:
                if stop_event is not None and stop_event.is_set():
                    return {"failed": True}
                row = db.get(MissionTask, task.id)
                if row is None or row.status == "COMPLETED":
                    return {"executed": state.get("executed", [])}
                if row.status in {"PENDING", "READY"}:
                    row = task_manager.start_task(db, row)
                    outcome = run_single_task(db, row, actor)
                    executed = state.get("executed", []) + [task.id]
                    return {"executed": executed, "failed": outcome["status"] != "ok"}
                return {"failed": row.status == "FAILED"}

            return node

        for task in ordered:
            graph.add_node(task.id, make_node(task))
        graph.set_entry_point(ordered[0].id) if ordered else None
        for index, task in enumerate(ordered):
            graph.add_conditional_edges(task.id, lambda state: END if state.get("failed") else "continue", {"continue": ordered[index + 1].id if index + 1 < len(ordered) else END, END: END})
        compiled = graph.compile()
        final_state = compiled.invoke({"mission_id": mission_id, "executed": [], "failed": False})

        db.refresh(mission)
        if final_state.get("failed"):
            if stop_event is not None and stop_event.is_set():
                task_manager.transition_mission(db, mission, MissionStatus.PAUSED, note="arrêt demandé")
                return {"mission_id": mission_id, "status": "paused", "executed": final_state.get("executed", [])}
            task_manager.transition_mission(db, mission, MissionStatus.FAILED, note="échec d'une tâche du graphe")
            return {"mission_id": mission_id, "status": "failed", "executed": final_state.get("executed", [])}
        task_manager.transition_mission(db, mission, MissionStatus.VALIDATING)
        task_manager.transition_mission(db, mission, MissionStatus.COMPLETED, note="graphe LangGraph terminé")
        return {"mission_id": mission_id, "status": "completed", "executed": final_state.get("executed", [])}
