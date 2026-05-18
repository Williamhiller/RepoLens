"""Scheduled repository refresh helpers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import Event, Lock, Thread
from typing import Callable
import time

from repolens.admin import AdminService


@dataclass
class RefreshResult:
    """A single refresh execution result."""

    repo: str
    branch: str
    ok: bool
    detail: str
    ts: datetime


class RepoRefreshScheduler:
    """Background auto-pull loop driven by repo config."""

    def __init__(
        self,
        admin: AdminService,
        *,
        on_refresh: Callable[[], None] | None = None,
        poll_interval_seconds: float = 15.0,
    ) -> None:
        self.admin = admin
        self.on_refresh = on_refresh
        self.poll_interval_seconds = max(1.0, float(poll_interval_seconds))
        self._stop_event = Event()
        self._lock = Lock()
        self._thread: Thread | None = None
        self._next_run: dict[str, datetime] = {}

    def start(self) -> None:
        """Start the scheduler thread once."""
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = Thread(target=self._run_loop, name="repolens-repo-refresh", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        """Stop the scheduler thread."""
        self._stop_event.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=3)

    def reset(self) -> None:
        """Reload config and clear scheduled deadlines."""
        with self._lock:
            self.admin.reload()
            self._next_run.clear()

    def run_due_once(self, *, now: datetime | None = None) -> list[RefreshResult]:
        """Execute any repo refreshes due at the given time."""
        current = now or datetime.now(timezone.utc)
        results: list[RefreshResult] = []
        for repo in self.admin.config.repos.values():
            if not repo.auto_pull_enabled:
                self._next_run.pop(repo.name, None)
                continue
            next_run = self._next_run.get(repo.name)
            if next_run is None:
                self._next_run[repo.name] = current + timedelta(minutes=repo.auto_pull_interval_minutes)
                continue
            if current < next_run:
                continue
            branch = repo.default_branch
            if not self.admin.should_auto_pull(repo.name, branch):
                self._next_run[repo.name] = current + timedelta(minutes=repo.auto_pull_interval_minutes)
                continue
            try:
                payload = self.admin.pull_repo(repo.name)
                self.admin.record_admin_event(
                    "admin_auto_pull",
                    repo=repo.name,
                    branch=payload["branch"],
                    commit=payload["commit"],
                )
                results.append(
                    RefreshResult(
                        repo=repo.name,
                        branch=payload["branch"],
                        ok=True,
                        detail=str(payload["commit"] or ""),
                        ts=current,
                    )
                )
                if self.on_refresh is not None:
                    self.on_refresh()
            except Exception as exc:
                self.admin.record_admin_event(
                    "admin_auto_pull_failed",
                    repo=repo.name,
                    branch=branch,
                    reason=str(exc),
                )
                results.append(
                    RefreshResult(
                        repo=repo.name,
                        branch=branch,
                        ok=False,
                        detail=str(exc),
                        ts=current,
                    )
                )
            finally:
                self._next_run[repo.name] = current + timedelta(minutes=repo.auto_pull_interval_minutes)
        return results

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.run_due_once()
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval_seconds)
