"""In-memory scan job store shared by the API endpoints."""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from triagegraph.models import Report


@dataclass
class ScanJob:
    scan_id: str
    target: str
    mode: str
    status: str = "queued"
    stage: str = "queued"
    progress: float = 0.0
    error: str | None = None
    report: Report | None = None
    cancelled: bool = False
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None

    def public(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "mode": self.mode,
            "status": self.status,
            "stage": self.stage,
            "progress": round(self.progress, 3),
            "error": self.error,
            "created_at": self.created_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
        }


class JobStore:
    def __init__(self) -> None:
        self._jobs: dict[str, ScanJob] = {}
        self._lock = threading.RLock()

    def create(self, target: str, mode: str) -> ScanJob:
        with self._lock:
            scan_id = uuid.uuid4().hex[:12]
            job = ScanJob(scan_id=scan_id, target=target, mode=mode)
            self._jobs[scan_id] = job
            return job

    def add(self, job: ScanJob) -> None:
        with self._lock:
            self._jobs[job.scan_id] = job

    def get(self, scan_id: str) -> ScanJob | None:
        with self._lock:
            return self._jobs.get(scan_id)

    def update(self, scan_id: str, **fields) -> ScanJob | None:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return None
            for key, value in fields.items():
                if hasattr(job, key):
                    setattr(job, key, value)
            return job

    def cancel(self, scan_id: str) -> ScanJob | None:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return None
            if job.status in {"queued", "running"}:
                job.cancelled = True
                job.status = "cancelled"
                job.finished_at = datetime.now(UTC)
            return job

    def in_flight_target(self, target: str) -> ScanJob | None:
        normalized = target.rstrip("/").lower()
        with self._lock:
            for job in self._jobs.values():
                if (
                    job.status in {"queued", "running"}
                    and job.target.rstrip("/").lower() == normalized
                ):
                    return job
        return None

    def clear(self) -> None:
        with self._lock:
            self._jobs.clear()


class ScanCancelled(RuntimeError):
    pass
