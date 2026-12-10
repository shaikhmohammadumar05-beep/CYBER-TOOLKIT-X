"""Background job runner.

Long operations (port scans, wordlist generation, subdomain discovery, web assessments)
run on a small bounded thread pool so Flask stays responsive. Each job gets a
JobContext with progress reporting and a cooperative cancellation flag. Job status is
mirrored to the `jobs` table so the UI can poll it and so it survives page reloads.
"""
import threading
import traceback
import uuid
import logging
from concurrent.futures import ThreadPoolExecutor

from core import db

log = logging.getLogger("ctx.jobs")


class JobCancelled(Exception):
    pass


class JobContext:
    def __init__(self, manager, job):
        self._m = manager
        self.job = job
        self.cancel_event = threading.Event()

    @property
    def cancelled(self):
        return self.cancel_event.is_set()

    def check(self):
        if self.cancel_event.is_set():
            raise JobCancelled()

    def progress(self, fraction, message=None):
        self.job["progress"] = round(max(0.0, min(1.0, float(fraction))), 4)
        if message is not None:
            self.job["message"] = str(message)[:500]
        self._m._persist(self.job, throttle=True)

    def set_scan(self, scan_id):
        self.job["scan_id"] = scan_id
        self._m._persist(self.job)


class JobManager:
    def __init__(self, db_path, workers=3):
        self.db_path = db_path
        self.pool = ThreadPoolExecutor(max_workers=max(1, workers), thread_name_prefix="ctx-job")
        self.jobs = {}
        self.ctx = {}
        self.lock = threading.Lock()
        self._last_persist = {}

    def _persist(self, job, throttle=False):
        import time
        now = time.monotonic()
        if throttle and now - self._last_persist.get(job["id"], 0) < 0.4:
            return
        self._last_persist[job["id"]] = now
        try:
            db.job_upsert(self.db_path, job)
        except Exception:  # never let bookkeeping kill a job
            log.exception("could not persist job state")

    def active_for(self, module, target):
        with self.lock:
            for j in self.jobs.values():
                if j["module"] == module and j["target"] == target and j["status"] in ("queued", "running"):
                    return j
        return None

    def submit(self, module, target, fn, *args, heavy=True, **kwargs):
        """Queue fn(ctx, *args, **kwargs). Returns the job dict.

        heavy=True prevents a second identical job (same module + target) while one runs.
        """
        if heavy:
            dup = self.active_for(module, target)
            if dup:
                raise ValueError(f"A {module.replace('_', ' ')} job for this target is already running "
                                 f"(job {dup['id'][:8]}). Wait for it or cancel it first.")
        job = {"id": uuid.uuid4().hex, "module": module, "target": str(target)[:500], "status": "queued",
               "progress": 0.0, "message": "Queued", "error": "", "scan_id": None, "created_at": db.now(),
               "result": None}
        ctx = JobContext(self, job)
        with self.lock:
            self.jobs[job["id"]] = job
            self.ctx[job["id"]] = ctx
        self._persist(job)
        self.pool.submit(self._run, ctx, fn, args, kwargs)
        return job

    def _run(self, ctx, fn, args, kwargs):
        job = ctx.job
        if ctx.cancelled:
            job.update(status="cancelled", message="Cancelled before start")
            self._persist(job)
            return
        job.update(status="running", message="Running")
        self._persist(job)
        try:
            result = fn(ctx, *args, **kwargs)
            job["result"] = result
            job.update(status="cancelled" if ctx.cancelled else "completed", progress=1.0,
                       message="Cancelled - partial results saved" if ctx.cancelled else "Completed")
        except JobCancelled:
            job.update(status="cancelled", message="Cancelled by user")
        except ValueError as e:
            job.update(status="failed", error=str(e), message="Failed")
        except Exception as e:  # unexpected - record without leaking a traceback to the UI
            log.error("job %s failed: %s\n%s", job["id"], e, traceback.format_exc())
            job.update(status="failed", error=f"{type(e).__name__}: {e}"[:500], message="Failed")
        self._persist(job)

    def get(self, job_id):
        j = self.jobs.get(job_id)
        if j:
            return {k: v for k, v in j.items() if k != "result"} | {"has_result": j.get("result") is not None}
        return db.job_get(self.db_path, job_id)

    def result(self, job_id):
        j = self.jobs.get(job_id)
        return j.get("result") if j else None

    def cancel(self, job_id):
        c = self.ctx.get(job_id)
        if not c or c.job["status"] not in ("queued", "running"):
            return False
        c.cancel_event.set()
        c.job["message"] = "Cancelling..."
        self._persist(c.job)
        return True

    def wait(self, job_id, timeout=30):
        """Block until a job finishes (used by tests and the CLI)."""
        import time
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            j = self.jobs.get(job_id)
            if j and j["status"] not in ("queued", "running"):
                return j
            time.sleep(0.05)
        return self.jobs.get(job_id)
