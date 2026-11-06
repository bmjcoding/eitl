"""Real SDK connection, supervised worker/sweep and finite readiness observations."""

import asyncio
import fcntl
import json
import os
import signal
import secrets
import time
from contextlib import contextmanager, suppress
from datetime import timedelta
from pathlib import Path

from eitl.health import HEALTH, probe

from . import Composition
from .config import load


@contextmanager
def state_lock(register):
    """Processes share; operator backup/restore excludes both, through OS flock."""
    fd = os.open(register.parent / ".eitl.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


async def connect(config):
    from temporalio.client import Client
    from temporalio.service import TLSConfig
    from eitl.durable import DATA_CONVERTER

    t = config.temporal
    return await asyncio.wait_for(
        Client.connect(
            t["address"],
            namespace="eitl",
            identity="eitl-platform",
            data_converter=DATA_CONVERTER,
            tls=TLSConfig(
                server_root_ca_cert=t["ca_file"].read_bytes(),
                domain=t["server_name"],
                client_cert=t["cert_file"].read_bytes(),
                client_private_key=t["key_file"].read_bytes(),
            ),
        ),
        15,
    )


async def run_worker(composition):
    from temporalio.api.workflowservice.v1 import DescribeNamespaceRequest, DescribeTaskQueueRequest
    from temporalio.api.taskqueue.v1 import TaskQueue
    from temporalio.api.enums.v1 import TaskQueueType
    from eitl.durable.worker import SWEEP_EVERY, reconcile, worker
    from eitl.durable.workflows import TASK_QUEUE

    config = composition.config
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    client = await connect(config)
    identity = "eitl-worker-" + secrets.token_hex(8)
    activities = composition.activities(client)
    health = {"sweep": 0.0}
    await reconcile(client, config.register, composition.plugin, recover=False)
    health["sweep"] = time.monotonic()

    async def sweep():
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), SWEEP_EVERY)
                return
            except TimeoutError:
                pass
            # Network clients already have finite whole-call bounds. A failed
            # safety sweep stops this worker, allowing its supervisor to restart.
            await reconcile(client, config.register, composition.plugin)
            health["sweep"] = time.monotonic()

    async def observe():
        unavailable_since = None
        while not stop.is_set():
            ready = False
            try:
                namespace = await client.workflow_service.describe_namespace(
                    DescribeNamespaceRequest(namespace="eitl"), timeout=timedelta(seconds=4)
                )
                if namespace.config.workflow_execution_retention_ttl.seconds != 30 * 86400:
                    raise ValueError("Temporal retention must be thirty days")
                polls = await client.workflow_service.describe_task_queue(
                    DescribeTaskQueueRequest(
                        namespace="eitl",
                        task_queue=TaskQueue(name=TASK_QUEUE),
                        task_queue_type=TaskQueueType.TASK_QUEUE_TYPE_WORKFLOW,
                    ),
                    timeout=timedelta(seconds=4),
                )
                ready = (
                    any(p.identity == identity for p in polls.pollers)
                    and time.monotonic() - health["sweep"] < 100
                )
            except Exception:
                pass
            if ready:
                unavailable_since = None
            elif unavailable_since is None:
                unavailable_since = time.monotonic()
            if unavailable_since is not None and time.monotonic() - unavailable_since > 90:
                raise RuntimeError("worker polling or safety sweep unavailable")
            temporary = HEALTH.with_suffix(".tmp")
            temporary.write_text(
                json.dumps(
                    {
                        "ready": ready,
                        "observed": time.monotonic(),
                        "pid": os.getpid(),
                        "process_start": Path("/proc/self/stat").read_text().split()[21],
                    }
                )
            )
            temporary.chmod(0o600)
            temporary.replace(HEALTH)
            try:
                await asyncio.wait_for(stop.wait(), 3)
            except TimeoutError:
                pass

    jobs = []
    try:
        async with worker(client, activities, identity=identity):
            jobs = [
                asyncio.create_task(sweep()),
                asyncio.create_task(observe()),
                asyncio.create_task(stop.wait()),
            ]
            done, _ = await asyncio.wait(jobs, return_when=asyncio.FIRST_COMPLETED)
            for job in done:
                job.result()
    finally:
        stop.set()
        for job in jobs:
            job.cancel()
        for job in jobs:
            with suppress(asyncio.CancelledError):
                await job
        HEALTH.unlink(missing_ok=True)


def main():
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("process", choices=["web", "worker", "check", "probe-web", "probe-worker"])
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.process == "worker":
        HEALTH.unlink(missing_ok=True)
    config = load(args.config)
    composition = Composition(config)
    if args.process.startswith("probe-"):
        probe(config, args.process.removeprefix("probe-"))
    elif args.process == "check":
        from contextlib import closing

        with closing(composition.register(None, None, config.web.seals)):
            pass
    else:
        composition.preflight()
        with state_lock(config.register):
            if args.process == "web":
                from eitl.web.__main__ import serve

                serve(
                    composition.web(),
                    host="0.0.0.0",
                    port=config.tls["port"],
                    certfile=str(config.tls["cert_file"]),
                    keyfile=str(config.tls["key_file"]),
                ).run()
            else:
                asyncio.run(run_worker(composition))
