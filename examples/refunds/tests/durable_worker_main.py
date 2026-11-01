"""A worker process for the kill tests: python durable_worker_main.py <config.json>

It serves EffectProbe with a Receiver target. With `kill` set, the receiver
stops at that point (before its outbound write, or after committing it) and
writes a marker file, so the test can SIGKILL this process there.
"""

import asyncio
import json
import sys
import threading
from pathlib import Path

from temporalio.client import Client

from durable_support import Receiver, running
from eitl.durable import DATA_CONVERTER, IDENTITY
from eitl.durable.activities import Activities


async def main(config: dict) -> None:
    receiver = Receiver(config["receiver"], receipts=config["receipts"])
    if config["kill"] == "mid":
        receiver.paused = 1  # never released: the process dies here
    elif config["kill"] == "after_commit":
        receiver.hang_after_commit = True

    def mark():
        receiver.reached.wait()
        Path(config["marker"]).write_text("reached")
    threading.Thread(target=mark, daemon=True).start()

    client = await Client.connect(config["address"], data_converter=DATA_CONVERTER, identity=IDENTITY)
    activities = Activities(config["register"], lambda: None, targets=[receiver])
    async with running(client, activities, queue=config["queue"], register_path=config["register"],
                       sweep_every=1.0):
        Path(config["ready"]).write_text("ready")
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main(json.loads(Path(sys.argv[1]).read_text())))
