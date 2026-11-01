"""Fetch the Temporal servers the tests use, at pinned versions, verified by sha256.

Usage: uv run python -I scripts/temporal_servers.py

- the Temporal CLI dev server (`temporal server start-dev`), v1.9.1;
- the time-skipping test server, v1.40.0 (from the Java SDK's releases).

These are the versions temporalio 1.34.0 downloads by default. Both the archive
and the extracted binary are checked against the hashes below (the CLI archive
hashes match the release's checksums.txt; the test server's match GitHub's asset
digests). Binaries go to .cache/temporal/ (ignored). Tests never download: they
pass these paths to start_local(dev_server_existing_path=...) and
start_time_skipping(test_server_existing_path=...), after checking the binary's
hash again, because the SDK doesn't authenticate an existing path.
"""

import hashlib
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

CACHE = Path(__file__).resolve().parents[1] / ".cache" / "temporal"
CLI = "https://github.com/temporalio/cli/releases/download/v1.9.1/temporal_cli_1.9.1_{p}.tar.gz"
TEST = ("https://github.com/temporalio/sdk-java/releases/download/v1.40.0/"
        "temporal-test-server_1.40.0_{p}.tar.gz")
# name -> platform -> (archive url, member, archive sha256, binary sha256)
PINS = {
    "temporal-1.9.1": {
        "darwin-arm64": (CLI.format(p="darwin_arm64"), "temporal",
                         "41e0425378fcb4fb5766340b97435e20fe47bbff2d7bf644ec2d51f7662b7c56",
                         "33c298d41f6eefebf01a28a3511f444480e939e21d3518cb0c12a4abad467c4b"),
        "darwin-x86_64": (CLI.format(p="darwin_amd64"), "temporal",
                          "48cdd6c84c56e27ae8e4d9a47052b89289a9c552dee029b49dd312c6fb72873f",
                          "d5776986d343fb789f49e4e7b6d3faca931c0877b71c6d4a7ac39dba467155cc"),
        "linux-x86_64": (CLI.format(p="linux_amd64"), "temporal",
                         "09a0326a51db84d02735e53542b9ebd8c4758daf47482a9ab0abce15844e60d5",
                         "712217694cac9f786a72d4b6c876cd15f3dcf1bf31434d9fed6af25242a327a0"),
        "linux-aarch64": (CLI.format(p="linux_arm64"), "temporal",
                          "6c57c352d52fc3df34412376fd9ba6f74b7e3ace8e426e6cba8600156d36a145",
                          "667e9403cb2faaf439ecaa7eb7190e0d08521de6c9118da7fd26ad594281271d"),
    },
    "temporal-test-server-1.40.0": {
        "darwin-arm64": (TEST.format(p="macOS_arm64"),
                         "temporal-test-server_1.40.0_macOS_arm64/temporal-test-server",
                         "483d6b6d75979b78efa6a93ee159e8eb3232e919fe7d3576fce6e90a167804ec",
                         "3a9cd757fc118c0cf134c6fa16d5cf901a02985d02782a11029f7c2833e95cb6"),
        "darwin-x86_64": (TEST.format(p="macOS_amd64"),
                          "temporal-test-server_1.40.0_macOS_amd64/temporal-test-server",
                          "bd48704369f9a0aa36f48bc904adb405fcbc6c651cddee965235cd8a23d2803a",
                          "0aa60a4278bc313167f6d2e46cb362c95df2551384d7c593887e79f4a92aa4ac"),
        "linux-x86_64": (TEST.format(p="linux_amd64"),
                         "temporal-test-server_1.40.0_linux_amd64/temporal-test-server",
                         "524465a96274831e004326f6e2f2a5f3ef9aaed72c2069cf16c1d64b8b1ec3ca",
                         "19defb9f7318c7cf249518b3642a735efb79876c2b6918afe312336476b796a5"),
        "linux-aarch64": (TEST.format(p="linux_arm64"),
                          "temporal-test-server_1.40.0_linux_arm64/temporal-test-server",
                          "1d712f6f1de8a97454185d335752d0f9ea8267797c340b55569312251f6670e9",
                          "a968eca117487a0314acfc9738892acee6064c6db2dbd9fdb9b4f8823606460c"),
    },
}
DEV_SERVER, TEST_SERVER = PINS


def _platform() -> str:
    machine = {"amd64": "x86_64", "arm64": "arm64" if sys.platform == "darwin" else "aarch64"}
    arch = machine.get(platform.machine().lower(), platform.machine().lower())
    return f"{'darwin' if sys.platform == 'darwin' else 'linux'}-{arch}"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verified(name: str) -> Path:
    """The cached binary, after checking its hash. Raises if it's missing or wrong."""
    path = CACHE / name
    pin = PINS[name].get(_platform())
    if pin is None:
        raise RuntimeError(f"no pinned {name} for {_platform()}")
    if not path.is_file():
        raise FileNotFoundError(f"{path} is missing: run `uv run python -I scripts/temporal_servers.py`")
    if _sha256(path) != pin[3]:
        raise RuntimeError(f"{path} does not match its pinned sha256; delete it and fetch again")
    return path


def fetch(name: str) -> Path:
    url, member, archive_sha, binary_sha = PINS[name][_platform()]
    CACHE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="temporal-fetch-") as scratch:
        archive = Path(scratch) / "archive.tar.gz"
        # curl uses the system's trust store; the pinned hash is what we rely on.
        subprocess.run(["curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
                        "--max-time", "300", "--output", str(archive), url], check=True)
        if _sha256(archive) != archive_sha:
            raise RuntimeError(f"{url}: archive sha256 mismatch")
        with tarfile.open(archive) as tar:
            info = tar.getmember(member)
            if not info.isfile():
                raise RuntimeError(f"{url}: {member} is not a regular file")
            extracted = Path(scratch) / "binary"
            with tar.extractfile(info) as src, extracted.open("wb") as out:
                shutil.copyfileobj(src, out)
        if _sha256(extracted) != binary_sha:
            raise RuntimeError(f"{url}: binary sha256 mismatch")
        extracted.chmod(0o755)
        shutil.move(extracted, CACHE / name)
    return verified(name)


def main() -> int:
    for name in PINS:
        try:
            print(f"{name}: verified at {verified(name)}")
        except (FileNotFoundError, RuntimeError):
            print(f"{name}: fetched and verified at {fetch(name)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
