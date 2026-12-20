"""Keep Microsoft's Copilot schemas that the package ships: check them, or download them again.

    python scripts/copilot_schemas.py            # check the files shipped match the index
    python scripts/copilot_schemas.py --read     # download every schema again, then index them

``copilot validate`` checks a Microsoft 365 app package against the schema of the version
each file declares: the app manifest (1.19 to 1.31), the declarative agent (1.6 to 1.9) and
the API plugin (2.1 to 2.4). Microsoft publishes them at developer.microsoft.com, with no
licence statement in the files. ``--read`` is the one step that needs the network: it writes
each file as it was downloaded, and the index records where from, on which day, and its
SHA-256, so a check without the network can say the files are what was read.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from libre_devops_helpers.core.http import ApiClient  # noqa: E402
from libre_devops_helpers.microsoft.copilot import schemas  # noqa: E402

HOST = "https://developer.microsoft.com"
# Each kind of file: where Microsoft keeps its schemas, and the versions shipped.
URLS = {
    schemas.DECLARATIVE_AGENT: "/json-schemas/copilot/declarative-agent/v{version}/schema.json",
    schemas.API_PLUGIN: "/json-schemas/copilot/plugin/v{version}/schema.json",
    schemas.APP_MANIFEST: "/json-schemas/teams/v{version}/MicrosoftTeams.schema.json",
}
VERSIONS = {
    schemas.DECLARATIVE_AGENT: ("1.6", "1.7", "1.8", "1.9"),
    schemas.API_PLUGIN: ("2.1", "2.2", "2.3", "2.4"),
    schemas.APP_MANIFEST: tuple(f"1.{minor}" for minor in range(19, 32)),
}
COMMENT = (
    "Microsoft's schemas for Microsoft 365 Copilot app packages, as downloaded from "
    "developer.microsoft.com on the day each entry gives, with no licence statement in the "
    "files. They declare draft 4 and use later keywords, so they are read as draft 7. Made "
    "by scripts/copilot_schemas.py --read; just copilot-schemas checks the files match."
)


def wanted() -> Iterator[tuple[str, str, str]]:
    """Every schema shipped: its kind, version and URL."""
    for kind, versions in VERSIONS.items():
        for version in versions:
            yield kind, version, HOST + URLS[kind].format(version=version)


def read(api: ApiClient, today: date) -> dict[str, Any]:
    """Download every schema into the package's folder, and the index that records them."""
    entries = []
    for kind, version, url in wanted():
        text = api.get_text(url)
        if text.lstrip("\ufeff").lstrip().startswith("<"):
            raise SystemExit(f"{url}: Microsoft sent a web page, not a schema")
        json.loads(text.lstrip("\ufeff"))  # it must be JSON
        name = schemas.file_name(kind, version)
        (schemas.FOLDER / name).write_bytes(text.encode("utf-8"))
        entries.append(_entry(kind, version, url, name, today))
    return {"$comment": COMMENT, "schemas": entries}


def _entry(kind: str, version: str, url: str, name: str, today: date) -> dict[str, str]:
    digest = hashlib.sha256((schemas.FOLDER / name).read_bytes()).hexdigest()
    return {
        "kind": kind,
        "version": version,
        "file": name,
        "url": url,
        "read": today.isoformat(),
        "sha256": digest,
    }


def problems(index: dict[str, Any]) -> list[str]:
    """What is wrong with the files shipped, by the index: a file missing or changed, a
    schema the script ships that the index does not list, or a file it does not know."""
    found: list[str] = []
    listed = {(entry["kind"], entry["version"]): entry for entry in index["schemas"]}
    for kind, version, url in wanted():
        entry = listed.get((kind, version))
        if entry is None or entry["url"] != url:
            found.append(f"{kind} {version} is not indexed from {url}: run --read")
            continue
        path = schemas.FOLDER / entry["file"]
        if not path.is_file():
            found.append(f"{entry['file']} is missing")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            found.append(f"{entry['file']} is not what was downloaded on {entry['read']}")
    known = {entry["file"] for entry in index["schemas"]} | {schemas.INDEX}
    found += [
        f"{path.name} is not indexed" for path in schemas.FOLDER.iterdir() if path.name not in known
    ]
    return found


def main() -> int:
    """Download the schemas again with --read, or check the ones shipped."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--read", action="store_true", help="download every schema again")
    args = parser.parse_args()
    if args.read:
        with ApiClient(HOST, None, name="Microsoft schemas") as api:
            index = read(api, datetime.now(UTC).date())
        text = json.dumps(index, indent=2, ensure_ascii=False) + "\n"
        (schemas.FOLDER / schemas.INDEX).write_text(text, "utf-8")
        print(f"read {len(index['schemas'])} schemas into {schemas.FOLDER.name}/")
    index = json.loads((schemas.FOLDER / schemas.INDEX).read_text("utf-8"))
    found = problems(index)
    for problem in found:
        print(problem, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
