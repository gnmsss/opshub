import argparse
import datetime as dt
import gzip
import hashlib
import io
import json
import re
import shutil
import subprocess
import tarfile
from pathlib import Path, PurePosixPath


ARCHES = ("amd64", "arm64")
RELEASE_BASE = "https://github.com/gnmsss/opshub/releases/download"
NOTICES = "third_party/notices"
INVENTORY = f"{NOTICES}/manifest.json"
SOURCE_PATHS = ("LICENSE", "NOTICE", "deploy/install-server.sh", "deploy/install.sh", NOTICES)


def git(*args):
    return subprocess.check_output(["git", *args])


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def checksum_line(name, data):
    return f"{sha256(data)}  {name}\n".encode("ascii")


def source_files(revision):
    sources = {}
    for record in git("ls-tree", "-rz", revision, "--", *SOURCE_PATHS).split(b"\0"):
        if not record:
            continue
        spec, name = record.decode("ascii").split("\t", 1)
        mode, kind, object_id = spec.split()
        if kind != "blob" or mode not in ("100644", "100755"):
            raise ValueError(f"expected a regular Git file at {name}")
        sources[name] = (git("cat-file", "blob", object_id), int(mode, 8) & 0o777)

    for name in (*SOURCE_PATHS[:-1], INVENTORY):
        if name not in sources:
            raise ValueError(f"missing release file {name}")
    inventory = json.loads(sources[INVENTORY][0])
    notices = {name for name in sources if name.startswith(f"{NOTICES}/") and name != INVENTORY}
    if inventory["schema"] != 1 or not notices:
        raise ValueError("expected a nonempty third-party notice inventory")
    for entry in inventory["entries"]:
        name = f"{NOTICES}/{entry['path']}"
        if name not in notices:
            raise ValueError(f"untracked or duplicate notice inventory entry {name}")
        notices.remove(name)
        content, _ = sources[name]
        if len(content) != entry["size"] or sha256(content) != entry["sha256"]:
            raise ValueError(f"notice inventory does not match Git bytes for {name}")
    if notices:
        raise ValueError(f"missing inventory entries for {', '.join(sorted(notices))}")

    # Older upgrades recognize an embedded release manifest by basename.
    destinations = {
        "deploy/install-server.sh": "install-server.sh",
        "deploy/install.sh": "install.sh",
        INVENTORY: f"{NOTICES}/inventory.json",
    }
    return {destinations.get(name, name): file for name, file in sources.items()}


def write_archive(path, root_name, files):
    dirs = {str(parent) for name in files for parent in (PurePosixPath(root_name) / name).parents}
    dirs.discard(".")
    with path.open("wb") as output, gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for directory in sorted(dirs):
                entry = tarfile.TarInfo(directory)
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
                archive.addfile(entry)
            for name, (data, mode) in sorted(files.items()):
                entry = tarfile.TarInfo(f"{root_name}/{name}")
                entry.mode = mode
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))


def package_arch(arch, version, output, binaries, source, agents):
    files = {**source, **agents, "opshub-server": ((binaries / f"server-{arch}").read_bytes(), 0o755)}
    for name in ("opshub-server", *agents):
        data, _ = files[name]
        files[f"{name}.sha256"] = (checksum_line(PurePosixPath(name).name, data), 0o644)
    files["SHA256SUMS"] = (b"".join(checksum_line(name, data) for name, (data, _) in sorted(files.items())), 0o644)

    root_name = f"opshub-offline-{version}-linux-{arch}"
    name = f"{root_name}.tar.gz"
    path = output / name
    write_archive(path, root_name, files)
    content = path.read_bytes()
    digest = sha256(content)
    (output / f"{name}.sha256").write_bytes(f"{digest}  {name}\n".encode("ascii"))
    print(f"{digest}  {len(content)}  {name}")
    return {"os": "linux", "arch": arch, "url": f"{RELEASE_BASE}/{version}/{name}", "sha256": digest, "size": len(content)}


def main():
    parser = argparse.ArgumentParser(description="Package a frozen OpsHub CE source and its Linux release binaries")
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True, help="Git abbreviation passed to the release binaries")
    parser.add_argument("--metadata", required=True, type=Path)
    parser.add_argument("--binaries", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--arches", nargs="+", choices=ARCHES, default=ARCHES)
    args = parser.parse_args()

    revision = git("rev-parse", "HEAD").decode().strip()
    if args.commit != git("rev-parse", "--short=9", revision).decode().strip():
        parser.error("binary commit must be the release checkout's Git abbreviation")
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.version):
        parser.error("version must be a stable vX.Y.Z tag")
    if len(set(args.arches)) != len(args.arches):
        parser.error("architectures must be unique")
    metadata = json.loads(args.metadata.read_bytes())
    if metadata["version"] != args.version:
        parser.error("version must match the release metadata")
    source = source_files(revision)
    agents = {
        f"agents/opshub-agent-linux-{arch}": ((args.binaries / f"agent-{arch}").read_bytes(), 0o755)
        for arch in ARCHES
    }
    timestamp = int(git("show", "-s", "--format=%ct", revision))
    frozen_at = dt.datetime.fromtimestamp(timestamp, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest = {
        "schema_version": 1,
        "version": args.version,
        "edition": "ce",
        "commit": args.commit,
        "min_from_version": metadata["min_from_version"],
        "requires_db_migration": metadata["requires_db_migration"],
        "schema_version_target": metadata["schema_version_target"],
        "changelog_zh": metadata["changelog_zh"],
        "changelog_en": metadata["changelog_en"],
        "published_at": frozen_at,
    }

    args.output.mkdir(parents=True)
    try:
        manifest["artifacts"] = {
            f"linux/{arch}": package_arch(arch, args.version, args.output, args.binaries, source, agents)
            for arch in sorted(args.arches)
        }
        (args.output / "manifest.json").write_bytes((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode())
    except BaseException:
        shutil.rmtree(args.output)
        raise


if __name__ == "__main__":
    main()
