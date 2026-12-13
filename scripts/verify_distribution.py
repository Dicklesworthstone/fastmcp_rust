"""Verify the published v0.15.0 inputs for clean-install tests under DSR.

Run scripts/verify_batch.sh --distribution-v015. Never execute a download or
extract by archive path. Only the final inputs.json authorizes byte selection.
It does not authenticate a builder or grant permission to publish.
"""

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import tomllib
import urllib.request
import zipfile


VERSION = "0.15.0"
TAG = "8152c010acd28bafc9480eac1b985ecc011e8ab8"
PROJECT = "Dicklesworthstone/fastmcp_rust"
RELEASE = f"https://github.com/{PROJECT}/releases/download/v{VERSION}/"
MIB = 1024 * 1024

# Independent pins. In particular a replacement file and replacement checksum
# supplied by the same endpoint cannot redefine the expected bytes.
# target -> asset ID, sidecar ID, SHA-256, historical AppleDouble sibling
BINARIES = {
    "darwin-aarch64": (858321237, 858321241, "4b4d5e823ba6afa261f15da2cdd5e78b69aec33e4e11d054b7e384c8430f47f7", True),
    "darwin-x86_64": (858321238, 858321239, "eea4a7a620b2363e7da6a9eb28e92486e685690a2878a4c88b92f4946ae63b4a", True),
    "linux-aarch64": (858321236, 858321278, "d84989aff6b23109029a16ecfce3f101dbe3ecadce6a99fa4fccf3040fe984c4", True),
    "linux-x86_64": (858321277, 858321299, "d65bec3a85c8cbf23d6d2fb50f7e52aabaeb160bf7e9975a35e161c30f1ca4dc", False),
    "windows-x86_64": (858321311, 858321320, "f4f98a00b3f27a66bba7ee6f89fed8256cd668618ff6e38c1b6738dd6a3c84dc", False),
}
# package -> crates.io version ID, SHA-256
PACKAGES = {
    "fastmcp-core": (4137459, "e209d58da9eca22e22a22879273e81f36e2b3b3deb825e097a36ac3d05e062ce"),
    "fastmcp-protocol": (4137471, "28930e376632c157e4b43b9edc06d599e15139ae5a0312b6e4f8aeebfa544430"),
    "fastmcp-derive": (4137510, "53a48a2a5aa78ddd2b24a2dbaca7b73a112073bca7d662c86a71371db93e7091"),
    "fastmcp-console": (4137479, "dc843d80e8ce0d5c043865f97b588f8d4c58522c47e8716d45bf9e43ee3beccf"),
    "fastmcp-transport": (4137554, "b87149e6e51a7e9dad5926cf22a0a9e942ccfcfad628be723473abe828177048"),
    "fastmcp-server": (4137579, "8126b5251e2db3a7131820d0457d2647cd3868d149902d200df7a0c3b5841e11"),
    "fastmcp-client": (4137558, "5a3067a7f270493fedc68e0f9bfc0781997f2f12eb613ad1e4a5975e92caaf19"),
    "fastmcp-rust": (4137636, "a23ad453c71c68d0ec9fb19e0a8e10f95fab77a4b8e5de6632b3b99c85865213"),
    "fastmcp-cli": (4137643, "3925f44a0d83fdbfd2c68676eb03c798cd1d02abc199f07f621f804a34f8029c"),
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fetch(url, limit):
    request = urllib.request.Request(url, headers={
        "User-Agent": f"fastmcp_rust-agent (+https://github.com/{PROJECT})"
    })
    with urllib.request.urlopen(request, timeout=30) as response:
        body = response.read(limit + 1)
    require(0 < len(body) <= limit, f"{url}: invalid response length")
    return body


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate provider field")
    return obj


def metadata(url):
    try:
        return json.loads(fetch(url, 2 * MIB), object_pairs_hook=unique)
    except ValueError as error:
        raise ValueError(f"{url}: invalid provider metadata") from error


def check_digest(name, data, expected):
    actual = sha(data)
    require(actual == expected, f"{name}: SHA-256 expected {expected}, received {actual}")
    return actual


def check_members(names, expected):
    require(len(names) == len(set(names)), "duplicate archive member")
    require(set(names) == expected, f"unexpected archive membership: {sorted(set(names) ^ expected)[:8]}")


def check_program(target, data):
    system, cpu = target.split("-")
    if system == "linux":
        machine = 183 if cpu == "aarch64" else 62
        valid = (data.startswith(b"\x7fELF\x02\x01\x01") and len(data) >= 64
                 and int.from_bytes(data[16:18], "little") in (2, 3)
                 and int.from_bytes(data[18:20], "little") == machine)
    elif system == "darwin":
        machine = 0x100000c if cpu == "aarch64" else 0x1000007
        valid = (data.startswith(b"\xcf\xfa\xed\xfe") and len(data) >= 32
                 and int.from_bytes(data[4:8], "little") == machine
                 and int.from_bytes(data[12:16], "little") == 2)
    else:
        offset = int.from_bytes(data[60:64], "little")
        valid = (data.startswith(b"MZ") and 64 <= offset <= len(data) - 26
                 and data[offset:offset+6] == b"PE\0\0\x64\x86" and data[offset+24:offset+26] == b"\x0b\x02")
    require(target in BINARIES and valid, f"{target}: executable format or architecture mismatch")


def archive_member(target, data, *, historical=False):
    """Check the entire directory before opening even the selected member."""
    if target == "windows-x86_64":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
            check_members(names, {"fastmcp.exe"})
            item = archive.getinfo("fastmcp.exe")
            require(item.create_system == 3 and stat.S_ISREG(item.external_attr >> 16)
                    and 0 < item.file_size <= 64 * MIB, "invalid ZIP program member")
            program = archive.read(item)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as archive:
            names = archive.getnames()
            expected = {"fastmcp"}
            if historical and BINARIES[target][3]:
                expected.add("._fastmcp")
            check_members(names, expected)
            for item in archive.getmembers():
                require(item.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                        and 0 < item.size <= 64 * MIB, "invalid tar program member")
            item = archive.getmember("fastmcp")
            require(item.mode & 0o7777 == 0o755, "invalid executable permissions")
            program = archive.extractfile(item).read()
    check_program(target, program)
    return program, names


def archive_name(target):
    return "fastmcp-" + target + (".zip" if target.startswith("windows-") else ".tar.xz")


def verify_binaries():
    release = metadata(f"https://api.github.com/repos/{PROJECT}/releases/tags/v{VERSION}")
    require(release["id"] == 476093956 and release["tag_name"] == "v" + VERSION, "wrong release")
    assets = release["assets"]
    check_members([a["name"] for a in assets], {"SHA256SUMS"} | {
        archive_name(target) + suffix for target in BINARIES for suffix in ("", ".sha256")
    })
    by_name = {a["name"]: a for a in assets}

    def read(name, asset_id, limit):
        asset = by_name[name]
        url = RELEASE + name
        require(asset["id"] == asset_id and asset["browser_download_url"] == url,
                f"{name}: wrong release asset identity")
        data = fetch(url, limit)
        require(len(data) == asset["size"] and asset["digest"] == "sha256:" + sha(data),
                f"{name}: provider checksum or length mismatch")
        return data

    sums = read("SHA256SUMS", 858321323, 4096)
    rows = {}
    programs = {}
    for target, (asset_id, sidecar_id, expected, _) in BINARIES.items():
        name = archive_name(target)
        line = f"{expected}  {name}\n".encode()
        require(read(name + ".sha256", sidecar_id, 256) == line, f"{name}: wrong sidecar")
        rows[name] = line
        data = read(name, asset_id, 16 * MIB)
        actual = check_digest(name, data, expected)
        program, names = archive_member(target, data, historical=True)
        programs[target] = (program, {
            "url": RELEASE + name, "asset_id": asset_id, "sidecar_id": sidecar_id,
            "expected_sha256": expected, "sha256": actual, "members": names,
            "program_sha256": sha(program), "program_bytes": len(program),
        })
    require(sums == b"".join(rows[name] for name in sorted(rows)), "wrong aggregate checksum set")
    return programs


def tag_files():
    tag = subprocess.check_output(["git", "rev-parse", f"refs/tags/v{VERSION}^{{commit}}"], timeout=15)
    require(tag.decode().strip() == TAG, "the release tag does not match the pinned commit")
    tree = subprocess.check_output(["git", "--no-replace-objects", "ls-tree", "-rz", TAG,
                                    "--", "crates", "README.md", "LICENSE"], timeout=30)
    files = {}
    for entry in tree.rstrip(b"\0").split(b"\0"):
        header, path = entry.split(b"\t", 1)
        files[path.decode()] = header.split()[2].decode()
    return files


def compare_tag_contents(archive, prefix, files):
    # Ask for exactly the files expected from this crate, including inherited
    # license and readme bytes. Never check out or execute tagged code.
    requests = "".join(oid + "\n" for oid in files.values()).encode()
    blobs = io.BytesIO(subprocess.check_output(
        ["git", "--no-replace-objects", "cat-file", "--batch"], input=requests, timeout=60))
    for path, oid in files.items():
        actual, kind, size = blobs.readline().split()
        require(actual.decode() == oid and kind == b"blob", f"{prefix}{path}: missing tag blob")
        require(archive.extractfile(prefix + path).read() == blobs.read(int(size))
                and blobs.read(1) == b"\n", f"{prefix}{path}: differs from tag")
    require(not blobs.read(1), f"{prefix}: extra tag contents")


def check_dependency(package, version, source, checksum):
    require(package in PACKAGES and version == VERSION, f"{package}: wrong dependency version")
    require(source == "registry+https://github.com/rust-lang/crates.io-index"
            and checksum == PACKAGES[package][1], f"{package}: wrong dependency source or checksum")


def check_generated_files(name, manifest, lock):
    package = manifest["package"]
    require(package["name"] == name and package["version"] == VERSION
            and package["license-file"] == "LICENSE", f"{name}: wrong generated manifest")
    for section in [manifest, *manifest.get("target", {}).values()]:
        for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
            for key, dep in section.get(kind, {}).items():
                require(not {"git", "path", "registry", "registry-index"}.intersection(dep),
                        f"{key}: unexpected dependency origin")
                dependency = dep.get("package", key)
                if dependency.startswith("fastmcp-"):
                    require(dependency in PACKAGES and dep["version"] == VERSION,
                            f"{dependency}: wrong manifest dependency")
    roots = []
    for item in lock["package"]:
        if "source" not in item:
            roots.append((item["name"], item["version"]))
        elif item["name"].startswith("fastmcp-"):
            check_dependency(item["name"], item["version"], item["source"], item.get("checksum"))
    require(roots == [(name, VERSION)], f"{name}: wrong package lock root")


def package_contents(name, data, tree):
    directory = {"fastmcp-rust": "fastmcp", "fastmcp-derive": "fastmcp-macros"}.get(name, name)
    root = f"crates/{directory}/"
    files = {path[len(root):]: oid for path, oid in tree.items() if path.startswith(root)}
    excluded = []
    if name == "fastmcp-rust":
        excluded = sorted(p for p in files if p == "tests/fnd_01_dependency_evidence.rs"
                          or p.startswith("tests/fnd_01_dependency_evidence.rs."))
        require(len(excluded) == 5, "unexpected facade exclusions")
    elif name == "fastmcp-server":
        excluded = ["src/docket.rs"]
    for path in excluded:
        files.pop(path)
    files["Cargo.toml.orig"] = files.pop("Cargo.toml")
    files.setdefault("README.md", tree["README.md"])
    files["LICENSE"] = tree["LICENSE"]
    prefix = f"{name}-{VERSION}/"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        check_members(archive.getnames(), {prefix + p for p in set(files) | {"Cargo.toml", "Cargo.lock"}})
        require(all(m.type in (tarfile.REGTYPE, tarfile.AREGTYPE) for m in archive),
                f"{name}: non-regular package member")
        compare_tag_contents(archive, prefix, files)
        manifest, lock = (tomllib.loads(archive.extractfile(prefix + p).read().decode())
                          for p in ("Cargo.toml", "Cargo.lock"))
        check_generated_files(name, manifest, lock)
        return {"members": sorted(archive.getnames()), "member_count": len(archive.getmembers()),
                "excluded": excluded,
                "source_count": sum(p.startswith("src/") for p in files),
                "license_blob": files["LICENSE"], "original_manifest_blob": files["Cargo.toml.orig"]}


def verify_packages():
    tree = tag_files()
    packages = {}
    for name, (version_id, expected) in PACKAGES.items():
        index = f"https://crates.io/api/v1/crates/{name}/{VERSION}"
        info = metadata(index)["version"]
        require((info["crate"], info["num"], info["id"], info["checksum"]) ==
                (name, VERSION, version_id, expected) and info["yanked"] is False,
                f"{name}: wrong or withdrawn registry version")
        url = f"https://static.crates.io/crates/{name}/{name}-{VERSION}.crate"
        data = fetch(url, 8 * MIB)
        actual = check_digest(name, data, expected)
        require(info["crate_size"] == len(data), f"{name}: wrong compressed size")
        packages[name] = (data, {
            "url": url, "registry": index, "version_id": version_id, "bytes": len(data),
            "expected_sha256": expected, "sha256": actual, **package_contents(name, data, tree),
        })
        time.sleep(1)
    return packages


def refuses(reason, operation, *args):
    try:
        operation(*args)
    except ValueError as error:
        require(reason in str(error), f"wrong rejection for {reason}: {error}")
        return
    raise ValueError(f"accepted a substitution: {reason}")


def substitution_controls(programs, packages):
    name = "fastmcp-cli"
    crate, info = packages[name]
    checksum = PACKAGES[name][1]
    refuses("SHA-256", check_digest, name, crate[:-1] + bytes([crate[-1] ^ 1]), checksum)
    refuses("SHA-256", check_digest, name, crate, PACKAGES["fastmcp-core"][1])
    refuses("membership", check_members, info["members"][1:], set(info["members"]))
    registry = "registry+https://github.com/rust-lang/crates.io-index"
    check_dependency(name, VERSION, registry, checksum)
    refuses("version", check_dependency, name, "0.14.0", registry, checksum)
    refuses("source", check_dependency, name, VERSION, "path+file:///local", checksum)
    target = "linux-x86_64"
    binary = programs[target][0]
    refuses("architecture", check_program, "linux-aarch64", binary)

    # Exercise the actual archive reader with the very same program twice.
    def fixture(member="fastmcp", duplicate=False, kind=tarfile.REGTYPE, mode=0o755):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:xz", preset=0) as archive:
            entry = tarfile.TarInfo(member)
            entry.type = kind
            entry.mode = mode
            entry.size = len(binary) if kind == tarfile.REGTYPE else 0
            for _ in range(2 if duplicate else 1):
                archive.addfile(entry, io.BytesIO(binary))
        return out.getvalue()

    require(archive_member(target, fixture())[0] == binary, "program bytes changed")
    print("PASS archive_member_exact", flush=True)
    refuses("duplicate", archive_member, target, fixture(duplicate=True))
    print("PASS archive_member_duplicate_refused", flush=True)
    refuses("membership", archive_member, target, fixture("other"))
    refuses("permissions", archive_member, target, fixture(mode=0o644))
    refuses("invalid tar", archive_member, target, fixture(kind=tarfile.SYMTYPE))
    print("PASS distribution_v015_substitution_refused", flush=True)


def write_new(path, data):
    with path.open("xb") as output:
        output.write(data)


def package_candidate(directory, target, program):
    # Repeat DSR's tar.xz and zip commands on the verified bytes, locally.
    # COPYFILE_DISABLE prevents macOS tar from adding filesystem metadata.
    directory.mkdir()
    windows = target.startswith("windows-")
    name = "fastmcp.exe" if windows else "fastmcp"
    executable = directory / name
    write_new(executable, program)
    executable.chmod(0o644 if windows else 0o755)
    relative = Path("..") / "dry-packaging" / target
    staging = directory.parent / "dry-packaging" / target
    staging.mkdir(parents=True)
    # Keep the deliberately invalid archive and its sibling away from the
    # program directory given to consumers.
    write_new(staging / "._fastmcp", b"unexpected metadata")
    candidate = staging / archive_name(target)
    for extra in (False, True):
        output = str(relative / (("extra-" if extra else "") + archive_name(target)))
        args = (["zip", "-j", "-q", "-FS", output, name] if windows else
                ["tar", "-cJf", output, "-C", ".", name])
        if extra:
            if windows:
                args.append(str(relative / "._fastmcp"))
            else:
                args.extend(["-C", str(relative), "._fastmcp"])
        subprocess.run(args, cwd=directory, check=True, timeout=90,
                       env={"PATH": os.environ["PATH"], "COPYFILE_DISABLE": "1", "LC_ALL": "C"})
        data = (directory / output).read_bytes()
        if extra:
            refuses("membership", archive_member, target, data)
        else:
            require(archive_member(target, data)[0] == program, f"{target}: repackage changed program")
            # Bind the bytes just inspected, even if the file changes before handoff.
            candidate_digest = sha(data)
    return {"path": str(executable), "candidate": str(candidate), "candidate_sha256": candidate_digest}


def main(directory):
    directory.mkdir()
    programs = verify_binaries()
    packages = verify_packages()
    require(len(programs) == 5 and len(packages) == 9
            and sum(info["source_count"] for _, info in packages.values()) == 587,
            "incomplete v0.15.0 subject inventory")
    print("PASS distribution_v015_exact_set", flush=True)
    substitution_controls(programs, packages)
    total = sum(len(data) for data, _ in packages.values())
    require(total <= 20 * MIB, "aggregate package size exceeds 20 MiB")
    for target, (program, info) in programs.items():
        if target.startswith("linux-"):
            require(len(program) <= 30 * MIB, f"{target}: CLI exceeds 30 MiB")
        info.update(package_candidate(directory / target, target, program))
    print("PASS distribution_candidate_members", flush=True)
    for name, (data, info) in packages.items():
        path = directory / f"{name}-{VERSION}.crate"
        write_new(path, data)
        info["path"] = str(path)
    inputs = {
        "version": VERSION, "tag_commit": TAG, "release_id": 476093956,
        "historical_builder_provenance": "unknown", "release_authorized": False,
        "dry_packaging": "local repackaging of published programs, no compilation",
        "installed_dsr_sha256": sha(Path(shutil.which("dsr")).read_bytes()),
        "verifier_sha256": sha(Path(__file__).read_bytes()),
        "binaries": {target: info for target, (_, info) in programs.items()},
        "packages": {name: info for name, (_, info) in packages.items()},
        "compressed_package_bytes": total, "largest_package_bytes": max(len(data) for data, _ in packages.values()),
        "size_limits_bytes": {"package": 8 * MIB, "aggregate": 20 * MIB, "linux_cli": 30 * MIB},
    }
    encoded = json.dumps(inputs, sort_keys=True, indent=2).encode()
    write_new(directory / "inputs.json", encoded)
    print("INPUTS_SHA256", sha(encoded), flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
