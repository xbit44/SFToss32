"""Make a local, reproducible Win32 candidate. No installation or publishing."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import urllib.request

from check import inspect, require

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def prepare(cache, fetch, tools):
    lock = json.loads((HERE / "llvm.lock.json").read_text())
    for name, spec in lock.items():
        package = cache / name
        if fetch and not package.exists():
            with urllib.request.urlopen(spec["url"], timeout=90) as response:
                data = response.read()
            require(digest(data) == spec["sha256"], "download hash mismatch: " + name)
            cache.mkdir(parents=True, exist_ok=True)
            with package.open("xb") as target:
                target.write(data)
        require(package.is_file(), "missing " + str(package) + " (see --fetch)")
        require(digest(package.read_bytes()) == spec["sha256"], "package hash mismatch: " + name)
    for name in lock:
        subprocess.run(["/usr/bin/dpkg-deb", "-x", cache / name, tools], check=True)
    lib = tools / "usr/lib"
    return {
        "PATH": str(lib / "llvm-17/bin") + ":/usr/bin:/bin",
        "LD_LIBRARY_PATH": f"{lib}/x86_64-linux-gnu:{lib}/llvm-17/lib",
        "LANG": "C", "LC_ALL": "C", "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1",
        "SF_FROZEN_RESOURCES": "1",
    }


def snapshot(policy, dest):
    # Copy only the declared inputs. Never reuse a worktree EXE, object or PDB.
    for name in policy["inputs"] + ["xp"]:
        src = SOURCE / name
        if src.is_dir():
            shutil.copytree(src, dest / name, ignore=shutil.ignore_patterns(
                "__pycache__", "*.pyc", "out", "*.obj", "*.exe", "*.EXE", "*.pdb"))
        else:
            (dest / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest / name)
    hashes = {str(p.relative_to(dest)): digest(p.read_bytes())
              for p in sorted(dest.rglob("*")) if p.is_file()}
    for name, expected in policy.get("resources", {}).items():
        require(hashes.get(name) == expected, "review changed icon resource: " + name)
    return hashes


def build(root, policy, env, test):
    env = dict(env, HOME=str(root), TMPDIR=str(root))
    subprocess.run(policy["build"].split(), cwd=root, env=env, check=True)
    exe = root / policy["exe"]
    binary = exe.read_bytes()
    count = inspect(exe, policy, env)
    if test:
        subprocess.run(["python3", "xp/test_checks.py", policy["exe"]],
                       cwd=root, env=env, check=True)
        subprocess.run(policy["tests"].split(), cwd=root, env=env, check=True)
        require(exe.read_bytes() == binary, "tests changed the executable")
    print(f"{policy['name']} {count} instructions, SHA-256 {digest(binary)}", flush=True)
    return binary, count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path, help="directory of locked LLVM .deb files")
    parser.add_argument("--fetch", action="store_true", help="download missing locked packages")
    parser.add_argument("--expect", help="also require this previously recorded EXE SHA-256")
    args = parser.parse_args()
    policy = json.loads((HERE / "target.json").read_text())
    with tempfile.TemporaryDirectory(prefix="sf-xp-") as tmp:
        work = Path(tmp)
        env = prepare(args.cache.resolve(), args.fetch, work / "tools")
        first, second = work / "a", work / "independent-rebuild"
        hashes = snapshot(policy, first)
        require(snapshot(policy, second) == hashes, "source changed between copies")
        binary, count = build(first, policy, env, True)
        other, _ = build(second, policy, env, False)
        require(binary == other, "clean builds differ")
        sha = digest(binary)
        if args.expect:
            require(sha == args.expect.lower(), "different from requested EXE SHA-256")

    # Unique output directories leave earlier candidates and released EXEs intact.
    parent = HERE / "out"
    parent.mkdir(exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix=sha[:12] + "-", dir=parent))
    exe = output / Path(policy["exe"]).name
    exe.write_bytes(binary)
    require(exe.read_bytes() == binary, "output copy differs")
    report = dict(product=policy["name"], exe=exe.name, sha256=sha, bytes=len(binary),
                  clean_builds=2, instructions=count, host_tests=policy["tests"],
                  inputs=hashes, windows_xp_sp2_32bit="PENDING")
    (output / "build.json").write_text(json.dumps(report, indent=2) + "\n")
    print("PASS: identical clean builds, host tests and static XP checks.")
    print("Windows XP SP2 32-bit field test PENDING for", exe)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"STOP: {error}")
