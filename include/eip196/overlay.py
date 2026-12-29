#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Prepare application-local Go and uTLS sources, keeping SDK and caches intact."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("--go", default="go")
parser.add_argument("--app", choices=["xray-core", "mihomo"], required=True)
parser.add_argument("--project", type=Path, required=True)
parser.add_argument("--out", type=Path, required=True)
args = parser.parse_args()
source = Path(__file__).resolve().parent
project = args.project.resolve()
out = args.out.resolve()
out.mkdir(parents=True, exist_ok=True)
replace = {}


def go(*options):
    return subprocess.check_output([args.go, *options], cwd=project, text=True).strip()


def overlay(name, base, files, extra=None):
    # Only stage the patched source files. Unchanged files stay in the SDK.
    target = out / name
    target.mkdir(exist_ok=True)
    for filename in files:
        shutil.copyfile(base / filename, target / filename)
        replace[str(base / filename)] = str(target / filename)
    if files:
        subprocess.run(["patch", "--batch", "--fuzz=0", "--no-backup-if-mismatch",
                        "-p1", "-d", target, "-i", source / (name + ".patch")], check=True)
    for path in (source / (extra or name)).glob("*.go"):
        replace[str(base / path.name)] = str(path)


goroot = Path(go("env", "GOROOT")).resolve()
overlay("cipher", goroot / "src/crypto/cipher", [])
overlay("go", goroot / "src/crypto/tls", ["cipher_suites.go", "conn.go"], "tls")
if args.app == "xray-core":
    modules = {"xray-utls": "github.com/refraction-networking/utls"}
    overlay("xray-tls", project / "transport/internet/tls", ["tls.go", "eip93.go"])
    overlay("xray-trojan", project / "proxy/trojan", ["client.go", "server.go"])
    overlay("xray-buf", project / "common/buf",
            ["buffer.go", "copy.go", "multi_buffer.go", "reader.go", "readv_posix.go", "readv_reader.go"])
else:
    modules = {"mihomo-utls": "github.com/metacubex/utls",
               "mihomo-tls": "github.com/metacubex/tls",
               "sing": "github.com/metacubex/sing"}

# Go forbids overlays in GOMODCACHE. Redirect only this build's module file.
modfile = out / "eip196.mod"
shutil.copyfile(project / "go.mod", modfile)
shutil.copyfile(project / "go.sum", modfile.with_suffix(".sum"))
for name, module in modules.items():
    root = Path(json.loads(go("mod", "download", "-modfile=" + str(modfile),
                              "-json", module))["Dir"])
    target = out / name
    if target.exists():
        shutil.rmtree(target)
    # Go marks cached directories read-only. Keep the private copy writable
    # for patch(1), for overlay additions and for subsequent incremental builds.
    for item in root.rglob("*"):
        path = target / item.relative_to(root)
        if item.is_dir():
            path.mkdir(parents=True, exist_ok=True)
        elif item.is_file():
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(item, path)
    subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-d", target,
                    "-i", source / (name + ".patch")], check=True)
    if name == "sing":
        shutil.copyfile(source / "sing/nss_stream.go", target / "common/bufio/nss_stream.go")
    else:
        for path in (source / "tls").glob("*.go"):
            shutil.copyfile(path, target / path.name)
        if name.endswith("-utls"):
            shutil.copyfile(source / "utls/nss_uconn.go", target / "nss_uconn.go")
    go("mod", "edit", "-modfile=" + str(modfile), "-replace=" + module + "=" + str(target))
(out / "overlay.json").write_text(json.dumps({"Replace": replace}, indent=2) + "\n")
