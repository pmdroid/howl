import argparse
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile


parser = argparse.ArgumentParser(description="Run the Howl MCP gateway as a macOS login service.")
parser.add_argument("binary", type=Path)
parser.add_argument("state", type=Path)
parser.add_argument("grants", type=Path)
parser.add_argument("--port", type=int, default=8470)
args = parser.parse_args()
if not 1 <= args.port <= 65535:
    parser.error("port must be between 1 and 65535")

binary = args.binary.expanduser().resolve()
state = args.state.expanduser().resolve()
grants = args.grants.expanduser().resolve()
if not binary.is_file() or not os.access(binary, os.X_OK):
    parser.error("binary must be an executable file")
if not state.is_dir() or not grants.is_file():
    parser.error("the enrolled state directory and grants file must already exist")

os.umask(0o077)
label = f"local.howl.mcp.{args.port}"
domain = f"gui/{os.getuid()}"
service = f"{domain}/{label}"
agents = Path.home() / "Library/LaunchAgents"
logs = Path.home() / "Library/Logs/Howl"
agents.mkdir(parents=True, exist_ok=True)
logs.mkdir(parents=True, exist_ok=True)
destination = agents / f"{label}.plist"
log = logs / f"mcp-{args.port}.log"
log.touch(mode=0o600, exist_ok=True)
job = {
    "Label": label,
    "ProgramArguments": [str(binary), "mcp", "serve", str(state), str(grants), f"127.0.0.1:{args.port}"],
    "KeepAlive": True,
    "ThrottleInterval": 5,
    "StandardOutPath": str(log),
    "StandardErrorPath": str(log),
}
with tempfile.NamedTemporaryFile(dir=agents, delete=False) as staging:
    plistlib.dump(job, staging)
    manifest = Path(staging.name)
try:
    loaded = subprocess.run(["launchctl", "print", service], capture_output=True).returncode == 0
    if loaded:
        subprocess.run(["launchctl", "bootout", service], check=True)
    manifest.replace(destination)
    subprocess.run(["launchctl", "bootstrap", domain, destination], check=True)
finally:
    manifest.unlink(missing_ok=True)
print(f"Started {label} on 127.0.0.1:{args.port}. Log file {log}")
