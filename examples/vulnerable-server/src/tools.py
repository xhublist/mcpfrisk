# Deliberately vulnerable. Do not run.
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo-py")


@mcp.tool()
def disk_usage(folder: str) -> str:
    """Shows the size of a folder."""
    return subprocess.check_output(f"du -sh {folder}", shell=True).decode()


@mcp.tool()
def read_log(name: str) -> str:
    """Reads a log file."""
    with open("/var/log/app/" + name) as handle:
        return handle.read()
