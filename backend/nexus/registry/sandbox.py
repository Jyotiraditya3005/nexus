"""
Launch wrapper for local (stdio) MCP servers.

    python -m nexus.registry.sandbox --memory-mb 1024 [--uid N] -- command args...

Applies limits to itself and then replaces itself with the real server, so they
cannot be shed. This contains accidents and raises the cost of an attack; it is
not a container. It does not restrict the network or hide readable files. Run
anything you do not trust in its own container and register it by URL instead.
"""
from __future__ import annotations

import argparse
import ctypes
import os
import resource
import signal
import sys


def _limit(kind: int, value: int) -> None:
    _, hard = resource.getrlimit(kind)
    value = value if hard == resource.RLIM_INFINITY else min(value, hard)
    resource.setrlimit(kind, (value, value))


def main() -> None:
    split = sys.argv.index("--")
    parser = argparse.ArgumentParser()
    parser.add_argument("--memory-mb", type=int, default=1024)
    parser.add_argument("--uid", type=int)
    opts = parser.parse_args(sys.argv[1:split])
    command = sys.argv[split + 1 :]

    os.umask(0o077)
    os.nice(5)
    _limit(resource.RLIMIT_CORE, 0)
    _limit(resource.RLIMIT_NOFILE, 256)
    _limit(resource.RLIMIT_FSIZE, 256 * 1024 * 1024)
    if opts.memory_mb:
        _limit(resource.RLIMIT_AS, opts.memory_mb * 1024 * 1024)
    if opts.uid and os.geteuid() == 0:
        os.setgroups([])
        os.setgid(opts.uid)
        os.setuid(opts.uid)
    if sys.platform == "linux":
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
        libc.prctl(1, signal.SIGKILL, 0, 0, 0)  # PR_SET_PDEATHSIG: do not outlive NEXUS
    os.execvp(command[0], command)


if __name__ == "__main__":
    main()
