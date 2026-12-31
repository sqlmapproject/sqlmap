#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission

Parallel runner of the unit test suite, e.g.:

    python -B tests                 (everything)
    python -B tests test_hash       (chosen modules)
    python -B tests --coverage      (everything, with (parallel) coverage data files as a result)

Modules are split between processes, each having its own (temporary) home directory. Reasons of skipped tests are
listed at the end, as otherwise a test that never runs anywhere would look the same as a passed one
"""

from __future__ import print_function

import atexit
import glob
import multiprocessing
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHUNK_SIZE = 8

def main():
    names = [_ for _ in sys.argv[1:] if not _.startswith('-')] or sorted(os.path.splitext(os.path.basename(_))[0] for _ in glob.glob(os.path.join(ROOT, "tests", "test_*.py")))
    step = (len(names) + CHUNK_SIZE - 1) // CHUNK_SIZE
    pending = [names[_::step] for _ in range(step)]     # Note: interleaved, as related (slow) modules are usually next to each other

    command = [sys.executable, "-B", "-m"]
    if "--coverage" in sys.argv:
        command += ["coverage", "run", "-p", "--source=lib,plugins,tamper", "-m"]
    command += ["unittest", "-v"]

    start = time.time()
    tmpdir = tempfile.mkdtemp(prefix="sqlmaptests")
    atexit.register(shutil.rmtree, tmpdir, True)        # Note: in case of Ctrl-C too
    lock = threading.Lock()
    results, reasons = [], {}

    def _worker():
        while True:
            with lock:
                if not pending:
                    break
                modules = pending.pop(0)

            home = tempfile.mkdtemp(dir=tmpdir)
            env = dict(os.environ, HOME=home, XDG_DATA_HOME=home, LOCALAPPDATA=home, PYTHONPATH=os.path.join(ROOT, "tests"))
            process = subprocess.Popen(command + modules, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            output = process.communicate()[0].decode("utf-8", "replace").replace("\r\n", "\n")
            count = re.search(r"(?m)^Ran (\d+) test", output)

            with lock:
                results.append((process.returncode, int(count.group(1)) if count else 0))
                for reason in re.findall(r"(?m)\bskipped u?['\"](.+)['\"]$", output):
                    reasons[reason] = reasons.get(reason, 0) + 1
                if process.returncode or not count:
                    results[-1] = (process.returncode or 1, results[-1][1])
                    print("%s\n%s" % (" ".join(modules), output[output.find("\n======"):] if "\n======" in output else output))
                    sys.stdout.flush()

    threads = [threading.Thread(target=_worker) for _ in range(multiprocessing.cpu_count())]
    for thread in threads:
        thread.daemon = True
        thread.start()
    for thread in threads:
        while thread.is_alive():
            thread.join(1)

    for reason in sorted(reasons):
        print("skipped (%d): %s" % (reasons[reason], reason))

    failed = any(_[0] for _ in results) or len(results) != step
    print("%s: %d tests in %d seconds" % ("FAILED" if failed else "OK", sum(_[1] for _ in results), time.time() - start))
    return int(failed)

if __name__ == "__main__":
    sys.exit(main())
