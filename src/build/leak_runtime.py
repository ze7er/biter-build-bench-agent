# SPDX-License-Identifier: MIT
"""Keep leak checks active when the normal test launcher is unavailable."""
import functools
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile


@functools.lru_cache(maxsize=1)
def checked_leak_environment():
    compiler = shlex.split(os.environ.get('CC') or 'cc')
    library = subprocess.check_output(compiler + ['-print-file-name=liblsan.so.0'], text=True).strip()
    if not os.path.isabs(library) or not Path(library).is_file():
        raise RuntimeError('Leak tests require Valgrind or a working LeakSanitizer runtime')
    prior = os.environ.get('LD_PRELOAD', '')
    overrides = {'LD_PRELOAD': library + (':' + prior if prior else ''),
                 'LSAN_OPTIONS': 'detect_leaks=1:exitcode=97'}
    env = dict(os.environ, **overrides)
    sentinel = ('#include <stdlib.h>\n#include <string.h>\n'
                'static void probe(int release) {void *p=malloc(73); if (!p) abort(); '
                'memset(p,42,73); if (release) free(p);}\n'
                'int main(int argc,char **argv) {probe(argc>1); return 0;}\n')
    with tempfile.TemporaryDirectory() as temp:
        exe = str(Path(temp)/'detector-probe')
        subprocess.run(compiler + ['-O0','-no-pie','-x','c','-','-o',exe], input=sentinel, text=True, check=True)
        subprocess.run([exe,'release'], env=env, check=True)
        leak = subprocess.run([exe], env=env, capture_output=True, text=True)
        if leak.returncode != 97 or 'LeakSanitizer' not in leak.stderr:
            raise RuntimeError('Leak detector failed its deliberate-leak control')
    return overrides


def run_leak_test(run_program, prefix_length, argv):
    """Run the original program and arguments under Valgrind, or under LeakSanitizer.

    ``argv`` is the original Valgrind command line; ``prefix_length`` counts the
    Valgrind launcher and its options so the real program and its arguments are
    preserved when the launcher is replaced.
    """
    if shutil.which(argv[0]):
        return run_program(argv)
    return run_program(argv[prefix_length:], env=checked_leak_environment())
