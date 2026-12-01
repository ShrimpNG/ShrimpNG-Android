#!/usr/bin/env python3
"""Run the HEV task cleanup regression on Linux without building inside the source tree."""
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    test = Path(__file__).with_name('task-cleanup.c').resolve()
    source = test.parents[1]
    with tempfile.TemporaryDirectory(prefix='hev-task-cleanup-') as folder:
        build = Path(folder)
        for name in ('Makefile', 'build.mk'):
            shutil.copyfile(source / name, build / name)
        for name in ('src', 'third-part'):
            shutil.copytree(source / name, build / name, symlinks=True,
                            ignore=shutil.ignore_patterns('build', 'bin', 'obj', '.git'))
        result = subprocess.run(['make', '-j4', 'static', 'REV_ID=task-cleanup-test'],
                                cwd=build, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=180, check=False)
        if result.returncode:
            raise SystemExit(result.stdout)
        executable = build / 'task-cleanup'
        subprocess.run([
            'cc', '-Wall', '-Wextra', '-Werror', '-O2', '-Isrc', '-Isrc/misc',
            '-Ithird-part/hev-task-system/include', '-Ithird-part/lwip/src/include',
            '-Ithird-part/lwip/src/ports/include', str(test),
            '-Wl,--wrap=hev_task_add_fd,--wrap=hev_task_del_fd,--wrap=hev_task_run',
            'bin/libhev-socks5-tunnel.a', 'third-part/yaml/bin/libyaml.a',
            'third-part/lwip/bin/liblwip.a', 'third-part/hev-task-system/bin/libhev-task-system.a',
            '-pthread', '-o', str(executable),
        ], cwd=build, timeout=30, check=True)
        subprocess.run([executable], cwd=build, timeout=8, check=True)


if __name__ == '__main__':
    main()
