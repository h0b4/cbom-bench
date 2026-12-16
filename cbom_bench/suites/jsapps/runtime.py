"""Run checked projects in batches, with fresh CommonJS modules per entry."""

import json
import os
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ...verify import require

PRELOAD = r"""
'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const positions = require('./positions.json');
let directory, events;

Error.stackTraceLimit = 100;
Error.prepareStackTrace = (_, frames) => frames;
for (const [method, position] of Object.entries(positions)) {
  const original = crypto[method];
  if (typeof original !== 'function') throw new Error(method);
  crypto[method] = function trace(...args) {
    const frames = new Error().stack.filter(frame => {
      const file = frame.getFileName();
      return file && path.dirname(file) === directory;
    });
    const files = frames.map(frame => path.basename(frame.getFileName()));
    const line = frames[0].getLineNumber();
    let name = position === null ? null : args[position];
    if (method === 'sign' || method === 'verify') name = args[2].asymmetricKeyType;
    if (method === 'diffieHellman') name = args[0].privateKey.asymmetricKeyType;
    events.push({method, name, files, line});
    return Reflect.apply(original, this, args);
  };
}

module.exports = function run(project) {
  directory = path.resolve(project);
  events = [];
  try {
    // Syntax-check even the files the workload never loads.
    for (const file of fs.readdirSync(directory)) {
      const source = fs.readFileSync(path.join(directory, file), 'utf8');
      vm.compileFunction(source, ['exports', 'require', 'module']);
    }
    require(path.join(directory, 'index.js'));
    fs.writeFileSync(project + '.json', JSON.stringify(events));
  } catch (error) {
    process.stderr.write(project + ': ' + error.message + '\n');
    process.exit(1);
  }
  for (const file of Object.keys(require.cache)) {
    if (path.dirname(file) === directory) delete require.cache[file];
  }
};
"""

RUNNER = """const run = require('./preload');
for (const project of process.argv.slice(2)) run(project);
"""


def node():
    message = "javascript-apps-v1 cannot be verified here without Node.js 18 or newer"
    binary = shutil.which(os.environ.get("CBOM_BENCH_NODE", "node"))
    require(binary, message)
    try:
        version = subprocess.run(
            [binary, "--version"], capture_output=True, text=True, env={}, timeout=5, check=True,
        )
        require(int(version.stdout.removeprefix("v").split(".")[0]) >= 18, message)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        raise ValueError(message) from error
    return os.path.abspath(binary)


def run(binary, sources, positions):
    """All paths and files must have passed the dialect check first."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "preload.js").write_text(PRELOAD)
        (root / "runner.js").write_text(RUNNER)
        (root / "positions.json").write_text(json.dumps(positions))
        for name, files in sources.items():
            directory = root / name
            directory.mkdir()
            for path, source in files.items():
                (directory / path).write_text(source)

        def batch(names):
            try:
                result = subprocess.run(
                    [binary, "--openssl-legacy-provider", "-r", "./preload.js", "runner.js", *names],
                    env={}, cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE, text=True, timeout=20,
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                pending = next((n for n in names if not (root / (n + ".json")).exists()), names[-1])
                raise ValueError(f"cannot run project {pending}") from error
            require(result.returncode == 0, f"Node failed in batch {names[0]}: {result.stderr.strip()}")

        names = list(sources)
        with ThreadPoolExecutor(max_workers=min(12, os.cpu_count() or 1)) as pool:
            list(pool.map(batch, (names[i:i+60] for i in range(0, len(names), 60))))
        traces = {}
        for name in names:
            try:
                traces[name] = json.loads((root / (name + ".json")).read_text())
            except (OSError, ValueError) as error:
                raise ValueError(f"missing or invalid trace for {name}") from error
        return traces
