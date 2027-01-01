#!/usr/bin/env node
// Route CLI-backed tests to this checkout's build, not a globally linked kcli.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');

const root = path.resolve(__dirname, '..');
const dist = path.join(root, 'dist', 'index.js');
const windows = process.platform === 'win32';
const log = message => console.error('tests/run-tests.js: ' + message);
const quote = s => "'" + s.replace(/'/g, "'\\''") + "'";

function signalGroup(pid, signal) {
  try {
    process.kill(-pid, signal);
    return true;
  } catch (error) {
    if (error.code === 'ESRCH') return false;
    throw error;
  }
}

async function stopGroup(pid, signal) {
  if (!signalGroup(pid, signal) || signal === 'SIGKILL') return;
  const deadline = performance.now() + 1000;
  do {
    await delay(25);
    if (!signalGroup(pid, 0)) return;
  } while (performance.now() < deadline);
  signalGroup(pid, 'SIGKILL');
}

async function runTests(files, env, cancellation) {
  const options = [];
  if (windows) {
    // Node-only tests need no worker processes on platforms without POSIX groups.
    const isolation = process.allowedNodeEnvironmentFlags.has('--test-isolation')
      ? '--test-isolation=none' : '--experimental-test-isolation=none';
    options.push(isolation);
  }
  // Node's test workers and the CLIs they spawn inherit this private POSIX process group.
  const child = spawn(process.execPath, ['--test', ...options, ...files], {
    cwd: root, env, stdio: 'inherit', detached: !windows
  });
  let stopping;
  const stop = signal => {
    if (!child.pid || stopping) return;
    if (windows) {
      child.kill(signal);
      return;
    }
    stopping = stopGroup(child.pid, signal).catch(error => {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
      return error;
    });
  };
  const abort = () => stop(cancellation.reason);
  const exit = once(child, 'exit');
  cancellation.addEventListener('abort', abort, { once: true });
  if (cancellation.aborted) abort();
  try {
    const [code, signal] = await exit;
    if (signal && !windows) stop(signal);
    return { code: code ?? 1, signal };
  } finally {
    cancellation.removeEventListener('abort', abort);
    const error = await stopping;
    if (error) throw error;
  }
}

async function main(args) {
  const nodeOnly = args[0] === '--node-only';
  const requested = nodeOnly ? args.slice(1) : args;
  if (nodeOnly && (requested.length === 0 || requested.some(file => file.startsWith('-')))) {
    log('--node-only requires explicit Node-only test files');
    return 2;
  }
  if (windows && !nodeOnly) {
    log('CLI-backed tests require POSIX (use WSL on Windows). Use --node-only for tests that do not spawn tools.');
    return 2;
  }
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (windows && (major < 22 || (major === 22 && minor < 12))) {
    log('Node-only tests on native Windows require Node 22.12 or newer');
    return 2;
  }
  if (!fs.existsSync(dist)) {
    log('missing ' + dist + '; run npm run build first');
    return 2;
  }
  const files = requested.length ? requested
    : fs.readdirSync(__dirname).filter(f => f.endsWith('.test.js')).sort().map(f => path.join('tests', f));
  if (files.length === 0) {
    log('no test files');
    return 2;
  }

  const controller = new AbortController();
  const signals = windows ? ['SIGINT', 'SIGTERM'] : ['SIGINT', 'SIGTERM', 'SIGHUP'];
  const handlers = signals.map(signal => [signal, () => controller.abort(signal)]);
  handlers.forEach(([signal, handler]) => process.on(signal, handler));
  let binDir;
  let outcome = { code: 2, signal: null };
  try {
    binDir = fs.mkdtempSync(path.join(path.resolve(os.tmpdir()), 'kcli-test-bin-'));
    const env = { ...process.env };
    for (const name of Object.keys(env)) {
      if (name.toUpperCase() === 'PATH') delete env[name];
    }
    env.PATH = nodeOnly ? binDir : [binDir, process.env.PATH].filter(Boolean).join(path.delimiter);
    if (!nodeOnly) {
      const shim = path.join(binDir, 'kcli');
      fs.writeFileSync(shim, '#!/bin/sh\nexec ' + quote(process.execPath) + ' ' + quote(dist) + ' "$@"\n', { mode: 0o755 });
      const lookup = spawnSync('/bin/sh', ['-c', 'command -v kcli'], { cwd: root, env, encoding: 'utf8' });
      if (lookup.error || lookup.status !== 0 || lookup.stdout.trim() !== shim) {
        throw new Error('kcli does not resolve to the checkout shim');
      }
    }
    outcome = await runTests(files, env, controller.signal);
  } catch (error) {
    log(error.message);
  } finally {
    if (binDir) {
      try {
        fs.rmSync(binDir, { recursive: true, force: true });
      } catch (error) {
        log('could not remove test shim: ' + error.message);
        outcome.code = 2;
      }
    }
    handlers.forEach(([signal, handler]) => process.removeListener(signal, handler));
  }

  const cause = controller.signal.reason || outcome.signal;
  if (!cause) return outcome.code;
  log('tests interrupted by ' + cause);
  if (!windows) process.kill(process.pid, cause);
  return 128 + (os.constants.signals[cause] ?? 0);
}

main(process.argv.slice(2)).then(code => { process.exitCode = code; }, error => {
  log(error.message);
  process.exitCode = 2;
});
