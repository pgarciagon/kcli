'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');
const test = require('node:test');

const windows = process.platform === 'win32';
const runner = path.join(__dirname, 'run-tests.js');

function fixture(t) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'kcli-runner-fixture-'));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const root = path.join(base, "a checkout's folder");
  const tmp = fs.mkdirSync(path.join(base, 'tmp'), { recursive: true });
  const home = fs.mkdirSync(path.join(base, 'home'), { recursive: true });
  const stale = fs.mkdirSync(path.join(base, 'stale'), { recursive: true });
  const env = {
    PATH: stale, HOME: home, USERPROFILE: home, TMPDIR: tmp, TMP: tmp, TEMP: tmp, STALE_BIN: stale,
    ...(windows ? { SystemRoot: process.env.SystemRoot } : {})
  };
  if (!windows) fs.writeFileSync(path.join(stale, 'kcli'), '#!/bin/sh\nexit 91\n', { mode: 0o700 });
  const write = (file, source) => {
    const target = path.join(root, file);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, source);
    return target;
  };
  const command = write('tests/run-tests.js', fs.readFileSync(runner));
  write('dist/index.js', 'process.stdout.write(JSON.stringify(process.argv.slice(2)));');
  const run = (args = [], preload = []) => spawnSync(process.execPath, [...preload, command, ...args], {
    cwd: root, env, encoding: 'utf8', timeout: 8000, killSignal: 'SIGTERM'
  });
  const clean = () => assert.deepEqual(fs.readdirSync(tmp), []);
  const launch = args => {
    const child = spawn(process.execPath, [command, ...args], { cwd: root, env, stdio: 'ignore' });
    const exited = once(child, 'exit', { signal: AbortSignal.timeout(8000) });
    void exited.catch(() => {});
    return { child, exited };
  };
  return { root, write, run, launch, clean };
}

test('default discovery and explicit selection use the checkout, not a stale global CLI', { skip: windows }, t => {
  const f = fixture(t);
  f.write('tests/b.test.js', `
    const { spawnSync } = require('node:child_process');
    const assert = require('node:assert/strict');
    const got = spawnSync('kcli', ['two words', "it's literal"], { encoding: 'utf8' });
    assert.equal(got.status, 0, got.error?.message || got.stderr);
    assert.deepEqual(JSON.parse(got.stdout), ['two words', "it's literal"]);
  `);
  f.write('tests/a.test.js', 'console.log("first fixture selected");');
  f.write('tests/not-a-test.js', 'throw Error("non-test file was discovered");');
  const all = f.run();
  assert.ifError(all.error);
  assert.equal(all.status, 0, all.stdout + all.stderr);
  assert.match(all.stdout, /first fixture selected/);
  f.clean();
  const single = f.run(['tests/b.test.js']);
  assert.ifError(single.error);
  assert.equal(single.status, 0, single.stdout + single.stderr);
  assert.doesNotMatch(single.stdout, /first fixture selected/);
  f.clean();
});

test('a normal test failure preserves exit status and removes the shim', { skip: windows }, t => {
  const f = fixture(t);
  f.write('tests/failure.test.js', 'throw Error("ordinary fixture failure");');
  const result = f.run();
  assert.ifError(result.error);
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stdout, /ordinary fixture failure/);
  f.clean();
});

test('a shim write error removes the allocated directory without starting tests', { skip: windows }, t => {
  const f = fixture(t);
  f.write('tests/never.test.js', 'console.log("the test must not start");');
  const inject = f.write('shim-failure.cjs', `
    const fs = require('node:fs');
    const write = fs.writeFileSync;
    fs.writeFileSync = (file, ...args) => {
      if (String(file).startsWith(process.env.TMPDIR) && String(file).endsWith('/kcli')) {
        write(file, 'partial shim');
        throw Object.assign(Error('synthetic write failure'), { code: 'ENOSPC' });
      }
      return write(file, ...args);
    };
  `);
  const result = f.run([], ['--require', inject]);
  assert.ifError(result.error);
  assert.equal(result.status, 2, result.stdout + result.stderr);
  assert.match(result.stderr, /synthetic write failure/);
  assert.doesNotMatch(result.stdout, /the test must not start/);
  f.clean();
});

test('Node-only mode needs explicit files and does not inherit the global CLI PATH', t => {
  const f = fixture(t);
  f.write('tests/portable.test.js', `
    const assert = require('node:assert/strict');
    const fs = require('node:fs');
    const path = require('node:path');
    assert.notEqual(process.env.PATH, process.env.STALE_BIN);
    assert.equal(path.dirname(process.env.PATH), process.env.TMPDIR);
    assert.deepEqual(fs.readdirSync(process.env.PATH), []);
  `);
  const unspecified = f.run(['--node-only']);
  assert.ifError(unspecified.error);
  assert.equal(unspecified.status, 2);
  const selected = f.run(['--node-only', 'tests/portable.test.js']);
  assert.ifError(selected.error);
  assert.equal(selected.status, 0, selected.stdout + selected.stderr);
  f.write('tests/portable-failure.test.js', 'throw Error("Node-only fixture failure");');
  const failed = f.run(['--node-only', 'tests/portable-failure.test.js']);
  assert.ifError(failed.error);
  assert.equal(failed.status, 1, failed.stdout + failed.stderr);
  f.clean();
});

test('the native Windows branch refuses CLI-backed tests and runs Node-only without a worker', t => {
  const f = fixture(t);
  const platform = f.write('windows-branch.cjs', `
    Object.defineProperty(process, 'platform', { value: 'win32' });
    process.env.FIXTURE_WRAPPER_PID = String(process.pid);
  `);
  const result = f.run([], ['--require', platform]);
  assert.ifError(result.error);
  assert.equal(result.status, 2, result.stdout + result.stderr);
  assert.match(result.stderr, /CLI-backed tests require POSIX/);
  f.clean();
  const [major, minor] = process.versions.node.split('.').map(Number);
  if (major < 22 || (major === 22 && minor < 12)) return;
  f.write('tests/windows.test.js', `
    require('node:assert/strict').equal(process.ppid, Number(process.env.FIXTURE_WRAPPER_PID));
  `);
  const nodeOnly = f.run(['--node-only', 'tests/windows.test.js'], ['--require', platform]);
  assert.ifError(nodeOnly.error);
  assert.equal(nodeOnly.status, 0, nodeOnly.stdout + nodeOnly.stderr);
  f.clean();
});

function isAlive(pid) {
  assert.ok(Number.isSafeInteger(pid) && pid > 1);
  if (process.platform === 'linux') {
    try {
      const stat = fs.readFileSync('/proc/' + pid + '/stat', 'utf8');
      // Some container init processes leave killed orphans as zombies.
      if (stat[stat.lastIndexOf(') ') + 2] === 'Z') return false;
    } catch (error) {
      if (error.code === 'ENOENT') return false;
      throw error;
    }
  }
  try { process.kill(pid, 0); return true; } catch (error) {
    if (error.code === 'ESRCH') return false;
    throw error;
  }
}

async function waitFor(check) {
  const deadline = performance.now() + 4000;
  do {
    if (check()) return;
    await delay(25);
  } while (performance.now() < deadline);
  assert.fail('timed out waiting for fixture state');
}

test('targeted SIGTERM cancels a test worker and escalates for a stubborn descendant', { skip: windows, timeout: 12000 }, async t => {
  const f = fixture(t);
  const leaf = f.write('leaf.cjs', `
    const fs = require('node:fs');
    const path = require('node:path');
    process.on('SIGTERM', () => {
      const bin = process.env.PATH.split(path.delimiter)[0];
      fs.writeFileSync('leaf-signalled', String(fs.existsSync(path.join(bin, 'kcli'))));
    });
    fs.writeFileSync('leaf-ready.tmp', JSON.stringify([process.pid, process.ppid]));
    fs.renameSync('leaf-ready.tmp', 'leaf-ready');
    setInterval(() => {}, 250);
  `);
  f.write('tests/cancel.test.js', `
    require('node:child_process').spawn(process.execPath, [${JSON.stringify(leaf)}], { stdio: 'ignore' });
  `);
  const { child, exited } = f.launch([]);
  const ready = path.join(f.root, 'leaf-ready');
  let owned = [];
  try {
    await waitFor(() => fs.existsSync(ready));
    owned = JSON.parse(fs.readFileSync(ready, 'utf8'));
    assert.equal(child.kill('SIGTERM'), true);
    assert.deepEqual(await exited, [null, 'SIGTERM']);
    assert.equal(fs.readFileSync(path.join(f.root, 'leaf-signalled'), 'utf8'), 'true');
    await waitFor(() => owned.every(pid => !isAlive(pid)));
    f.clean();
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM');
    for (const pid of owned) if (isAlive(pid)) process.kill(pid, 'SIGKILL');
  }
});

test('Node-only cancellation terminates the selected test worker and cleans up', { skip: windows, timeout: 12000 }, async t => {
  const f = fixture(t);
  f.write('tests/cancel-node-only.test.js', `
    const fs = require('node:fs');
    fs.writeFileSync('node-only-ready.tmp', String(process.pid));
    fs.renameSync('node-only-ready.tmp', 'node-only-ready');
    setInterval(() => {}, 250);
  `);
  const { child, exited } = f.launch(['--node-only', 'tests/cancel-node-only.test.js']);
  const ready = path.join(f.root, 'node-only-ready');
  let owned;
  try {
    await waitFor(() => fs.existsSync(ready));
    owned = Number(fs.readFileSync(ready, 'utf8'));
    assert.equal(child.kill('SIGINT'), true);
    assert.deepEqual(await exited, [null, 'SIGINT']);
    await waitFor(() => !isAlive(owned));
    f.clean();
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGINT');
    if (owned && isAlive(owned)) process.kill(owned, 'SIGKILL');
  }
});
