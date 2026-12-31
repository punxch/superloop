import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { execute } from '../../extensions/pilot/scoped/bridge.mjs';
import { spawnSync } from 'node:child_process';
import { enqueueServer } from '../../extensions/pilot/scoped/enqueue.mjs';
import { Client } from '../../releases/0.3.4/vendor/bridge/mcp-server/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js';
import { StdioClientTransport } from '../../releases/0.3.4/vendor/bridge/mcp-server/node_modules/@modelcontextprotocol/sdk/dist/esm/client/stdio.js';
import { InMemoryTransport } from '../../releases/0.3.4/vendor/bridge/mcp-server/node_modules/@modelcontextprotocol/sdk/dist/esm/inMemory.js';

const task = {
    cwd: '/example/repo', task_label: 'fixed', prompt: 'private prompt', max_turns: 10, timeout_seconds: 130,
    scope: { allowed_paths: ['units.py'], max_changed_files: 1, max_changed_bytes: 8192, require_git_worktree: true }
};
const result = {
    operation: 'execute', status: 'completed', exit_code: 0, cwd: task.cwd, task_label: task.task_label,
    invocation_id: 'call-1', envelope: { invocation_id: 'call-1', task_id: null },
    warnings: [], truncated: false, summary: 'private worker text',
    changes: { changed_files: 1, changed_bytes: 64, modified: ['units.py'], created: [], deleted: [] }
};
const ticket = '1'.repeat(32);
const request = { name: 'workbuddy_execute', arguments: { task_label: ticket } };
const entry = name => fileURLToPath(new URL('../../extensions/pilot/scoped/' + name, import.meta.url));

test('only the opaque ticket can enqueue once, including across transport restarts', async t => {
    const dir = await mkdtemp(join(tmpdir(), 'scoped-queue-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const file = join(dir, 'accepted.json');
    const client = new Client({ name: 'offline', version: '1' });
    t.after(() => client.close());
    await client.connect(new StdioClientTransport({
        command: process.execPath, args: [entry('enqueue.mjs'), file, ticket], env: { HOME: dir, PATH: dir }
    }));
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map(x => x.name), [request.name]);
    assert.equal(tools[0].annotations.destructiveHint, true);
    for (const other of [
        { name: 'workbuddy_execute_start' }, { name: 'workbuddy_task_status' },
        { arguments: { task_label: 'other' } }, { arguments: { ...request.arguments, prompt: 'override' } },
        { arguments: { ...request.arguments, cwd: task.cwd } }, { arguments: {} }
    ]) await assert.rejects(client.callTool({ ...request, ...other }), /Invalid task/);
    const accepted = { status: 'accepted', task_id: ticket };
    const results = await Promise.allSettled([client.callTool(request), client.callTool(request)]);
    const fulfilled = results.filter(r => r.status === 'fulfilled');
    assert.equal(fulfilled.length, 1);
    assert.deepEqual(fulfilled[0].value, {
        structuredContent: accepted, content: [{ type: 'text', text: 'Accepted. End this turn.' }]
    });
    assert.deepEqual(JSON.parse(await readFile(file, 'utf8')), accepted);
    const [a, b] = InMemoryTransport.createLinkedPair();
    const next = new Client({ name: 'offline', version: '1' });
    await enqueueServer(file, ticket).connect(a);
    await next.connect(b);
    t.after(() => next.close());
    await assert.rejects(next.callTool(request), /Task unavailable/);
});

async function stdio(t, bound) {
    const dir = await realpath(await mkdtemp(join(tmpdir(), 'scoped-stdio-')));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const cwd = join(dir, 'repo');
    await mkdir(join(cwd, '.git'), { recursive: true });
    await writeFile(join(cwd, 'units.py'), 'original');
    const file = join(dir, 'task.json');
    await writeFile(file, JSON.stringify({ ...task, cwd }));
    const bin = join(dir, bound ? 'bin' : 'fallback');
    await mkdir(bin);
    await writeFile(join(bin, 'codebuddy'), `#!/bin/sh
case "$1" in
    --version) echo 2.100.0 ;;
    --help) echo '--print --output-format --json-schema --permission-mode --tools --max-turns --no-session-persistence --strict-mcp-config' ;;
    --print) echo changed > units.py; echo '{"result":"private worker text"}' ;;
    *) exit 1 ;;
esac
`, { mode: 0o700 });
    const audit = join(dir, 'bridge.jsonl');
    const reply = spawnSync(process.execPath, [entry('bridge.mjs'), file], {
        env: { HOME: dir, TMPDIR: dir, PATH: bin, WORKBUDDY_ALLOWED_ROOTS: cwd, WORKBUDDY_AUDIT_PATH: audit }
    });
    assert.equal(reply.stdout.length + reply.stderr.length, 0);
    return { reply, cwd, dir, record: JSON.parse(await readFile(audit, 'utf8')) };
}

test('only the private host receives the foreground Bridge outcome', async t => {
    const { reply, record, dir } = await stdio(t, true);
    assert.equal(reply.status, 0);
    assert.equal(record.outcome, 'completed');
    assert.deepEqual(JSON.parse(await readFile(join(dir, 'outcome.json'), 'utf8')),
        { task_label: task.task_label, invocation_id: record.invocation_id });
});

test('a fallback CLI cannot bypass the permit wrapper', async t => {
    const { reply, record, cwd } = await stdio(t, false);
    assert.equal(reply.status, 1);
    assert.equal(record.outcome, 'failed');
    assert.equal(await readFile(join(cwd, 'units.py'), 'utf8'), 'original');
});

async function fixture(t, invoke) {
    const dir = await mkdtemp(join(tmpdir(), 'scoped-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const file = join(dir, 'task.json');
    await writeFile(file, JSON.stringify(task));
    const call = (signal = new AbortController().signal) => execute(file, task.cwd, { invoke }, signal);
    return { file, call, outcome: () => readFile(join(dir, 'outcome.json'), 'utf8') };
}

test('only one edit starts even if the host repeats a claim before completion', async t => {
    const finish = Promise.withResolvers();
    const calls = [];
    const { call, outcome } = await fixture(t, (operation, { signal, ...input }) => {
        calls.push({ operation, input });
        return finish.promise;
    });
    const first = call();
    assert.equal(await call(), false);
    assert.equal(await outcome(), '');
    finish.resolve(result);
    assert.equal(await first, true);
    assert.equal(await call(), false);
    assert.deepEqual(calls, [{ operation: 'execute', input: task }]);
    assert.deepEqual(JSON.parse(await outcome()), { task_label: 'fixed', invocation_id: 'call-1' });
});

test('malformed host specs and a different allowed root cannot dispatch', async t => {
    let calls = 0;
    const { file, call } = await fixture(t, () => calls++);
    for (const patch of [{ cwd: '/elsewhere' }, { scope: { ...task.scope, allowed_paths: ['other'] } },
        { timeout_seconds: 400 }, { task_spec: {} }, { max_turns: 11 }]) {
        await writeFile(file, JSON.stringify({ ...task, ...patch }));
        assert.equal(await call(), false);
    }
    assert.equal(calls, 0);
});

test('uncertain results stay private and consume the one attempt', async t => {
    for (const change of [
        null, { status: 'failed' }, { cwd: '/private' }, { operation: 'plan' }, { task_label: 'other' },
        { warnings: ['private'] }, { envelope: { invocation_id: 'other', task_id: null } },
        { truncated: true }, { changes: { ...result.changes, modified: ['other'] } },
        { changes: { ...result.changes, changed_files: 0 } },
        { changes: { ...result.changes, changed_bytes: 8193 } }
    ]) {
        let count = 0;
        const { call, outcome } = await fixture(t, () => {
            count++;
            if (!change) throw new Error('private diagnostic');
            return { ...result, ...change };
        });
        assert.equal(await call(), false);
        assert.equal(await call(), false);
        assert.equal(await outcome(), '');
        assert.equal(count, 1);
    }
});

test('cancellation reaches the worker and its late completion cannot authorize review', async t => {
    const entered = Promise.withResolvers();
    const aborted = Promise.withResolvers();
    const { call, outcome } = await fixture(t, async (_, { signal }) => {
        signal.addEventListener('abort', () => aborted.resolve(), { once: true });
        entered.resolve();
        await aborted.promise;
        return result;
    });
    const controller = new AbortController();
    const pending = call(controller.signal);
    await entered.promise;
    controller.abort();
    assert.equal(await pending, false);
    assert.equal(await call(), false);
    assert.equal(await outcome(), '');
});
