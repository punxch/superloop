import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = new URL('../../', import.meta.url);
const sdk = new URL('releases/0.3.4/vendor/bridge/mcp-server/node_modules/@modelcontextprotocol/sdk/dist/esm/', root);
const { Client } = await import(new URL('client/index.js', sdk));
const { StdioClientTransport } = await import(new URL('client/stdio.js', sdk));

test('Bridge accepts only the bound task label', async () => {
    const home = await mkdtemp(join(tmpdir(), 'pilot-bridge-'));
    const file = join(home, 'task.json');
    const client = new Client({ name: 'offline', version: '1' });
    const env = {
        HOME: home, TMPDIR: home + '/', PATH: '/usr/bin:/bin', WORKBUDDY_ALLOWED_ROOTS: home,
        WORKBUDDY_TASK_DB_PATH: join(home, 'db'), WORKBUDDY_APPROVAL_KEY_PATH: join(home, 'key'),
        WORKBUDDY_AUDIT_PATH: join(home, 'log')
    };
    try {
        await writeFile(file, JSON.stringify({ task_label: 'fixed' }));
        await client.connect(new StdioClientTransport({
            command: process.execPath,
            args: [fileURLToPath(new URL('extensions/pilot/bridge.mjs', root)), file],
            env
        }));
        const { tools } = await client.listTools();
        assert.deepEqual(tools.map(tool => tool.name), ['workbuddy_execute']);
        assert.equal(tools[0].annotations.destructiveHint, true);
        const call = (args, name = tools[0].name) => client.callTool({ name, arguments: args });
        for (const args of [{ task_label: 'wrong' }, { task_label: 'fixed', cwd: home }, {}]) {
            await assert.rejects(call(args), /Invalid or consumed/);
        }
        await assert.rejects(call({ task_label: 'fixed' }, 'workbuddy_plan'), /Invalid or consumed/);
        const invalid = await call({ task_label: 'fixed' });
        assert.equal(invalid.isError, true);
        await assert.rejects(call({ task_label: 'fixed' }), /Invalid or consumed/);
    } finally {
        await client.close();
        await rm(home, { recursive: true, force: true });
    }
});
