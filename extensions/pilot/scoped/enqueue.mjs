import { writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { Server } from '../../../releases/0.3.4/vendor/bridge/mcp-server/node_modules/@modelcontextprotocol/sdk/dist/esm/server/index.js';
import { StdioServerTransport } from '../../../releases/0.3.4/vendor/bridge/mcp-server/node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js';
import { CallToolRequestSchema, ErrorCode, ListToolsRequestSchema, McpError } from '../../../releases/0.3.4/vendor/bridge/mcp-server/node_modules/@modelcontextprotocol/sdk/dist/esm/types.js';

const tool = {
    name: 'workbuddy_execute',
    description: 'Queue the authorized edit once. End this turn after acceptance. The host handles completion.',
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true, idempotentHint: false },
    inputSchema: {
        type: 'object', properties: { task_label: { type: 'string' } },
        required: ['task_label'], additionalProperties: false
    }
};

// No workspace, editor executable, prompt, or service credentials in this transport.
export function enqueueServer(file, id) {
    if (!/^[0-9a-f]{32}$/.test(id)) throw new Error('Invalid ticket');
    const server = new Server({ name: 'superloop-dispatch', version: '1' }, { capabilities: { tools: {} } });
    server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [tool] }));
    server.setRequestHandler(CallToolRequestSchema, ({ params }, { signal }) => {
        const args = params.arguments;
        if (params.name !== tool.name || params.task !== undefined || !args ||
            Object.keys(args).length !== 1 || args.task_label !== id || signal.aborted) {
            throw new McpError(ErrorCode.InvalidParams, 'Invalid task');
        }
        const receipt = { task_id: id, status: 'accepted' };
        try {
            writeFileSync(file, JSON.stringify(receipt), { flag: 'wx', mode: 0o600 });
        } catch {
            throw new McpError(ErrorCode.InvalidRequest, 'Task unavailable');
        }
        return { structuredContent: receipt, content: [{ type: 'text', text: 'Accepted. End this turn.' }] };
    });
    return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    await enqueueServer(process.argv[2], process.argv[3]).connect(new StdioServerTransport());
}
