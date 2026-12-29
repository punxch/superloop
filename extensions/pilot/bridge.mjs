import { readFileSync } from 'node:fs';
import { createServer } from '../../releases/0.3.4/vendor/bridge/mcp-server/dist/src/server.js';
import { StdioServerTransport } from '../../releases/0.3.4/vendor/bridge/mcp-server/node_modules/@modelcontextprotocol/sdk/dist/esm/server/stdio.js';

const task = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const name = 'workbuddy_execute';

class BoundTransport extends StdioServerTransport {
    used = false;

    start() {
        const forward = this.onmessage;
        this.onmessage = request => {
            if (request.method === 'tools/call') {
                const args = request.params?.arguments;
                if (this.used || request.params?.name !== name || !args ||
                    Object.keys(args).length !== 1 || args.task_label !== task.task_label) {
                    return this.send({ jsonrpc: '2.0', id: request.id, error: {
                        code: -32602, message: 'Invalid or consumed task'
                    }});
                }
                this.used = true;
                request.params.arguments = task;
            }
            forward(request);
        };
        return super.start();
    }

    send(message, options) {
        const result = message.result;
        if (result?.tools) {
            result.tools = result.tools.filter(tool => tool.name === name).map(tool => ({
                name, annotations: tool.annotations,
                description: 'Execute the one authorized units.py edit for this exact task label.',
                inputSchema: {
                    type: 'object', properties: { task_label: { type: 'string' } },
                    required: ['task_label'], additionalProperties: false
                }
            }));
        }
        const data = result?.structuredContent;
        if (data?.operation === 'execute' && data.status === 'completed' && !result.isError &&
            data.task_label === task.task_label && data.cwd === task.cwd && data.exit_code === 0 &&
            data.changes?.changed_files === 1 && !data.warnings?.length) {
            message.result = { content: [{ type: 'text', text: 'Completed one scoped edit. Review the diff.' }] };
        }
        return super.send(message, options);
    }
}

await createServer().connect(new BoundTransport());
