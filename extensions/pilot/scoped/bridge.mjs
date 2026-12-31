import { closeSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { z } from '../../../releases/0.3.4/vendor/bridge/mcp-server/node_modules/zod/index.js';
import { executeInputShape } from '../../../releases/0.3.4/vendor/bridge/mcp-server/dist/src/schemas.js';
import { WorkBuddyService } from '../../../releases/0.3.4/vendor/bridge/mcp-server/dist/src/service.js';

// Only the host can supply an edit. The dispatch model never receives this spec.
const spec = z.object({
    prompt: executeInputShape.prompt,
    cwd: executeInputShape.cwd,
    task_label: z.string().min(1).max(128),
    max_turns: z.literal(10),
    timeout_seconds: z.literal(130),
    scope: z.object({
        allowed_paths: z.tuple([z.literal('units.py')]),
        max_changed_files: z.literal(1),
        max_changed_bytes: z.literal(8192),
        require_git_worktree: z.literal(true)
    }).strict()
}).strict();

const candidate = z.object({
    operation: z.literal('execute'), status: z.literal('completed'), exit_code: z.literal(0),
    task_label: z.string(), cwd: z.string(), invocation_id: z.string().min(1),
    envelope: z.object({ invocation_id: z.string(), task_id: z.null() }),
    warnings: z.tuple([]), truncated: z.literal(false),
    changes: z.object({
        changed_files: z.literal(1), modified: z.tuple([z.literal('units.py')]),
        created: z.tuple([]), deleted: z.tuple([]), changed_bytes: z.number().int().min(0).max(8192)
    })
});

export async function execute(file, root, service, signal) {
    let fd;
    try {
        const task = spec.parse(JSON.parse(readFileSync(file, 'utf8')));
        if (task.cwd !== root) return false;
        // Reserve before invoking. An empty file consumes the attempt without permitting review.
        fd = openSync(join(dirname(file), 'outcome.json'), 'wx', 0o600);
        signal.throwIfAborted();
        const data = candidate.parse(await service.invoke('execute', { ...task, signal }));
        if (signal.aborted || data.task_label !== task.task_label || data.cwd !== task.cwd ||
            data.invocation_id !== data.envelope.invocation_id) return false;
        writeFileSync(fd, JSON.stringify({ task_label: task.task_label, invocation_id: data.invocation_id }));
        return true;
    } catch {
        // Never forward provider output or error text into the waking turn.
        return false;
    } finally {
        if (fd !== undefined) closeSync(fd);
    }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    const file = process.argv[2];
    const root = process.env.WORKBUDDY_ALLOWED_ROOTS;
    // Bridge normally falls back to other CLI installations. Only the private
    // wrapper generated for this attempt checks and consumes our write permit.
    const capabilityCache = {
        get(executable, probe) {
            if (executable !== join(dirname(file), 'bin', 'codebuddy')) throw new Error('Unbound worker');
            return probe(executable);
        }
    };
    const controller = new AbortController();
    process.once('SIGTERM', () => controller.abort());
    const service = new WorkBuddyService([root], undefined, { capabilityCache });
    process.exitCode = await execute(file, root, service, controller.signal) ? 0 : 1;
}
