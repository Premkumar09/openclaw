import { describe, it, expect, beforeEach, afterEach, jest } from '@jest/globals';
import { runExecProcess, type ExecProcessHandle } from './bash-tools.exec-core.js';
import type { ProcessSession } from './bash-process-registry.js';

describe('bash-tools.exec-core', () => {
  describe('runExecProcess', () => {
    it('should execute simple command successfully', async () => {
      const handle = await runExecProcess({
        command: 'echo "hello world"',
        workdir: process.cwd(),
        env: {},
        usePty: false,
        warnings: [],
        maxOutput: 10000,
        pendingMaxOutput: 5000,
        notifyOnExit: false,
        timeoutSec: 5,
      });

      expect(handle.session).toBeDefined();
      expect(handle.startedAt).toBeGreaterThan(0);
      expect(handle.pid).toBeGreaterThan(0);

      const outcome = await handle.promise;
      expect(outcome.status).toBe('completed');
      expect(outcome.exitCode).toBe(0);
      expect(outcome.aggregated).toContain('hello world');
    });

    it('should handle command failure', async () => {
      const handle = await runExecProcess({
        command: 'exit 1',
        workdir: process.cwd(),
        env: {},
        usePty: false,
        warnings: [],
        maxOutput: 10000,
        pendingMaxOutput: 5000,
        notifyOnExit: false,
        timeoutSec: 5,
      });

      const outcome = await handle.promise;
      expect(outcome.status).toBe('failed');
      expect(outcome.exitCode).toBe(1);
      expect(outcome.reason).toContain('exited with code 1');
    });

    it('should timeout long-running commands', async () => {
      const handle = await runExecProcess({
        command: 'sleep 10',
        workdir: process.cwd(),
        env: {},
        usePty: false,
        warnings: [],
        maxOutput: 10000,
        pendingMaxOutput: 5000,
        notifyOnExit: false,
        timeoutSec: 1,
      });

      const outcome = await handle.promise;
      expect(outcome.status).toBe('failed');
      expect(outcome.timedOut).toBe(true);
      expect(outcome.reason).toContain('timed out after 1 seconds');
    });

    it('should kill process when kill() is called', async () => {
      const handle = await runExecProcess({
        command: 'sleep 30',
        workdir: process.cwd(),
        env: {},
        usePty: false,
        warnings: [],
        maxOutput: 10000,
        pendingMaxOutput: 5000,
        notifyOnExit: false,
        timeoutSec: 60,
      });

      // Kill after 100ms
      setTimeout(() => handle.kill(), 100);

      const outcome = await handle.promise;
      expect(outcome.status).toBe('failed');
      expect(outcome.exitSignal).toBeTruthy();
    });

    it('should capture stdout and stderr', async () => {
      const handle = await runExecProcess({
        command: 'echo "stdout message" && echo "stderr message" >&2',
        workdir: process.cwd(),
        env: {},
        usePty: false,
        warnings: [],
        maxOutput: 10000,
        pendingMaxOutput: 5000,
        notifyOnExit: false,
        timeoutSec: 5,
      });

      const outcome = await handle.promise;
      expect(outcome.aggregated).toContain('stdout message');
      expect(outcome.aggregated).toContain('stderr message');
    });

    it('should call onUpdate callback during execution', async () => {
      const updates: string[] = [];
      
      const handle = await runExecProcess({
        command: 'echo "line1" && sleep 0.1 && echo "line2"',
        workdir: process.cwd(),
        env: {},
        usePty: false,
        warnings: [],
        maxOutput: 10000,
        pendingMaxOutput: 5000,
        notifyOnExit: false,
        timeoutSec: 5,
        onUpdate: (result) => {
          if (result.details.status === 'running') {
            updates.push(result.content[0]?.text || '');
          }
        },
      });

      await handle.promise;
      expect(updates.length).toBeGreaterThan(0);
    });

    it('should handle PTY fallback on failure', async () => {
      const warnings: string[] = [];
      
      const handle = await runExecProcess({
        command: 'echo "test"',
        workdir: process.cwd(),
        env: {},
        usePty: true, // Request PTY (may fallback)
        warnings,
        maxOutput: 10000,
        pendingMaxOutput: 5000,
        notifyOnExit: false,
        timeoutSec: 5,
      });

      const outcome = await handle.promise;
      expect(outcome.status).toBe('completed');
      // May have PTY fallback warning
    });

    it('should pass environment variables to command', async () => {
      const handle = await runExecProcess({
        command: 'echo $TEST_VAR',
        workdir: process.cwd(),
        env: { TEST_VAR: 'test_value_123' },
        usePty: false,
        warnings: [],
        maxOutput: 10000,
        pendingMaxOutput: 5000,
        notifyOnExit: false,
        timeoutSec: 5,
      });

      const outcome = await handle.promise;
      expect(outcome.aggregated).toContain('test_value_123');
    });

    it('should respect maxOutput limit', async () => {
      const handle = await runExecProcess({
        command: 'for i in {1..1000}; do echo "line $i"; done',
        workdir: process.cwd(),
        env: {},
        usePty: false,
        warnings: [],
        maxOutput: 500, // Small limit
        pendingMaxOutput: 250,
        notifyOnExit: false,
        timeoutSec: 5,
      });

      const outcome = await handle.promise;
      expect(outcome.aggregated.length).toBeLessThanOrEqual(600); // Some buffer
    });
  });
});
