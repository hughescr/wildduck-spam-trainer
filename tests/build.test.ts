import { afterAll, expect, test } from 'bun:test';
import { cpSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sha256Hex } from '../scripts/cfn-template';

const root = join(import.meta.dir, '..');
const scratch = mkdtempSync(join(tmpdir(), 'build-test-'));
afterAll(() => { rmSync(scratch, { recursive: true, force: true }); });

test('the same source gives the same zip, whatever the umask, time zone and time of the build are', () => {
    for (const path of ['src', 'scripts', 'package.json', 'tsconfig.json']) { cpSync(join(root, path), join(scratch, path), { recursive: true }); }
    symlinkSync(join(root, 'node_modules'), join(scratch, 'node_modules'));
    const build = (umask: string, zone: string) => {
        const result = Bun.spawnSync(['sh', '-c', `umask ${umask} && exec "$0" scripts/build.ts`, process.execPath], { cwd: scratch, env: { ...process.env, TZ: zone } });
        expect({ code: result.exitCode, err: result.stderr.toString() }).toEqual({ code: 0, err: '' });
        expect(statSync(join(scratch, 'dist', 'handler.mjs'))).toMatchObject({ mtimeMs: Date.UTC(2000, 0, 1) });
        expect(statSync(join(scratch, 'dist', 'handler.mjs')).mode & 0o777).toBe(0o644);
        return sha256Hex(readFileSync(join(scratch, 'dist', 'function.zip')));
    };
    expect(build('077', 'Asia/Tokyo')).toBe(build('022', 'America/Los_Angeles'));
});
