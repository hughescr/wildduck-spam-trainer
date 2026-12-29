import { describe, expect, test } from 'bun:test';
import assert from 'node:assert/strict';
import { BlockList, isIP } from 'node:net';

const verifySource = await Bun.file('scripts/verify-deployment.mjs').text();
const template = Bun.YAML.parse(await Bun.file('infra/app.yml').text()) as { Resources: { ViewerRequestFunction: { Properties: { FunctionCode: string } } } };
const environment = {
    TRAINING_PROXY_KEY_PARAMETER: '/wildduck-spam-trainer/prod/training-proxy-key',
    ORIGIN_VERIFY_SECRET_ID: 'wildduck-spam-trainer/prod/origin-verify-key',
};

type ViewerEvent = { viewer: { ip: string }; request: { method: string; uri: string } };
type ViewerResult = { statusCode?: number; method?: string; uri?: string };
interface VerifyOptions {
    allowlist?: string;
    healthBody?: string;
    networkError?: boolean;
    awsError?: boolean;
    testError?: boolean;
    malformedOutput?: boolean;
    rejectAllowed?: boolean;
    acceptDenied?: boolean;
    /** A stack output that is absent. */
    withoutOutput?: string;
}
const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor as new (...args: string[]) => (...args: unknown[]) => Promise<void>;

async function runVerify(options: VerifyOptions = {}) {
    const allowlist = options.allowlist ?? '192.0.2.1,2001:db8::1,::ffff:192.0.2.2,010.000.000.001';
    const functionCode = template.Resources.ViewerRequestFunction.Properties.FunctionCode.replaceAll('<<AllowedSourceIps>>', () => allowlist);
    const handler = new Function(`${functionCode}\nreturn handler;`)() as (event: ViewerEvent) => ViewerResult;
    const tested: string[] = [];
    const calls: string[][] = [];
    const logs: string[] = [];
    let healthAttempts = 0;
    let fetchCount = 0;
    const aws = (command: string, args: string[], config: unknown) => {
        expect(command).toBe('aws');
        expect(config).toMatchObject({ stdio: ['pipe', 'pipe', 'pipe'] });
        calls.push(args);
        if (options.awsError) { throw new Error('PRIVATE_AWS_ERROR'); }
        const operation = args[1];
        let result: unknown;
        switch (operation) {
            case 'get-function-configuration':
                result = { Runtime: 'nodejs26.x', Architectures: ['arm64'], MemorySize: 1024, Timeout: 25, Description: 'wildduck-spam-trainer 0.0.0', Environment: { Variables: { TRAINING_PROXY_KEY_PARAMETER: environment.TRAINING_PROXY_KEY_PARAMETER, ORIGIN_VERIFY_SECRET_ID: environment.ORIGIN_VERIFY_SECRET_ID } } };
                break;
            case 'get-function-concurrency': result = { ReservedConcurrentExecutions: 5 }; break;
            case 'get-function-url-config': result = { AuthType: 'NONE', FunctionUrl: 'https://direct.example/' }; break;
            case 'describe-stacks':
                result = { Stacks: [{ Outputs: Object.entries({ PublicWebhookUrl: 'https://public.example/hooks/wildduck', DistributionId: 'distribution-id', DistributionDomainName: 'distribution.example', WebhookLambdaFunctionUrl: 'https://direct.example/' }).filter(([name]) => name !== options.withoutOutput).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue })) }] };
                break;
            case 'get-parameter':
                expect(args).toContain('/wildduck-spam-trainer/prod/allowed-source-ips');
                result = { Parameter: { Value: allowlist } };
                break;
            case 'describe-function':
                expect(args).toContain('wildduck-spam-trainer-prod-viewer-request');
                expect(args[args.indexOf('--stage') + 1]).toBe('LIVE');
                result = { ETag: 'live-version' };
                break;
            case 'test-function': {
                expect(args[args.indexOf('--stage') + 1]).toBe('LIVE');
                expect(args[args.indexOf('--if-match') + 1]).toBe('live-version');
                expect(args[args.indexOf('--cli-binary-format') + 1]).toBe('base64');
                const event = JSON.parse(Buffer.from(args[args.indexOf('--event-object') + 1] ?? '', 'base64').toString()) as ViewerEvent;
                expect(event.request).toMatchObject({ method: 'POST', uri: '/hooks/wildduck' });
                tested.push(event.viewer.ip);
                let output = handler(event);
                if (options.rejectAllowed) { output = { statusCode: 403 }; }
                if (options.acceptDenied) { output = event.request; }
                result = { TestResult: { FunctionErrorMessage: options.testError ? 'PRIVATE_FUNCTION_ERROR' : '', FunctionExecutionLogs: ['PRIVATE_FUNCTION_LOG'], FunctionOutput: options.malformedOutput ? 'PRIVATE_INVALID_OUTPUT' : JSON.stringify(output.statusCode === undefined ? { request: output } : { response: output }) } };
                break;
            }
            default: throw new Error(`Unexpected mock AWS operation ${operation}`);
        }
        return JSON.stringify(result);
    };
    const fetch = (url: URL | string) => {
        fetchCount += 1;
        const parsed = new URL(url);
        if (parsed.hostname === 'direct.example') { return Promise.resolve(new Response('{"error":"forbidden"}', { status: 403 })); }
        if (parsed.pathname === '/healthz') {
            healthAttempts += 1;
            if (healthAttempts === 1 && options.networkError) { throw new Error('PRIVATE_NETWORK_ERROR'); }
            return Promise.resolve(new Response(healthAttempts === 1 && options.healthBody !== undefined ? options.healthBody : '{"service":"wildduck-spam-trainer","version":"0.0.0","status":"ok"}'));
        }
        return Promise.resolve(new Response('', { status: parsed.pathname === '/readyz' ? 503 : 403 }));
    };
    const source = verifySource.replace(/^import .*;\n/gm, '').replaceAll('import.meta.url', '"file:///mock/scripts/verify-deployment.mjs"');
    const run = new AsyncFunction('execFileSync', 'randomBytes', 'readFile', 'sleep', 'assert', 'BlockList', 'isIP', 'fetch', 'process', source);
    let error: string | undefined;
    try {
        await run(aws, () => Buffer.alloc(48), async () => '{"version":"0.0.0"}', async () => {}, assert, BlockList, isIP, fetch, { env: environment, stdout: { write: (message: string) => logs.push(message) } });
    } catch (failure) {
        error = failure instanceof Error ? failure.message : 'unexpected failure';
    }
    return { error, tested, calls, logs: logs.join(''), healthAttempts, fetchCount };
}

describe('post-deploy verification with mocked AWS and HTTP', () => {
    test('tests every SSM address and a semantically non-listed address using LIVE TestFunction without extra HTTP requests', async () => {
        const result = await runVerify();
        expect(result.error).toBeUndefined();
        expect(result.tested).toEqual(['192.0.2.1', '2001:db8::1', '::ffff:192.0.2.2', '010.000.000.001', '192.0.2.3']);
        expect(result.fetchCount).toBe(6);
        expect(result.logs).toContain('all allowlisted webhook POSTs accepted; non-allowlisted POST rejected with HTTP 403');
        expect(result.logs).not.toContain('PRIVATE_');
        expect(result.logs).not.toContain('192.0.2.');
    });

    test('finds a rejected probe even when the first 50 candidates are allowlisted', async () => {
        const result = await runVerify({ allowlist: Array.from({ length: 50 }, (_, index) => `192.0.2.${index + 1}`).join(',') });
        expect(result.error).toBeUndefined();
        expect(result.tested).toHaveLength(51);
        expect(result.tested.at(-1)).toBe('192.0.2.51');
    });

    test.each<[string, VerifyOptions, string]>([
        ['a rejected allowlisted request', { rejectAllowed: true }, 'LIVE viewer function rejected an allowlisted webhook POST'],
        ['an accepted outsider', { acceptDenied: true }, 'LIVE viewer function must reject a non-allowlisted webhook POST'],
        ['a function error', { testError: true }, 'LIVE viewer function test failed'],
        ['malformed output', { malformedOutput: true }, 'Invalid LIVE viewer function test output'],
        ['a failure of AWS', { awsError: true }, 'AWS verification request failed'],
        ['a malformed allowlist', { allowlist: 'not-an-ip' }, 'Invalid source-IP allowlist'],
        ['an allowlist entry that is no address', { allowlist: '192.0.2.1,deadbeef' }, 'Invalid source-IP allowlist address'],
    ])('fails on %s with a fixed message, without leaking anything', async (_label, options, message) => {
        const result = await runVerify(options);
        expect(result.error).toBe(message);
        expect(result.logs).toBe('');
        expect(result.fetchCount).toBe(0);
    });

    test.each(['WebhookLambdaFunctionUrl', 'PublicWebhookUrl', 'DistributionId', 'DistributionDomainName'])('fails without the stack output %s', async (withoutOutput) => {
        const result = await runVerify({ withoutOutput });
        expect(result.error).toBe(`Stack output ${withoutOutput} is missing`);
        expect(result.fetchCount).toBe(0);
    });

    test('JSON null, arrays, primitives and invalid JSON are failed health checks, not network errors', async () => {
        for (const healthBody of ['null', '[]', '42', '"PRIVATE_BODY"', 'PRIVATE_INVALID_JSON']) {
            const result = await runVerify({ healthBody });
            expect(result.error).toBeUndefined();
            expect(result.healthAttempts).toBe(2);
            expect(result.logs).toContain('HTTP 200 with an unexpected body');
            expect(result.logs).not.toContain('network error');
            expect(result.logs).not.toContain('PRIVATE_');
        }
    });

    test('network errors are fixed messages without exception details', async () => {
        const result = await runVerify({ networkError: true });
        expect(result.error).toBeUndefined();
        expect(result.logs).toContain('network error');
        expect(result.logs).not.toContain('PRIVATE_');
    });
});
