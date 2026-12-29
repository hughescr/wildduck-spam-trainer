import { afterAll, describe, expect, test } from 'bun:test';
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { type AwsResult, main } from '../scripts/cfn-deploy';
import { renderTakeover } from '../scripts/cfn-equivalence';
import { artifactKey, at, EDGE_SETTINGS, type JsonObject, readSettings, render, RESOURCE_TYPES, serialize, sha256Hex } from '../scripts/cfn-template';

/** scripts/cfn-deploy.ts against a fake AWS CLI and a fake clock: no network, no AWS, no waiting. */
const root = join(import.meta.dir, '..');
const scratch = mkdtempSync(join(tmpdir(), 'cfn-deploy-test-'));
afterAll(() => { rmSync(scratch, { recursive: true, force: true }); });

const ACCOUNT = '111122223333';
const BUCKET = 'wildduck-spam-trainer-artifacts-example';
const ENV: Record<string, string> = {
    AWS_DEPLOYMENT_BUCKET_NAME: BUCKET, AWS_EXECUTION_ROLE_ARN: `arn:aws:iam::${ACCOUNT}:role/wildduck-spam-trainer-prod-execution`,
    TRAINING_PROXY_KEY_PARAMETER: '/wildduck-spam-trainer/prod/training-proxy-key', ORIGIN_VERIFY_SECRET_ID: 'wildduck-spam-trainer/prod/origin-verify-key',
};
const SETTINGS = readSettings(ENV);
/** The edge settings in SSM and in the fixture: documentation addresses. */
const EDGE = { allowedSourceIps: '192.0.2.10,2001:db8::a11:10', rotationSerial: '1' };
const OTHER_IPS = '198.51.100.7,2001:db8::beef';
/** Parts of every address above, and of lines of the viewer function: none may ever be printed. */
const PRIVATE = ['192.0.2.', '198.51.100.', '2001:db8', 'ALLOWED_SOURCE_IPS =', 'function normalizeV4', 'belt and braces'];
const STACK_ID = `arn:aws:cloudformation:us-west-2:${ACCOUNT}:stack/wildduck-spam-trainer-prod/11111111-2222-3333-4444-555555555555`;
/** The fake fills in the name that this run gave its change set. */
const CHANGE_SET = `arn:aws:cloudformation:us-west-2:${ACCOUNT}:changeSet/THIS SET/1`;
const TAGS = [{ Key: 'STAGE', Value: 'prod' }, { Key: 'Service', Value: 'wildduck-spam-trainer' }, { Key: 'Project', Value: 'Email' }];
const EMPTY = 'The submitted information didn\'t contain changes. Submit different information to create a change set.';
const liveFile = join(import.meta.dir, 'fixtures', 'live-template.json');

const zipFile = join(scratch, 'function.zip');
const ZIP = 'zip bytes';
const ZIP_SHA = sha256Hex(ZIP);
const VERSION = '9.8.7';
const renderWith = (edge: Partial<typeof EDGE> = {}, sha = ZIP_SHA, version = VERSION) => render(SETTINGS, { ...EDGE, ...edge }, { key: artifactKey(sha), version });
const TEMPLATE = serialize(renderWith());
/** What the live stack runs in most tests: another zip. */
const OLD_SHA = '0'.repeat(64);
writeFileSync(zipFile, ZIP);
const files = (over: Record<string, string> = {}) => Object.entries({ '--zip': zipFile, '--zip-sha256': ZIP_SHA, ...over }).flat();

const OUTPUTS: Record<string, string> = {
    WebhookLambdaFunctionUrl: 'https://abc.lambda-url.us-west-2.on.aws/', PublicWebhookUrl: 'https://public.example/hooks/wildduck', DistributionId: 'E123', DistributionDomainName: 'd1.cloudfront.net',
};
const outputs = (over: Record<string, string | undefined> = {}) => Object.entries({ ...OUTPUTS, ...over }).filter(([, value]) => value !== undefined).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue }));
const stack = (over: JsonObject = {}): JsonObject => ({ Stacks: [{ StackId: STACK_ID, StackName: 'wildduck-spam-trainer-prod', StackStatus: 'UPDATE_COMPLETE', Tags: TAGS, Outputs: outputs(), ...over }] });
const legacyStack = stack({ Outputs: outputs({ ServerlessDeploymentBucketName: BUCKET }) });

const direct = (Name: string): JsonObject => ({ Target: { Attribute: 'Properties', Name, RequiresRecreation: 'Never' }, Evaluation: 'Static', ChangeSource: 'DirectModification' });
const caused = (Name: string, CausingEntity: string): JsonObject => ({ Target: { Attribute: 'Properties', Name }, Evaluation: 'Dynamic', ChangeSource: 'ResourceAttribute', CausingEntity });
const modify = (LogicalResourceId: string, ResourceType: string, Details: JsonObject[], Replacement = 'False'): JsonObject => ({ Type: 'Resource', ResourceChange: { Action: 'Modify', LogicalResourceId, ResourceType, Replacement, Scope: ['Properties'], Details } });
const codeChange = modify('WebhookLambdaFunction', 'AWS::Lambda::Function', [direct('Code'), direct('Description')]);
const urlChange = modify('WebhookLambdaFunctionUrl', 'AWS::Lambda::Url', [caused('TargetFunctionArn', 'WebhookLambdaFunction.Arn')], 'Conditional');
const viewerChange = modify('ViewerRequestFunction', 'AWS::CloudFront::Function', [direct('FunctionCode')]);
const serialChange = modify('PublicDistribution', 'AWS::CloudFront::Distribution', [direct('DistributionConfig')]);
const removal = { Type: 'Resource', ResourceChange: { Action: 'Remove', LogicalResourceId: 'PublicDnsA', ResourceType: 'AWS::Route53::RecordSet', PolicyAction: 'Delete' } };
const changeSet = (over: JsonObject = {}): JsonObject => ({ ChangeSetId: CHANGE_SET, StackId: STACK_ID, Status: 'CREATE_COMPLETE', ExecutionStatus: 'AVAILABLE', Tags: TAGS, Changes: [codeChange, urlChange], ...over });

type Reply = JsonObject | { fail: string } | { timeout: true };
/** The answers to one aws operation, in order; the last one repeats. */
type Script = Record<string, Reply[]>;
/** CloudFormation's answer when a change set would change nothing, and the live template for which that is right. */
const noChange = (StatusReason = EMPTY): Script => ({ 'cloudformation describe-change-set': [changeSet({ Status: 'FAILED', ExecutionStatus: 'UNAVAILABLE', StatusReason, Changes: [] })] });
const live = (...bodies: unknown[]): Script => ({ 'cloudformation get-template': bodies.map(TemplateBody => ({ TemplateBody })) });
const upToDate = live(JSON.parse(TEMPLATE));
/** An event of the update that this run started; the fake fills in its request token. */
const stackEvent = (status: string, over: JsonObject = {}): JsonObject => ({ PhysicalResourceId: STACK_ID, LogicalResourceId: 'wildduck-spam-trainer-prod', ResourceStatus: status, ClientRequestToken: 'THIS RUN', ...over });
const events = (...list: JsonObject[]): JsonObject => ({ StackEvents: list });
const happy: Script = {
    'sts get-caller-identity': [{ Account: ACCOUNT }],
    'cloudformation describe-stacks': [stack()],
    ...live(renderWith({}, OLD_SHA)),
    'cloudformation create-change-set': [{ Id: CHANGE_SET, StackId: STACK_ID }],
    'cloudformation describe-change-set': [changeSet({ Status: 'CREATE_IN_PROGRESS', ExecutionStatus: 'UNAVAILABLE' }), changeSet()],
    'cloudformation delete-change-set': [{}],
    'cloudformation execute-change-set': [{}],
    'cloudformation describe-stack-events': [events(stackEvent('UPDATE_IN_PROGRESS')), events(stackEvent('UPDATE_COMPLETE'), stackEvent('UPDATE_IN_PROGRESS'))],
    's3api put-object': [{}],
};
const COMMIT = 'c'.repeat(40);
const stored: Script = { 's3api get-object': [{ Metadata: { version: '1.2.3', commit: COMMIT } }] };

/** The value of a flag that the call must have. */
function flag(args: readonly string[], name: string): string {
    const value = args.includes(name) ? args[args.indexOf(name) + 1] : undefined;
    if (!value || value.startsWith('--')) { throw new Error(`aws ${args.slice(0, 2).join(' ')} was called without a value for ${name}`); }
    return value;
}

/** What SSM answers for the two edge settings: a value, or a complete reply. */
interface Ssm { allowlist?: unknown; serial?: unknown; reply?: Reply }

async function deploy(argv: string[], script: Script = {}, { env = ENV, bytes = ZIP, ssm = {} }: { env?: Record<string, string>; bytes?: string; ssm?: Ssm } = {}) {
    const answers: Script = { ...happy, ...script };
    const seen: Record<string, number> = {};
    const calls: string[][] = [];
    const out: string[] = [];
    const err: string[] = [];
    let clock = 0;
    let requestToken = '';
    let changeSetName = '';
    let template = '';
    const answer = (operation: string, args: readonly string[]): Reply => {
        if (operation === 'ssm get-parameter') {
            const name = flag(args, '--name');
            if (name === EDGE_SETTINGS.allowedSourceIps.parameter) { return ssm.reply ?? { Parameter: { Value: 'allowlist' in ssm ? ssm.allowlist : EDGE.allowedSourceIps } }; }
            if (name === EDGE_SETTINGS.rotationSerial.parameter) { return { Parameter: { Value: 'serial' in ssm ? ssm.serial : EDGE.rotationSerial } }; }
        }
        const replies = answers[operation];
        if (!replies) { throw new Error(`unexpected aws call: ${args.join(' ')}`); }
        const index = seen[operation] ?? 0;
        seen[operation] = index + 1;
        return replies[Math.min(index, replies.length - 1)] ?? {};
    };
    const code = await main(argv, {
        aws: (args): Promise<AwsResult> => {
            calls.push([...args]);
            const operation = args.slice(0, 2).join(' ');
            const reply = answer(operation, args);
            if (operation === 'cloudformation execute-change-set') { requestToken = flag(args, '--client-request-token'); }
            if (operation === 'cloudformation create-change-set') {
                changeSetName = flag(args, '--change-set-name');
                const file = /^file:\/\/(\/.*)$/u.exec(flag(args, '--template-body'))?.[1];
                if (file === undefined) { throw new Error('the template was not passed as a file'); }
                // Read now, as aws does: the file is gone after the run.
                template = readFileSync(file, 'utf8');
                expect([dirname(file), file].map(path => statSync(path).mode & 0o777)).toEqual([0o700, 0o600]);
            }
            if ('timeout' in reply) { return Promise.resolve({ code: 137, stdout: '', stderr: '', timedOut: true }); }
            if (typeof reply.fail === 'string') { return Promise.resolve({ code: 254, stdout: '', stderr: reply.fail, timedOut: false }); }
            if (operation === 's3api get-object') { writeFileSync(args.at(-1) ?? '', bytes); }
            return Promise.resolve({ code: 0, stdout: JSON.stringify(reply).replaceAll('THIS RUN', requestToken).replaceAll('THIS SET', changeSetName), stderr: '', timedOut: false });
        },
        now: () => clock,
        sleep: (ms) => { clock += ms; return Promise.resolve(); },
        out: (line) => { out.push(line); },
        err: (line) => { err.push(line); },
        env,
        release: () => ({ version: VERSION, commit: 'abc123' }),
    });
    // Other processes can read the arguments of aws, and everyone who may read the workflow run its output.
    for (const text of [...calls.flat(), ...out, ...err]) {
        for (const secret of PRIVATE) { expect(text.toLowerCase()).not.toContain(secret.toLowerCase()); }
    }
    // No run may ask CloudFormation to import resources.
    expect(calls.flat().filter(argument => /import/iu.test(argument))).toEqual([]);
    const operations = calls.map(args => args[1] ?? '');
    const argument = (operation: string, name: string) => flag(calls.find(entry => entry[1] === operation) ?? [], name);
    return { code, out: out.join('\n'), err: err.join('\n'), calls, operations, argument, template };
}
type Run = Awaited<ReturnType<typeof deploy>>;
/** The change set was made and deleted, and nothing was uploaded or executed. */
const expectDiscarded = (run: Run) => {
    expect(run.operations).toContain('create-change-set');
    expect(run.operations).not.toContain('execute-change-set');
    expect(run.operations).not.toContain('put-object');
    expect(run.operations.at(-1)).toBe('delete-change-set');
};
/** Refused for this reason after the change set was made. */
const expectRefused = (run: Run, reason: string) => {
    expect(run.err).toContain(reason);
    expect(run.code).toBe(1);
    expectDiscarded(run);
};
/** Refused for this reason before there was a change set. */
const expectRefusedEarly = (run: Run, reason: string) => {
    expect(run.err).toContain(reason);
    expect(run.code).toBe(1);
    expect(run.operations).not.toContain('create-change-set');
    expect(run.operations).not.toContain('put-object');
};
/** Accepted with this verdict, without an execution. */
const expectAccepted = (run: Run, verdict: string) => {
    expect({ code: run.code, err: run.err }).toEqual({ code: 0, err: '' });
    expect(run.out).toContain(verdict);
    expectDiscarded(run);
};
const expectDeployed = (run: Run) => {
    expect({ code: run.code, err: run.err }).toEqual({ code: 0, err: '' });
    expect(run.operations).toContain('execute-change-set');
};

describe('a deployment', () => {
    test('sends the template rendered for the verified zip, uploads that zip under its digest, and executes the change set that it checked', async () => {
        const run = await deploy(files());
        expectDeployed(run);
        expect(run.operations).toEqual([
            'get-caller-identity', 'get-parameter', 'get-parameter', 'describe-stacks', 'get-template', 'create-change-set', 'describe-change-set', 'describe-change-set',
            'describe-stacks', 'get-template', 'put-object', 'execute-change-set', 'describe-stack-events', 'describe-stack-events', 'describe-stacks',
        ]);
        expect(run.template).toBe(TEMPLATE);
        expect(existsSync(run.argument('create-change-set', '--template-body').slice('file://'.length))).toBe(false);
        expect(run.argument('create-change-set', '--stack-name')).toBe(STACK_ID);
        expect(run.argument('create-change-set', '--change-set-type')).toBe('UPDATE');
        // The deploy role may tag only change sets of this name.
        expect(run.argument('create-change-set', '--change-set-name')).toStartWith('deploy-');
        expect(JSON.parse(run.argument('create-change-set', '--tags'))).toEqual([{ Key: 'Project', Value: 'Email' }, { Key: 'Service', Value: 'wildduck-spam-trainer' }, { Key: 'STAGE', Value: 'prod' }]);
        // Without this declaration the deploy role may not create a change set.
        const create = run.calls.find(args => args[1] === 'create-change-set') ?? [];
        const types = create.slice(create.indexOf('--resource-types') + 1);
        expect(types.slice(0, types.findIndex(argument => argument.startsWith('--')))).toEqual([...RESOURCE_TYPES]);
        expect(run.argument('put-object', '--key')).toBe(`serverless/wildduck-spam-trainer/prod/sha256/${ZIP_SHA}.zip`);
        expect(Buffer.from(run.argument('put-object', '--checksum-sha256'), 'base64').toString('hex')).toBe(ZIP_SHA);
        expect(run.argument('put-object', '--body')).toBe(zipFile);
        expect(run.argument('put-object', '--metadata')).toBe('version=9.8.7,commit=abc123');
        expect(run.argument('put-object', '--if-none-match')).toBe('*');
        expect(run.argument('execute-change-set', '--change-set-name')).toBe(CHANGE_SET.replace('THIS SET', run.argument('create-change-set', '--change-set-name')));
        // The token identifies this update's own events, so no two runs may share one.
        expect((await deploy(files())).argument('execute-change-set', '--client-request-token')).not.toBe(run.argument('execute-change-set', '--client-request-token'));
    });

    test('a zip that is already stored is verified, not overwritten', async () => {
        const exists = { fail: 'An error occurred (PreconditionFailed) when calling the PutObject operation: At least one of the pre-conditions you specified did not hold' };
        const script = { 's3api put-object': [exists], 's3api get-object': [{ Metadata: { version: VERSION } }] };
        const run = await deploy(files(), script);
        expectDeployed(run);
        expect(run.argument('get-object', '--key')).toBe(artifactKey(ZIP_SHA));
        expect(run.operations.indexOf('get-object')).toBeLessThan(run.operations.indexOf('execute-change-set'));
        // The usual reason: an earlier deploy of the same zip was rolled back.
        const rolledBack = stack({ StackStatus: 'UPDATE_ROLLBACK_COMPLETE' });
        expectDeployed(await deploy(files(), { ...script, 'cloudformation describe-stacks': [rolledBack, rolledBack, stack()] }));
        for (const [damaged, reason] of [
            [await deploy(files(), script, { bytes: 'other bytes' }), 'does not have the sha256 in its name'],
            [await deploy(files(), { ...script, ...stored }), 'the same zip is already stored as version 1.2.3, not 9.8.7'],
        ] as const) {
            expect(damaged.code).toBe(1);
            expect(damaged.err).toContain(reason);
            expect(damaged.operations).not.toContain('execute-change-set');
            expect(damaged.operations.at(-1)).toBe('delete-change-set');
        }
    });

    const changed = 'the stack changed while this deployment was being checked: ';
    test.each<[string, { stack?: JsonObject; template?: unknown }, string]>([
        ['a later update', { stack: stack({ LastUpdatedTime: '2026-12-28T00:00:00Z' }) }, `${changed}LastUpdatedTime is added`],
        ['an update in progress', { stack: stack({ StackStatus: 'UPDATE_IN_PROGRESS' }) }, 'the stack is UPDATE_IN_PROGRESS'],
        ['a service role', { stack: stack({ RoleARN: 'arn:aws:iam::111122223333:role/x' }) }, 'service role'],
        ['other tags', { stack: stack({ Tags: [] }) }, 'tags are not the expected ones'],
        ['the legacy output', { stack: legacyStack }, `${changed}Outputs.ServerlessDeploymentBucketName is added`],
        ['another Function URL', { stack: stack({ Outputs: outputs({ WebhookLambdaFunctionUrl: 'https://new.example/' }) }) }, `${changed}Outputs.WebhookLambdaFunctionUrl differs`],
        ['another template', { template: renderWith({}, '1'.repeat(64)) }, `${changed}Template.Resources.WebhookLambdaFunction.Properties.Code.S3Key differs`],
        ['another allowlist', { template: renderWith({ allowedSourceIps: OTHER_IPS }, OLD_SHA) }, 'Template.Resources.ViewerRequestFunction.Properties.FunctionCode differs'],
    ])('stops when the stack has %s after its change set was checked, also when that would change nothing', async (_label, after, reason) => {
        for (const [script, before] of [[{}, renderWith({}, OLD_SHA)], [noChange(), JSON.parse(TEMPLATE)]] as const) {
            for (const argv of [files(), [...files(), '--plan']]) {
                const run = await deploy(argv, { ...script, 'cloudformation describe-stacks': [stack(), after.stack ?? stack()], ...live(before, after.template ?? before) });
                expectRefused(run, reason);
                expect(run.calls.filter(args => args[1] === 'describe-stacks').map(args => flag(args, '--stack-name'))).toEqual(['wildduck-spam-trainer-prod', STACK_ID]);
            }
        }
    });

    test('is refused when the change set lists no change although a resource differs', async () => {
        const listsNothing = { 'cloudformation describe-change-set': [changeSet({ Changes: undefined })] };
        expectRefused(await deploy(files(), listsNothing), 'lists no resource change');
        // Without a difference it is an update of the outputs or the Description only.
        expectDeployed(await deploy(files(), { ...listsNothing, ...upToDate }));
    });

    test('a plan whose change set cannot be deleted fails and names it', async () => {
        // Also when the change set turned out to be empty, with or without --plan.
        for (const [argv, script] of [[[...files(), '--plan'], {}], [[...files(), '--plan'], { ...noChange(), ...upToDate }], [files(), { ...noChange(), ...upToDate }]] as const) {
            const run = await deploy([...argv], { ...script, 'cloudformation delete-change-set': [{ fail: 'Throttling' }] });
            expect(run.code).toBe(1);
            expect(run.err).toContain(`could not delete the unexecuted change set ${run.argument('create-change-set', '--change-set-name')}`);
            expect(run.operations.filter(operation => operation === 'delete-change-set')).toHaveLength(1);
            expect(run.operations).not.toContain('execute-change-set');
        }
    });

    const notThisOne = 'create-change-set did not return this change set of this stack';
    test.each<[string, Reply, string]>([
        ['a lost answer', { timeout: true }, 'create-change-set timed out'], ['the answer of another change set', { Id: CHANGE_SET.replace('THIS SET', 'other'), StackId: STACK_ID }, notThisOne],
        ['the answer of another stack', { Id: CHANGE_SET, StackId: 'other' }, notThisOne],
    ])('%s to the creation stops it, and the change set is deleted by its name', async (_label, reply, reason) => {
        const run = await deploy(files(), { 'cloudformation create-change-set': [reply] });
        expectRefused(run, reason);
        expect(run.argument('delete-change-set', '--change-set-name')).toBe(run.argument('create-change-set', '--change-set-name'));
        expect(run.argument('delete-change-set', '--stack-name')).toBe(STACK_ID);
    });

    test('a repeated page token, or a later page of a change set that is no longer available, stops it', async () => {
        for (const [later, reason] of [[{ NextToken: 'two' }, 'repeated page token'], [{ ExecutionStatus: 'OBSOLETE' }, 'CREATE_COMPLETE/OBSOLETE'], [{ Tags: [] }, 'other tags than the ones sent']] as const) {
            expectRefused(await deploy(files(), { 'cloudformation describe-change-set': [changeSet({ NextToken: 'two' }), changeSet(later)] }), reason);
        }
    });

    test('--plan checks everything, deletes the change set and uploads nothing', async () => {
        expectAccepted(await deploy([...files(), '--plan']), 'Plan accepted');
        expectRefused(await deploy([...files(), '--plan'], { 'cloudformation describe-change-set': [changeSet({ Changes: [removal] })] }), 'the change set was refused');
    });

    test('without options it deploys dist/function.zip of the current directory', async () => {
        const checkout = mkdtempSync(join(scratch, 'manual-'));
        mkdirSync(join(checkout, 'dist'));
        const start = process.cwd();
        process.chdir(checkout);
        try {
            const missing = await deploy([]);
            expect(missing).toMatchObject({ code: 1, calls: [] });
            expect(missing.err).toContain('dist/function.zip');
            writeFileSync(join(checkout, 'dist', 'function.zip'), 'default zip');
            const run = await deploy([]);
            expectDeployed(run);
            expect(run.template).toBe(serialize(renderWith({}, sha256Hex('default zip'))));
            expect(run.argument('put-object', '--body')).toBe('dist/function.zip');
            expect(run.argument('put-object', '--key')).toBe(artifactKey(sha256Hex('default zip')));
            expectAccepted(await deploy(['--plan']), 'Plan accepted');
        } finally {
            process.chdir(start);
        }
    });

    test.each([EMPTY, 'No updates are to be performed.'])('deploying what is already live is a success: %s', async (reason) => {
        expectAccepted(await deploy(files(), { ...noChange(reason), ...upToDate }), 'Nothing to change');
    });

    test('an empty change set is an error when the live template has other code', async () => {
        expectRefused(await deploy(files(), noChange()), 'nothing to change, but the template changes a resource');
    });

    test('any other failed change set is an error', async () => {
        expectRefused(await deploy(files(), noChange(`Hook failed. ${EMPTY}`)), 'Hook failed');
    });

    test('a change set that never becomes ready is given up', async () => {
        expectRefused(await deploy(files(), { 'cloudformation describe-change-set': [changeSet({ Status: 'CREATE_PENDING' })] }), 'not ready in time');
    });

    test('reads every page: a refused change on the last page stops it', async () => {
        const run = await deploy(files(), { 'cloudformation describe-change-set': [changeSet({ NextToken: 'two' }), changeSet({ Changes: undefined, NextToken: 'three' }), changeSet({ Changes: [removal] })] });
        expect(run.out).toContain('REFUSED  Remove PublicDnsA');
        expect(run.calls.filter(args => args[1] === 'describe-change-set').map(args => args.at(-1))).toEqual(['--no-paginate', 'two', 'three']);
        expectRefused(run, 'the change set was refused');
    });

    test.each<[string, JsonObject, string]>([
        ['a list of changes that is not a list', { Changes: {} }, 'malformed page'], ['a null list of changes', { Changes: null }, 'malformed page'], ['a malformed page token', { NextToken: '' }, 'malformed or repeated page token'],
        ['another change set', { ChangeSetId: 'other' }, 'another change set or stack'], ['another stack', { StackId: 'other' }, 'another change set or stack'],
        ['other tags', { Tags: [] }, 'other tags than the ones sent'], ['an unavailable change set', { ExecutionStatus: 'OBSOLETE' }, 'CREATE_COMPLETE/OBSOLETE'],
    ])('refuses %s', async (_label, over, reason) => {
        expectRefused(await deploy(files(), { 'cloudformation describe-change-set': [changeSet(over)] }), reason);
    });

    test('a failed upload stops it before execution', async () => {
        const run = await deploy(files(), { 's3api put-object': [{ fail: 'An error occurred (BadDigest)' }] });
        expect(run.code).toBe(1);
        expect(run.err).toContain('could not store the zip: An error occurred (BadDigest)');
        expect(run.operations).not.toContain('execute-change-set');
        expect(run.operations.at(-1)).toBe('delete-change-set');
    });
});

describe('the edge settings', () => {
    test('are read from SSM once each, whatever the environment holds', async () => {
        const env = { ...ENV, ALLOWED_SOURCE_IPS: 'unvalidated\';code', ORIGIN_SECRET_ROTATION_SERIAL: 'unvalidated' };
        const run = await deploy(files(), { 'cloudformation describe-change-set': [changeSet({ Changes: [codeChange, urlChange, viewerChange, serialChange] })] }, { env, ssm: { allowlist: OTHER_IPS, serial: '123456789' } });
        expectDeployed(run);
        expect(run.template).toBe(serialize(renderWith({ allowedSourceIps: OTHER_IPS, rotationSerial: '123456789' })));
        expect(run.template).not.toContain('unvalidated');
        expect(run.calls.filter(args => args[0] === 'ssm').map(args => flag(args, '--name'))).toEqual(['/wildduck-spam-trainer/prod/allowed-source-ips', '/wildduck-spam-trainer/prod/origin-secret-rotation-serial']);
    });

    test('a changed allowlist or serial alone is a deployment', async () => {
        const running = live(JSON.parse(TEMPLATE));
        expectDeployed(await deploy(files(), { ...running, 'cloudformation describe-change-set': [changeSet({ Changes: [viewerChange] })] }, { ssm: { allowlist: OTHER_IPS } }));
        expectDeployed(await deploy(files(), { ...running, 'cloudformation describe-change-set': [changeSet({ Changes: [serialChange] })] }, { ssm: { serial: '2' } }));
        // Fifty entries, the most that the pattern accepts.
        expectDeployed(await deploy(files(), {}, { ssm: { allowlist: Array.from({ length: 50 }, () => '::1').join(',') } }));
    });

    const refusedFor = async (ssm: Ssm, message: string) => {
        for (const argv of [files(), [...files(), '--plan'], ['--artifact', ZIP_SHA], ['--takeover', liveFile]]) {
            const run = await deploy(argv, stored, { ssm });
            expect({ code: run.code, out: run.out, err: run.err }).toEqual({ code: 1, out: '', err: `cfn-deploy: ${message}` });
            expect(run.operations.every(operation => ['get-caller-identity', 'get-parameter'].includes(operation))).toBe(true);
        }
    };

    test('an allowlist with injection, a malformed value, an entry that is no address, a trailing newline, excess entries or another type is refused without disclosure', async () => {
        for (const allowlist of [
            'deadbeef', '1.2.3', `${EDGE.allowedSourceIps},deadbeef`, `192.0.2.256,${EDGE.allowedSourceIps}`,'1.2.3.4\';throw 1;//', '1.2.3.4\n', '1.2.3.4\r', '1.2.3.4, 5.6.7.8', '1.2.3.4/32', '', 'a'.repeat(46), Array.from({ length: 51 }, () => '::1').join(','), null, 123, 'UNCONFIGURED']) {
            await refusedFor({ allowlist }, 'Invalid or unreadable source-IP allowlist');
        }
    });

    test('an invalid serial and a failure of AWS are refused without disclosure', async () => {
        for (const serial of ['', '1234567890', '1\n', '-1', '1;code', null, 1]) { await refusedFor({ serial }, 'Invalid or unreadable origin rotation serial'); }
        for (const reply of [{ fail: `PRIVATE_AWS_ERROR ${EDGE.allowedSourceIps}` }, { timeout: true as const }, {}]) { await refusedFor({ reply }, 'Invalid or unreadable source-IP allowlist'); }
    });
});

describe('before any change set', () => {
    test.each<[string, Script, string]>([
        ['credentials of another account', { 'sts get-caller-identity': [{ Account: '999999999999' }] }, '999999999999'],
        ['a missing stack', { 'cloudformation describe-stacks': [{ fail: 'Stack with id wildduck-spam-trainer-prod does not exist' }] }, 'does not exist'],
        ['a stack in another region', { 'cloudformation describe-stacks': [stack({ StackId: STACK_ID.replace('us-west-2', 'eu-west-1') })] }, 'unexpected stack id'],
        ['a busy stack', { 'cloudformation describe-stacks': [stack({ StackStatus: 'UPDATE_IN_PROGRESS' })] }, 'UPDATE_IN_PROGRESS'],
        ['a failed creation', { 'cloudformation describe-stacks': [stack({ StackStatus: 'ROLLBACK_COMPLETE' })] }, 'ROLLBACK_COMPLETE'],
        ['a service role', { 'cloudformation describe-stacks': [stack({ RoleARN: 'arn:aws:iam::111122223333:role/x' })] }, 'service role'],
        ['a nested stack', { 'cloudformation describe-stacks': [stack({ ParentId: 'x' })] }, 'nested'],
        ['other stack tags', { 'cloudformation describe-stacks': [stack({ Tags: [...TAGS, { Key: 'Owner', Value: 'x' }] })] }, 'tag.Owner is removed'],
        ...Object.keys(OUTPUTS).map(name => [`no ${name} output`, { 'cloudformation describe-stacks': [stack({ Outputs: outputs({ [name]: undefined }) })] }, `no ${name} output`] as [string, Script, string]),
        ['a call that times out', { 'sts get-caller-identity': [{ timeout: true }] }, 'timed out'],
    ])('refuses %s', async (_label, script, message) => {
        expectRefusedEarly(await deploy(files(), script), message);
    });

    /** The live template with an edit, so that the deployment would undo it. */
    type Edited = { Resources: Record<string, { Properties: JsonObject; [key: string]: unknown }>; Outputs: Record<string, JsonObject>; [key: string]: unknown };
    const edited = (edit: (resources: Edited['Resources'], template: Edited) => void): Script => {
        const template = JSON.parse(TEMPLATE) as Edited;
        edit(template.Resources, template);
        return live(template);
    };
    const ids = Object.keys((JSON.parse(TEMPLATE) as { Resources: JsonObject }).Resources);

    test.each(ids)('refuses to create or remove %s', async (id) => {
        expectRefusedEarly(await deploy(files(), edited((resources) => { delete resources[id]; })), `the template adds ${id}, and no deployment may create a resource`);
        const renamed = edited((resources) => { resources[`${id}2`] = resources[id] as { Properties: JsonObject }; });
        expectRefusedEarly(await deploy(files(), renamed), `the template removes ${id}2, and no deployment may remove a resource`);
    });

    test('a published version may leave the template only when its deletion policy is Retain', async () => {
        const version = (DeletionPolicy?: string) => edited((resources) => { resources.WebhookLambdaVersionOld = { Type: 'AWS::Lambda::Version', Properties: {}, ...DeletionPolicy === undefined ? {} : { DeletionPolicy } }; });
        const change = { Type: 'Resource', ResourceChange: { Action: 'Remove', LogicalResourceId: 'WebhookLambdaVersionOld', ResourceType: 'AWS::Lambda::Version', PolicyAction: 'Retain' } };
        const run = await deploy(files(), { ...version('Retain'), 'cloudformation describe-change-set': [changeSet({ Changes: [change] })] });
        expectDeployed(run);
        expect(run.out).toContain('ok       Remove WebhookLambdaVersionOld AWS::Lambda::Version');
        for (const policy of [undefined, 'Delete']) { expectRefusedEarly(await deploy(files(), version(policy)), 'the template removes WebhookLambdaVersionOld'); }
        // The output that names it leaves with it, and only with it.
        const withOutput = (retained: boolean) => edited((resources, template) => {
            if (retained) { resources.WebhookLambdaVersionOld = { Type: 'AWS::Lambda::Version', Properties: {}, DeletionPolicy: 'Retain' }; }
            template.Outputs.WebhookLambdaFunctionQualifiedArn = { Value: { Ref: 'WebhookLambdaVersionOld' } };
        });
        expectDeployed(await deploy(files(), { ...withOutput(true), 'cloudformation describe-change-set': [changeSet({ Changes: [change] })] }));
        expectRefusedEarly(await deploy(files(), withOutput(false)), 'the template changes more than its resources and Description: Outputs.WebhookLambdaFunctionQualifiedArn is removed');
    });

    test.each<[string, (template: Edited) => void, string]>([
        ['removes an output', (template) => { template.Outputs.Extra = { Value: 'x' }; }, 'Outputs.Extra is removed'],
        ['adds an output', (template) => { delete template.Outputs.DistributionId; }, 'Outputs.DistributionId is added'],
        ['changes an output', (template) => { (template.Outputs.PublicWebhookUrl as JsonObject).Value = 'x'; }, 'Outputs.PublicWebhookUrl.Value differs'],
        ['drops an export', (template) => { (template.Outputs.WebhookLambdaFunctionUrl as JsonObject).Export = { Name: 'x' }; }, 'Outputs.WebhookLambdaFunctionUrl.Export is removed'],
        ['drops the parameters', (template) => { template.Parameters = {}; }, 'Parameters is removed'],
        ['drops a transform', (template) => { template.Transform = 'x'; }, 'Transform is removed'],
        ['has another format version', (template) => { template.AWSTemplateFormatVersion = 'x'; }, 'AWSTemplateFormatVersion differs'],
    ])('refuses a template that %s, because no change set lists that', async (_label, edit, path) => {
        for (const argv of [files(), [...files(), '--plan']]) {
            expectRefusedEarly(await deploy(argv, edited((_resources, template) => { edit(template); })), `the template changes more than its resources and Description: ${path}`);
        }
    });

    test('accepts another Description of the template', async () => {
        const run = await deploy(files(), { ...edited((_resources, template) => { template.Description = 'x'; }), 'cloudformation describe-change-set': [changeSet({ Changes: [] })] });
        expectDeployed(run);
    });

    test.each(['WebhookLambdaFunctionUrl', 'WebhookLambdaPermissionFnUrl', 'WebhookLambdaPermissionFnUrlInvokeFunction', 'PublicDnsA', 'PublicDnsAAAA', 'PublicDistribution', 'ViewerRequestFunction'])('refuses an edit of %s', async (id) => {
        const properties = edited((resources) => { (resources[id] as { Properties: JsonObject }).Properties.Extra = 'x'; });
        expectRefusedEarly(await deploy(files(), properties), `the template edits what no deployment may change: ${id}.Properties.Extra is removed`);
        const policy = edited((resources) => { (resources[id] as { UpdateReplacePolicy?: string }).UpdateReplacePolicy = 'Snapshot'; });
        expectRefusedEarly(await deploy(files(), policy), `${id}.UpdateReplacePolicy`);
        const type = edited((resources) => { (resources[id] as { Type?: string }).Type = 'AWS::Other'; });
        expectRefusedEarly(await deploy(files(), type), `${id}.Type differs`);
    });

    test.each<[string, (config: JsonObject) => void, string]>([
        ['Aliases', (config) => { config.Aliases = []; }, 'Aliases'], ['the certificate', (config) => { (config.ViewerCertificate as JsonObject).AcmCertificateArn = 'x'; }, 'ViewerCertificate.AcmCertificateArn'],
        ['the origin', (config) => { ((config.Origins as JsonObject[])[0] as JsonObject).DomainName = 'x'; }, 'Origins[0].DomainName'], ['the origin header', (config) => { ((config.Origins as JsonObject[])[0] as JsonObject).OriginCustomHeaders = []; }, 'Origins[0].OriginCustomHeaders'],
        ['the behaviour', (config) => { (config.DefaultCacheBehavior as JsonObject).FunctionAssociations = []; }, 'DefaultCacheBehavior.FunctionAssociations'], ['another behaviour', (config) => { config.CacheBehaviors = []; }, 'CacheBehaviors'],
        ['Enabled', (config) => { config.Enabled = false; }, 'Enabled'], ['the text of the Comment', (config) => { config.Comment = 'other (origin secret serial 1)'; }, 'Comment'],
        ['the serial\'s form', (config) => { config.Comment = String(config.Comment).replace('serial 1', 'serial x'); }, 'Comment'],
    ])('refuses an edit of the distribution\'s %s, also next to a new rotation serial', async (_label, edit, path) => {
        const script = edited((resources) => { edit((resources.PublicDistribution as { Properties: { DistributionConfig: JsonObject } }).Properties.DistributionConfig); });
        for (const serial of ['1', '2']) { expectRefusedEarly(await deploy(files(), script, { ssm: { serial } }), `PublicDistribution.Properties.DistributionConfig.${path} `); }
    });

    test('refuses another name for the function, its log group or the viewer function', async () => {
        for (const [id, name] of [['WebhookLambdaFunction', 'FunctionName'], ['WebhookLogGroup', 'LogGroupName'], ['ViewerRequestFunction', 'Name']] as const) {
            expectRefusedEarly(await deploy(files(), edited((resources) => { (resources[id] as { Properties: JsonObject }).Properties[name] = 'other'; })), `${id}.Properties.${name} differs`);
        }
    });

    test('accepts other properties of the function, and of the log group only its retention and tags', async () => {
        const logGroup = (over: JsonObject, attributes: JsonObject = {}) => edited((resources) => {
            const group = resources.WebhookLogGroup as Edited['Resources'][string];
            Object.assign(group, attributes);
            Object.assign(group.Properties, over);
            (resources.WebhookLambdaFunction as Edited['Resources'][string]).Properties.Timeout = 20;
        });
        expectDeployed(await deploy(files(), logGroup({ RetentionInDays: 7, Tags: [] })));
        for (const name of ['ResourcePolicyDocument', 'KmsKeyId', 'DataProtectionPolicy']) { expectRefusedEarly(await deploy(files(), logGroup({ [name]: 'x' })), `the template edits what no deployment may change: WebhookLogGroup.Properties.${name} is removed`); }
        expectRefusedEarly(await deploy(files(), logGroup({}, { DeletionPolicy: 'Snapshot' })), 'WebhookLogGroup.DeletionPolicy');
    });

    test('accepts the live template as text and refuses one that is not JSON', async () => {
        expectDeployed(await deploy(files(), live(serialize(renderWith({}, OLD_SHA)))));
        expectRefusedEarly(await deploy(files(), live('Resources: {}')), 'did not return a JSON template');
    });

    test('refuses a zip that is not the verified one, without calling AWS', async () => {
        const other = join(scratch, 'other');
        writeFileSync(other, `${ZIP} `);
        for (const over of [{ '--zip': other }, { '--zip-sha256': '' }, { '--zip-sha256': sha256Hex(`${ZIP} `) }]) {
            const run = await deploy(files(over));
            expect({ code: run.code, calls: run.calls }).toEqual({ code: 1, calls: [] });
            expect(run.err).toContain('the zip is not the verified one');
        }
        // With its own digest the other zip is deployed, by a template that names it.
        const run = await deploy(files({ '--zip': other, '--zip-sha256': sha256Hex(`${ZIP} `) }));
        expectDeployed(run);
        expect(run.template).toBe(serialize(renderWith({}, sha256Hex(`${ZIP} `))));
        expect(run.argument('put-object', '--body')).toBe(other);
    });

    test.each<[string, Record<string, string>, string]>([
        ['a placeholder bucket', { AWS_DEPLOYMENT_BUCKET_NAME: 'wildduck-spam-trainer-artifacts-unconfigured' }, 'placeholders'],
        ['a placeholder account', { AWS_EXECUTION_ROLE_ARN: 'arn:aws:iam::000000000000:role/wildduck-spam-trainer-prod-execution' }, 'placeholders'],
        ['a missing setting', { AWS_EXECUTION_ROLE_ARN: '' }, 'AWS_EXECUTION_ROLE_ARN is not set'],
        ['another key parameter', { TRAINING_PROXY_KEY_PARAMETER: '/other' }, 'Unexpected training proxy key parameter name'],
        ['another origin secret', { ORIGIN_VERIFY_SECRET_ID: 'other' }, 'Unexpected origin verification secret name'],
    ])('refuses %s, without calling AWS', async (_label, over, message) => {
        for (const argv of [files(), ['--artifact', ZIP_SHA], ['--takeover', liveFile]]) {
            const run = await deploy(argv, {}, { env: { ...ENV, ...over } });
            expect(run).toMatchObject({ code: 1, calls: [] });
            expect(run.err).toContain(message);
        }
    });

    test('refuses incomplete, conflicting, unknown and invalid options', async () => {
        const usage = 'use one of';
        for (const [argv, message] of [
            [files().slice(0, 2), usage], [files().slice(2), usage], [[...files(), '--artifact', ZIP_SHA], usage], [[...files(), '--takeover', liveFile], usage],
            [['--artifact', ZIP_SHA, '--takeover', liveFile], usage], [['--unknown'], '--unknown'], [['--template', zipFile], '--template'], [['--artifact', 'latest'], '64 lower-case'],
        ] as const) {
            const run = await deploy([...argv]);
            expect(run).toMatchObject({ code: 1, calls: [] });
            expect(run.err).toContain(message);
        }
    });
});

// Every run in this file checks its output; these make AWS repeat private text.
describe('the output shows neither an allowlisted address nor source of the viewer function', () => {
    const source = String(at(JSON.parse(TEMPLATE), 'Resources', 'ViewerRequestFunction', 'Properties', 'FunctionCode'));

    test('when an answer of AWS repeats it, on either stream, in any letter case', async () => {
        const fail = { fail: `Invalid value ${source} for ${EDGE.allowedSourceIps.toUpperCase()} end` };
        const refused = await deploy(files(), { 'cloudformation create-change-set': [fail] });
        expectRefused(refused, 'Invalid value <hidden>');
        expect(refused.err).toContain('for <hidden>,<hidden> end');
        expect((await deploy(files(), { 'cloudformation delete-change-set': [fail], 'cloudformation create-change-set': [{ timeout: true }] })).err).toContain('delete it by hand: Invalid value <hidden>');
        const failed = stackEvent('UPDATE_FAILED', { PhysicalResourceId: 'fn', LogicalResourceId: 'ViewerRequestFunction', ResourceStatusReason: `bad line: ${source}` });
        const rolledBack = await deploy(files(), { 'cloudformation describe-stack-events': [events(stackEvent('UPDATE_ROLLBACK_COMPLETE'), failed)] });
        expect(rolledBack.code).toBe(1);
        expect(rolledBack.err).toContain('ViewerRequestFunction UPDATE_FAILED: bad line: <hidden>');
    });

    test('when it is the allowlist that is live now, which SSM no longer holds', async () => {
        const run = await deploy(files(), { ...live(renderWith({ allowedSourceIps: OTHER_IPS })), 'cloudformation create-change-set': [{ fail: `was ${OTHER_IPS}, is ${EDGE.allowedSourceIps}` }] });
        expectRefused(run, 'was <hidden>,<hidden>, is <hidden>,<hidden>');
    });
});

describe('following the update', () => {
    test('a rolled-back update fails and shows why', async () => {
        const run = await deploy(files(), { 'cloudformation describe-stack-events': [
            events(stackEvent('UPDATE_ROLLBACK_IN_PROGRESS')),
            events(stackEvent('UPDATE_ROLLBACK_COMPLETE'), stackEvent('UPDATE_FAILED', { PhysicalResourceId: 'fn', LogicalResourceId: 'WebhookLambdaFunction', ResourceStatusReason: 'no such key' })),
        ] });
        expect(run.code).toBe(1);
        expect(run.err).toContain('UPDATE_ROLLBACK_COMPLETE');
        expect(run.err).toContain('WebhookLambdaFunction UPDATE_FAILED: no such key');
        expect(run.operations).not.toContain('delete-change-set');
    });

    test('a slow distribution update is waited for; without its own end the outcome is unknown', async () => {
        const running = events(stackEvent('UPDATE_IN_PROGRESS'));
        // Five seconds each: 25 minutes.
        expectDeployed(await deploy(files(), { 'cloudformation describe-stack-events': [...Array.from({ length: 300 }, () => running), events(stackEvent('UPDATE_COMPLETE'))] }));
        for (const reply of [running, events(stackEvent('UPDATE_COMPLETE', { ClientRequestToken: 'another run' }))]) {
            const run = await deploy(files(), { 'cloudformation describe-stack-events': [reply] });
            expect(run.code).toBe(124);
            expect(run.err).toContain('MAY STILL BE RUNNING');
        }
    });

    test('two failed reads in a row are tolerated, three are not', async () => {
        const fail = { fail: 'Could not connect' };
        expectDeployed(await deploy(files(), { 'cloudformation describe-stack-events': [fail, fail, events(stackEvent('UPDATE_IN_PROGRESS')), fail, fail, events(stackEvent('UPDATE_COMPLETE'))] }));
        const run = await deploy(files(), { 'cloudformation describe-stack-events': [fail] });
        expect(run.code).toBe(124);
        expect(run.err).toContain('Could not connect: the update MAY STILL BE RUNNING');
    });

    test('a refused execution deletes the change set; an unclear one looks for the update', async () => {
        for (const code of ['InvalidChangeSetStatus', 'Throttling']) {
            const refused = await deploy(files(), { 'cloudformation execute-change-set': [{ fail: `An error occurred (${code}) when calling the ExecuteChangeSet operation: x` }] });
            expect(refused.code).toBe(1);
            expect(refused.err).toContain('refused to execute the change set');
            expect(refused.operations.at(-1)).toBe('delete-change-set');
        }
        for (const reply of [{ timeout: true as const }, { fail: 'Read timeout on endpoint URL' }]) {
            const started = await deploy(files(), { 'cloudformation execute-change-set': [reply] });
            expect(started.code).toBe(0);
            expect(started.err).toContain('gave no clear answer');
            const unknown = await deploy(files(), { 'cloudformation execute-change-set': [reply], 'cloudformation describe-stack-events': [events()] });
            expect(unknown.code).toBe(124);
            expect(unknown.operations).not.toContain('delete-change-set');
        }
    });

    test.each(Object.keys(OUTPUTS))('fails loudly when the stack ends with another %s, or none', async (name) => {
        for (const value of ['https://new.example/', undefined]) {
            const run = await deploy(files(), { 'cloudformation describe-stacks': [stack(), stack(), stack({ Outputs: outputs({ [name]: value }) })] });
            expect(run.code).toBe(1);
            expect(run.err).toContain(`THE ADDRESS OF THE SERVICE CHANGED: the update completed, but it changed the output(s) ${name}.`);
        }
    });
});

describe('the takeover', () => {
    const LIVE = JSON.parse(readFileSync(liveFile, 'utf8')) as JsonObject & { Resources: Record<string, { Properties: JsonObject }> };
    const legacy: Script = { 'cloudformation describe-stacks': [legacyStack], ...live(LIVE) };
    const noResource = { 'cloudformation describe-change-set': [changeSet({ Changes: [] })] };

    test('everything else is refused until the stack has been taken over, even without a resource change', async () => {
        for (const argv of [files(), [...files(), '--plan'], ['--artifact', ZIP_SHA]]) {
            for (const current of [live(LIVE), { ...upToDate, ...noResource }]) {
                expectRefusedEarly(await deploy(argv, { ...legacy, ...stored, ...current }), 'take it over');
            }
        }
    });

    test('is refused when CloudFormation reports nothing to change while the legacy output exists', async () => {
        expectRefused(await deploy(['--takeover', liveFile], { ...legacy, ...noChange() }), 'not taken over');
    });

    test('executes a change set without resource changes and uploads nothing', async () => {
        const script = { ...legacy, ...noResource, 'cloudformation describe-stacks': [legacyStack, legacyStack, stack()] };
        const run = await deploy(['--takeover', liveFile], script);
        expectDeployed(run);
        expect(run.operations).not.toContain('put-object');
        expect(run.template).toBe(serialize(renderTakeover(SETTINGS, EDGE, LIVE)));
        expect((JSON.parse(run.template) as { Resources: JsonObject }).Resources).toEqual(LIVE.Resources);
        expectAccepted(await deploy(['--takeover', liveFile, '--plan'], script), '\n0 resource change(s).\nPlan accepted; nothing was executed.');
        const unchanged = await deploy(['--takeover', liveFile], { ...script, 'cloudformation describe-stacks': [legacyStack] });
        expect(unchanged.code).toBe(1);
        expect(unchanged.err).toContain('not taken over');
    });

    test('is refused when the saved live template is out of date', async () => {
        const outOfDate = 'the saved template is out of date, and the takeover would change the live stack:\n  ';
        const current = structuredClone(LIVE);
        (current.Resources.WebhookLogGroup as { Properties: JsonObject }).Properties.RetentionInDays = 7;
        expectRefusedEarly(await deploy(['--takeover', liveFile], { ...legacy, ...live(current) }), `${outOfDate}Resources.WebhookLogGroup.Properties.RetentionInDays differs`);
        // Only an output or another part is newer: no change set would list that.
        for (const [over, path] of [
            [{ Outputs: { ...LIVE.Outputs as JsonObject, Extra: { Value: 'x' } } }, 'Outputs.Extra is removed'], [{ Outputs: { ...LIVE.Outputs as JsonObject, PublicWebhookUrl: { Value: 'x' } } }, 'Outputs.PublicWebhookUrl'],
            [{ Parameters: {} }, 'Parameters is removed'],
        ] as const) {
            expectRefusedEarly(await deploy(['--takeover', liveFile], { ...legacy, ...noResource, ...live({ ...LIVE, ...over }) }), `${outOfDate}${path}`);
        }
    });

    test('is refused when any resource would change, even after the legacy output is gone', async () => {
        for (const current of [legacyStack, stack()]) {
            const run = await deploy(['--takeover', liveFile], { ...legacy, 'cloudformation describe-stacks': [current] });
            expect(run.out).toContain('no resource may change in the takeover');
            expectRefused(run, 'the change set was refused');
        }
    });

    test('is refused when SSM or a setting differs from the live template', async () => {
        for (const [ssm, path] of [[{ allowlist: OTHER_IPS }, 'ViewerRequestFunction.Properties.FunctionCode'], [{ serial: '2' }, 'PublicDistribution.Properties.DistributionConfig.Comment']] as const) {
            expectRefusedEarly(await deploy(['--takeover', liveFile], legacy, { ssm }), `the takeover would change the stack:\n  Resources.${path} differs`);
        }
        expectRefusedEarly(await deploy(['--takeover', liveFile], legacy, { env: { ...ENV, AWS_DEPLOYMENT_BUCKET_NAME: 'other-bucket' } }), 'not the bucket of the live template');
        expect((await deploy(['--takeover', join(scratch, 'missing.json')])).calls).toEqual([]);
    });
});

describe('a rollback to a stored artifact', () => {
    test('verifies the stored bytes and deploys them with their own version through the same gate, without an upload', async () => {
        const run = await deploy(['--artifact', ZIP_SHA], stored);
        expectDeployed(run);
        expect(run.argument('get-object', '--key')).toBe(artifactKey(ZIP_SHA));
        expect(run.template).toBe(serialize(renderWith({}, ZIP_SHA, '1.2.3')));
        expect(run.out).toStartWith(`Artifact: version 1.2.3, commit ${COMMIT}\n`);
        expect(run.operations).not.toContain('put-object');
        expectAccepted(await deploy(['--artifact', ZIP_SHA, '--plan'], stored), 'Plan accepted');
        expectRefused(await deploy(['--artifact', ZIP_SHA], { ...stored, 'cloudformation describe-change-set': [changeSet({ Changes: [removal] })] }), 'the change set was refused');
    });

    test('is refused when the artifact is missing, its bytes differ, or its version is absent or malformed', async () => {
        const noVersion = 'has no release version in its metadata';
        for (const [reply, bytes, reason] of [
            [{ fail: 'An error occurred (NoSuchKey)' }, ZIP, 'NoSuchKey'], [{ Metadata: { version: '1.2.3' } }, 'other bytes', 'does not have the sha256 in its name'],
            [{}, ZIP, noVersion], [{ Metadata: {} }, ZIP, noVersion], [{ Metadata: { version: 'latest' } }, ZIP, noVersion], [{ Metadata: { version: '1.2.3\n' } }, ZIP, noVersion],
        ] as const) {
            const run = await deploy(['--artifact', ZIP_SHA], { 's3api get-object': [reply] }, { bytes });
            expectRefusedEarly(run, reason);
            expect(run.operations.at(-1)).toBe('get-object');
        }
    });

    test('its metadata cannot disclose the allowlist that is live now, which SSM no longer holds', async () => {
        const withMetadata = (metadata: JsonObject): Script => ({ ...live(renderWith({ allowedSourceIps: OTHER_IPS }, OLD_SHA)), 's3api get-object': [{ Metadata: metadata }] });
        for (const version of [`1.2.3+${OTHER_IPS}`, '1.2.3+198.51.100.7', '1.2.3-198.51.100.7', '198.51.100.7']) {
            const run = await deploy(['--artifact', ZIP_SHA], withMetadata({ version }));
            expectRefusedEarly(run, 'has no release version in its metadata');
            expect(run.out).toBe('');
        }
        for (const [commit, shown] of [[OTHER_IPS, 'unknown'], [`${COMMIT} ${OTHER_IPS}`, 'unknown'], [undefined, 'unknown'], [7, 'unknown'], [`${COMMIT}-dirty`, `${COMMIT}-dirty`]] as const) {
            const run = await deploy(['--artifact', ZIP_SHA, '--plan'], { ...withMetadata({ version: '1.2.3', commit, note: OTHER_IPS }), 'cloudformation describe-change-set': [changeSet({ Changes: [codeChange, urlChange, viewerChange] })] });
            expectAccepted(run, `Artifact: version 1.2.3, commit ${shown}\n`);
        }
        // Nothing of it is printed before the live allowlist is known.
        const unknownLive = await deploy(['--artifact', ZIP_SHA], { ...stored, 'cloudformation get-template': [{ fail: 'AccessDenied' }] });
        expectRefusedEarly(unknownLive, 'AccessDenied');
        expect(unknownLive.out).toBe('');
    });
});

describe('the real command, in a checkout without installed packages and with a stub instead of aws', () => {
    /**
     * Answers from the file replies/<operation>, or replies/<setting> for SSM. It fills in the name
     * of the change set, stores the zip as get-object does, and refuses to execute.
     */
    const STUB = `#!/bin/sh
echo "$* pager=[$AWS_PAGER] errors=[$AWS_CLI_ERROR_FORMAT] attempts=[$AWS_MAX_ATTEMPTS]" >> "$STUB/aws.log"
reply=$2 previous= before=
for argument; do
    case $previous in
        --name) reply=\${argument##*/} ;;
        --change-set-name) if [ "$2" = create-change-set ]; then echo "$argument" > "$STUB/name"; fi ;;
    esac
    if [ "$before" = --expected-bucket-owner ] && [ "$2" = get-object ]; then cp "$STUB/dist/function.zip" "$argument"; fi
    before=$previous previous=$argument
done
if [ "$2" = execute-change-set ]; then
    echo 'An error occurred (InvalidChangeSetStatus) when calling the ExecuteChangeSet operation: stub' >&2
    exit 254
fi
if [ -f "$STUB/name" ]; then sed "s/THIS SET/$(cat "$STUB/name")/" "$STUB/replies/$reply"; else cat "$STUB/replies/$reply"; fi
`;
    let checkouts = 0;
    /** A checkout whose infra/app.yml went through `edit`. */
    const checkout = (edit: (app: string) => string = app => app) => {
        checkouts += 1;
        const copy = join(scratch, `checkout-${checkouts}`);
        for (const directory of ['bin', 'dist', 'infra', 'replies']) { mkdirSync(join(copy, directory), { recursive: true }); }
        cpSync(join(root, 'scripts'), join(copy, 'scripts'), { recursive: true });
        cpSync(join(root, 'package.json'), join(copy, 'package.json'));
        writeFileSync(join(copy, 'infra', 'app.yml'), edit(readFileSync(join(root, 'infra', 'app.yml'), 'utf8')));
        writeFileSync(join(copy, 'dist', 'function.zip'), ZIP);
        writeFileSync(join(copy, 'bin', 'aws'), STUB);
        chmodSync(join(copy, 'bin', 'aws'), 0o755);
        for (const [operation, reply] of Object.entries({
            'get-caller-identity': { Account: ACCOUNT }, 'allowed-source-ips': { Parameter: { Value: EDGE.allowedSourceIps } }, 'origin-secret-rotation-serial': { Parameter: { Value: EDGE.rotationSerial } },
            'describe-stacks': stack(), 'get-template': { TemplateBody: renderWith({}, OLD_SHA) }, 'create-change-set': { Id: CHANGE_SET, StackId: STACK_ID }, 'describe-change-set': changeSet(), 'delete-change-set': {},
            'put-object': {}, 'get-object': stored['s3api get-object']?.[0],
        })) { writeFileSync(join(copy, 'replies', operation), JSON.stringify(reply)); }
        const run = (argv: string[], path = `${join(copy, 'bin')}:/usr/bin:/bin`) => {
            rmSync(join(copy, 'aws.log'), { force: true });
            const { stdout, stderr, exitCode } = Bun.spawnSync([process.execPath, '--no-install', 'scripts/cfn-deploy.ts', ...argv], {
                cwd: copy, env: { ...ENV, PATH: path, TMPDIR: scratch, STUB: copy, AWS_PAGER: 'less', AWS_CLI_ERROR_FORMAT: 'json', AWS_MAX_ATTEMPTS: '7' },
            });
            const calls = existsSync(join(copy, 'aws.log')) ? readFileSync(join(copy, 'aws.log'), 'utf8').trimEnd().split('\n') : [];
            return { code: exitCode, out: stdout.toString(), err: stderr.toString(), calls };
        };
        return { copy, run };
    };

    test('passes region, output formats and an empty pager to aws', () => {
        const { copy, run } = checkout();
        writeFileSync(join(copy, 'replies', 'get-caller-identity'), '{"Account":"999999999999"}');
        expect(run(files())).toEqual({
            code: 1, out: '', err: `cfn-deploy: the AWS credentials are for account 999999999999, not ${ACCOUNT}\n`,
            calls: ['sts get-caller-identity --region us-west-2 --output json pager=[] errors=[legacy] attempts=[7]'],
        });
        const noCli = run(files(), join(copy, 'empty'));
        expect(noCli.err).toContain('cannot run aws');
        expect(noCli.code).toBe(1);
    });

    // A repeated request would be refused because the first one started the update.
    test('sends the request to execute only once, and no other limit is changed', () => {
        const { run } = checkout();
        const { code, err, calls } = run(files());
        expect(err).toContain('CloudFormation refused to execute the change set: An error occurred (InvalidChangeSetStatus)');
        expect(code).toBe(1);
        const attempts = calls.map(line => [line.split(' ')[1], /attempts=\[([^\]]*)\]$/u.exec(line)?.[1]]);
        expect(attempts.filter(([operation]) => operation === 'execute-change-set')).toEqual([['execute-change-set', '1']]);
        expect(attempts.at(-1)).toEqual(['delete-change-set', '7']);
        expect(attempts.filter(([operation, limit]) => operation !== 'execute-change-set' && limit !== '7')).toEqual([]);
    });

    test.each<[string, string, string, string]>([
        ['key', '<<ArtifactKey>>', artifactKey(OLD_SHA), 'key differs'],
        ['bucket', '<<ArtifactBucket>>', 'another-bucket', 'bucket differs'],
        ['version', '<<ReleaseVersion>>', '0.0.1', 'version differs'],
    ])('refuses a template with a fixed %s instead of the one that was asked for', (_label, placeholder, fixed, reason) => {
        const { run } = checkout((app) => {
            expect(app.split(placeholder)).toHaveLength(2);
            return app.replace(placeholder, () => fixed);
        });
        for (const argv of [files(), [], ['--artifact', ZIP_SHA], [...files(), '--plan']]) {
            const { code, err, calls } = run(argv);
            expect({ code, err }).toEqual({ code: 1, err: `cfn-deploy: the template does not run the release that was asked for: ${reason}\n` });
            expect(calls.filter(line => line.startsWith('cloudformation') || line.includes('put-object'))).toEqual([]);
        }
    });
});
