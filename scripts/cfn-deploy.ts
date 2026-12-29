/**
 * Updates the existing application stack through one change set, which it executes only after
 * scripts/cfn-gate.ts has accepted every change in it. It never creates a stack.
 *
 *   bun scripts/cfn-deploy.ts [--plan]                       deploy dist/function.zip with the current settings
 *   bun scripts/cfn-deploy.ts --artifact SHA256 [--plan]     deploy an earlier zip from the artifact bucket (rollback)
 *   bun scripts/cfn-deploy.ts --takeover LIVE.json [--plan]  take over the stack from the Serverless Framework
 *   bun scripts/cfn-deploy.ts --zip FILE --zip-sha256 HEX [--plan]
 *                                                            deploy exactly this zip (CI)
 *
 * --plan prints the verdict on the change set, deletes it and uploads nothing.
 * Settings: see scripts/cfn-template.ts. The source-IP allowlist and the origin rotation serial
 * come from SSM only, read once per run. Exit codes: 0 done; 1 refused or failed; 124 outcome
 * unknown, the update may still be running. Uses only Bun and Node built-ins and the AWS CLI.
 *
 * The template holds the allowlist. So the script always renders the template itself, reports
 * differences as paths without values, and hides allowlisted addresses and lines of the viewer
 * function's source in everything that it prints, answers of AWS included.
 */
import { randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { compareTemplates, LEGACY_OUTPUT, readLiveTemplate, renderTakeover, VERSION_OUTPUT } from './cfn-equivalence';
import { gate, LOG_GROUP_EDITS, VIEWER_FUNCTION_EDITS } from './cfn-gate';
import { artifactKey, at, DEFAULT_ZIP, differences, DISTRIBUTION_ID, EDGE_SETTINGS, type EdgeSettings, FUNCTION_ID, isEdgeSetting, isObject, isVersion, type JsonObject, packageVersion, readSettings, REGION, type Release, render, RESOURCE_TYPES, serialize, type Settings, sha256Hex, STACK_NAME, STACK_TAGS, targetOf, type Template, VIEWER_FUNCTION_ID } from './cfn-template';

/** How one run of the AWS CLI ended. */
export interface AwsResult { code: number; stdout: string; stderr: string; timedOut: boolean }
/** Everything the deployment needs from outside; the tests pass a fake AWS CLI and clock. */
export interface Runtime {
    /** Runs `aws <args>` and never rejects. */
    aws(args: readonly string[], timeoutMs: number): Promise<AwsResult>;
    now(): number;
    sleep(ms: number): Promise<void>;
    out(line: string): void;
    err(line: string): void;
    env: Readonly<Record<string, string | undefined>>;
    /** The checked-out release: its version becomes the function's Description, and both are recorded with an uploaded artifact. */
    release(): { version: string; commit: string };
}
/** A runtime whose output hides what `conceal` was told. */
interface Session extends Runtime { conceal(...texts: string[]): void }

const CALL_TIMEOUT_MS = 120_000;
const POLL_MS = 5_000;
const CHANGE_SET_TIMEOUT_MS = 5 * 60_000;
/** CloudFormation waits for CloudFront to roll out a changed distribution, and again on a rollback. */
const UPDATE_TIMEOUT_MS = 30 * 60_000;
const MAX_READ_FAILURES = 3;
/** The addresses of the service. No deployment changes them. */
const ADDRESS_OUTPUTS = ['WebhookLambdaFunctionUrl', 'PublicWebhookUrl', 'DistributionId', 'DistributionDomainName'];
const UPDATABLE = ['CREATE_COMPLETE', 'UPDATE_COMPLETE', 'UPDATE_ROLLBACK_COMPLETE'];
const FAILED = ['UPDATE_ROLLBACK_COMPLETE', 'UPDATE_ROLLBACK_FAILED', 'UPDATE_FAILED'];
/** CloudFormation's complete reasons for a change set that would change nothing. */
const EMPTY_REASONS = ['The submitted information didn\'t contain changes. Submit different information to create a change set.', 'No updates are to be performed.'];
/** Only complete commit ids are printed: the metadata of a stored zip can hold any text. */
const COMMIT = /^[0-9a-f]{40}(?:-dirty)?$/u;
/** Answers to execute-change-set which prove that no update was started, because awsCli sends that request only once. */
const EXECUTE_REFUSED = /An error occurred \((?:Throttling|ThrottlingException|ValidationError|InvalidChangeSetStatus|ChangeSetNotFound|ChangeSetNotFoundException|AccessDenied|AccessDeniedException|InsufficientCapabilitiesException)\)/u;
/** A shorter line of the viewer function's source says nothing. */
const MIN_CONCEALED_LINE = 20;

class Stop extends Error {
    constructor(message: string, readonly exitCode = 1) { super(message); }
}

interface Plan {
    template: Template;
    /** What the command line asks for. The template must run exactly this. */
    release: Release;
    settings: Settings;
    takeover: boolean;
    /** New code: the zip to upload. */
    zip?: { path: string; sha256: string };
    /** An earlier zip: what its metadata says about it. */
    stored?: StoredRelease;
}
/** The metadata of a stored zip. */
interface StoredRelease { version: string; commit: string }

async function call(rt: Runtime, ...args: string[]): Promise<JsonObject> {
    const result = await rt.aws(args, CALL_TIMEOUT_MS);
    const name = args.slice(0, 2).join(' ');
    if (result.code !== 0 || result.timedOut) { throw new Stop(`aws ${name} ${result.timedOut ? 'timed out' : `failed: ${result.stderr.trim()}`}`); }
    try {
        const parsed: unknown = result.stdout.trim() === '' ? {} : JSON.parse(result.stdout);
        if (isObject(parsed)) { return parsed; }
    } catch { /* reported below */ }
    throw new Stop(`aws ${name} did not print a JSON object`);
}

/** Reads one edge setting from SSM. The message is fixed: neither the value nor an answer of AWS belongs in a log. */
async function readEdgeSetting(rt: Session, name: keyof EdgeSettings): Promise<string> {
    const { parameter, label } = EDGE_SETTINGS[name];
    let value: unknown;
    try { value = at(await call(rt, 'ssm', 'get-parameter', '--name', parameter), 'Parameter', 'Value'); } catch { /* refused below */ }
    if (!isEdgeSetting(name, value)) { throw new Stop(`Invalid or unreadable ${label}`); }
    return value;
}

/** Hides the allowlist and the source lines of the viewer function of a template in all later output. */
function concealTemplate(rt: Session, template: JsonObject): void {
    const code = at(template, 'Resources', VIEWER_FUNCTION_ID, 'Properties', 'FunctionCode');
    if (typeof code !== 'string') { return; }
    const lines = code.split('\n').map(line => line.trim());
    rt.conceal(...(/'([^']*)'/u.exec(lines[0] ?? '')?.[1] ?? '').split(','), ...lines.filter(line => line.length >= MIN_CONCEALED_LINE));
}

const tagMap = (tags: unknown): JsonObject => Object.fromEntries((Array.isArray(tags) ? tags : []).filter(isObject).map(tag => [String(tag.Key), tag.Value]));
const outputsOf = (stack: JsonObject): JsonObject => Object.fromEntries((Array.isArray(stack.Outputs) ? stack.Outputs : []).filter(isObject).map(output => [String(output.OutputKey), output.OutputValue]));

async function describeStack(rt: Runtime, name: string): Promise<JsonObject> {
    const { Stacks: stacks } = await call(rt, 'cloudformation', 'describe-stacks', '--stack-name', name);
    const stack: unknown = Array.isArray(stacks) && stacks.length === 1 ? stacks[0] : undefined;
    if (!isObject(stack)) { throw new Stop(`describe-stacks did not return exactly one stack for ${name}`); }
    return stack;
}

interface Live {
    id: string;
    outputs: JsonObject;
    /** Whether the Serverless Framework still owns the stack. */
    legacy: boolean;
    template: JsonObject;
    /** Everything that another update of the stack would change. */
    state: JsonObject;
}

/** The stack and its template as they are now, once the stack and its tags are the expected ones. */
async function readLive(rt: Session, account: string, nameOrId: string): Promise<Live> {
    const stack = await describeStack(rt, nameOrId);
    const id = String(stack.StackId);
    if (!id.startsWith(`arn:aws:cloudformation:${REGION}:${account}:stack/${STACK_NAME}/`)) { throw new Stop(`unexpected stack id ${id}`); }
    if (!UPDATABLE.includes(String(stack.StackStatus))) { throw new Stop(`the stack is ${String(stack.StackStatus)}; an update starts only from ${UPDATABLE.join(', ')}`); }
    if (stack.RoleARN !== undefined) { throw new Stop('the stack has a CloudFormation service role, which is not expected'); }
    if (stack.ParentId !== undefined || stack.RootId !== undefined) { throw new Stop('the stack is nested, which is not expected'); }
    const tags = differences(tagMap(stack.Tags), STACK_TAGS, 'tag');
    if (tags.length > 0) { throw new Stop(`the stack's tags are not the expected ones, and a tag change would touch every resource: ${tags.join('; ')}`); }
    const outputs = outputsOf(stack);
    for (const name of ADDRESS_OUTPUTS) {
        if (typeof outputs[name] !== 'string' || outputs[name] === '') { throw new Stop(`the stack has no ${name} output`); }
    }
    const { TemplateBody: body } = await call(rt, 'cloudformation', 'get-template', '--stack-name', id, '--template-stage', 'Original');
    let template: unknown;
    try { template = typeof body === 'string' ? JSON.parse(body) : body; } catch { /* refused below */ }
    if (!isObject(template)) { throw new Stop('get-template did not return a JSON template'); }
    concealTemplate(rt, template);
    const state = { StackStatus: stack.StackStatus, LastUpdatedTime: stack.LastUpdatedTime, Tags: tagMap(stack.Tags), Outputs: outputs, Template: template };
    return { id, outputs, legacy: LEGACY_OUTPUT in outputs, template, state };
}

const omit = (value: unknown, names: readonly string[]): unknown => isObject(value) ? Object.fromEntries(Object.entries(value).filter(([name]) => !names.includes(name))) : value;

/** What no deployment may edit in a resource: all of it, except where this says otherwise. */
function fixedPart(id: string, resource: unknown): unknown {
    if (!isObject(resource)) { return resource; }
    const { Type, Properties: properties } = resource;
    if (id === FUNCTION_ID) { return { Type, Properties: { FunctionName: at(properties, 'FunctionName') } }; }
    if (id === 'WebhookLogGroup') { return { ...resource, Properties: omit(properties, LOG_GROUP_EDITS) }; }
    if (id === VIEWER_FUNCTION_ID) { return { ...resource, Properties: omit(properties, VIEWER_FUNCTION_EDITS) }; }
    if (id === DISTRIBUTION_ID && isObject(properties) && isObject(properties.DistributionConfig)) {
        const { Comment: comment } = properties.DistributionConfig;
        const withoutSerial = typeof comment === 'string' ? comment.replace(/\(origin secret serial [0-9]{1,9}\)$/u, '(origin secret serial)') : comment;
        return { ...resource, Properties: { ...properties, DistributionConfig: { ...properties.DistributionConfig, Comment: withoutSerial } } };
    }
    return resource;
}

/**
 * Compares the template with the stack's current one, independently of the change set, which does
 * not say what an edit in DistributionConfig is and does not list changed outputs. A takeover may
 * differ only as compareTemplates allows. Otherwise this refuses a new resource, the removal of
 * any but a retained published version, every edit of what fixedPart returns, and every
 * difference outside the resources and the template's Description, except that VERSION_OUTPUT
 * leaves with the published version. Returns whether any resource differs.
 */
function checkAgainstLive(live: JsonObject, template: Template, takeover: boolean): boolean {
    if (takeover) {
        const unexpected = compareTemplates(live, template).differences;
        if (unexpected.length > 0) { throw new Stop(`the saved template is out of date, and the takeover would change the live stack:\n  ${unexpected.join('\n  ')}`); }
        return false;
    }
    const { Resources: current } = live;
    if (!isObject(current)) { throw new Stop('the live template has no resources'); }
    let versionLeaves = false;
    for (const id of new Set([...Object.keys(current), ...Object.keys(template.Resources)])) {
        const [before, after] = [current[id], template.Resources[id]];
        if (before === undefined) { throw new Stop(`the template adds ${id}, and no deployment may create a resource`); }
        if (after === undefined) {
            if (at(before, 'Type') !== 'AWS::Lambda::Version' || at(before, 'DeletionPolicy') !== 'Retain') { throw new Stop(`the template removes ${id}, and no deployment may remove a resource`); }
            versionLeaves = true;
            continue;
        }
        const refused = differences(fixedPart(id, before), fixedPart(id, after), id);
        if (refused.length > 0) { throw new Stop(`the template edits what no deployment may change: ${refused.join('; ')}`); }
    }
    const outside = (whole: JsonObject): JsonObject => ({ ...whole, Description: null, Resources: null });
    const Outputs = versionLeaves && !(VERSION_OUTPUT in template.Outputs) ? omit(live.Outputs, [VERSION_OUTPUT]) : live.Outputs;
    const others = differences(outside({ ...live, Outputs }), outside(template));
    if (others.length > 0) { throw new Stop(`the template changes more than its resources and Description: ${others.join('; ')}`); }
    return differences(current, template.Resources).length > 0;
}

type Artifact = Pick<Settings, 'bucket' | 'account'> & { sha256: string };

/** Downloads a stored zip and refuses it unless its bytes have the sha256 in its name and its metadata a release version. */
async function verifyStored(rt: Runtime, { bucket, account, sha256 }: Artifact, scratch: string): Promise<StoredRelease> {
    const copy = join(scratch, 'function.zip');
    const key = artifactKey(sha256);
    const { Metadata: metadata } = await call(rt, 's3api', 'get-object', '--bucket', bucket, '--key', key, '--expected-bucket-owner', account, copy);
    if (sha256Hex(readFileSync(copy)) !== sha256) { throw new Stop(`s3://${bucket}/${key} does not have the sha256 in its name`); }
    const version = at(metadata, 'version');
    if (!isVersion(version)) { throw new Stop(`s3://${bucket}/${key} has no release version in its metadata`); }
    const commit = at(metadata, 'commit');
    return { version, commit: typeof commit === 'string' && COMMIT.test(commit) ? commit : 'unknown' };
}

/** Stores the zip under its digest. Never overwrites: a zip that is already there is verified instead. */
async function store(rt: Runtime, artifact: Artifact, path: string, scratch: string): Promise<void> {
    const { version, commit } = rt.release();
    const stored = await rt.aws(['s3api', 'put-object', '--bucket', artifact.bucket, '--key', artifactKey(artifact.sha256), '--body', path, '--if-none-match', '*',
        '--expected-bucket-owner', artifact.account, '--checksum-sha256', Buffer.from(artifact.sha256, 'hex').toString('base64'), '--metadata', `version=${version},commit=${commit}`], CALL_TIMEOUT_MS);
    if (stored.code === 0) { return; }
    if (stored.timedOut || !stored.stderr.includes('(PreconditionFailed)')) { throw new Stop(`could not store the zip: ${stored.timedOut ? 'timed out' : stored.stderr.trim()}`); }
    const { version: storedVersion } = await verifyStored(rt, artifact, scratch);
    // The code contains its version, so another one in the metadata is wrong, and a rollback would use it.
    if (storedVersion !== version) { throw new Stop(`the same zip is already stored as version ${storedVersion}, not ${version}`); }
    rt.out('The zip is already stored.');
}

/** Waits for the change set and returns every change in it, or undefined when it would change nothing at all. */
async function readChangeSet(rt: Runtime, stackId: string, changeSet: string): Promise<unknown[] | undefined> {
    const page = async (token?: string): Promise<JsonObject> => {
        const read = await call(rt, 'cloudformation', 'describe-change-set', '--change-set-name', changeSet, '--no-paginate', ...(token === undefined ? [] : ['--next-token', token]));
        if (read.ChangeSetId !== changeSet || read.StackId !== stackId) { throw new Stop('describe-change-set answered for another change set or stack'); }
        return read;
    };
    const deadline = rt.now() + CHANGE_SET_TIMEOUT_MS;
    let current = await page();
    while (current.Status === 'CREATE_PENDING' || current.Status === 'CREATE_IN_PROGRESS') {
        if (rt.now() >= deadline) { throw new Stop('the change set was not ready in time'); }
        await rt.sleep(POLL_MS);
        current = await page();
    }
    if (current.Status === 'FAILED' && EMPTY_REASONS.includes(String(current.StatusReason).trim())) { return undefined; }
    const changes: unknown[] = [];
    const tokens = new Set<string>();
    for (;;) {
        if (current.Status !== 'CREATE_COMPLETE' || current.ExecutionStatus !== 'AVAILABLE') { throw new Stop(`the change set is ${String(current.Status)}/${String(current.ExecutionStatus)}: ${String(current.StatusReason ?? 'no reason given')}`); }
        if (differences(STACK_TAGS, tagMap(current.Tags)).length > 0) { throw new Stop('the change set has other tags than the ones sent'); }
        // AWS leaves an empty list out; anything else that is not a list is not "no changes".
        if (current.Changes !== undefined && !Array.isArray(current.Changes)) { throw new Stop('the change set has a malformed page'); }
        changes.push(...current.Changes ?? []);
        const token = current.NextToken;
        if (token === undefined) { return changes; }
        if (typeof token !== 'string' || token === '' || tokens.has(token)) { throw new Stop('the change set has a malformed or repeated page token'); }
        tokens.add(token);
        current = await page(token);
    }
}

/** Follows this update's own events (its request token) to its end; throws unless it completed. */
async function waitForUpdate(rt: Runtime, stackId: string, requestToken: string): Promise<void> {
    const unknown = (why: string): Stop => new Stop(`${why}: the update MAY STILL BE RUNNING. Check the stack before another deployment: aws cloudformation describe-stacks --stack-name ${STACK_NAME} --region ${REGION}`, 124);
    const deadline = rt.now() + UPDATE_TIMEOUT_MS;
    let readFailures = 0;
    while (rt.now() < deadline) {
        await rt.sleep(POLL_MS);
        let events: JsonObject[];
        try {
            // The newest page is enough: an update of this small stack has far fewer events than one page holds.
            const { StackEvents: read } = await call(rt, 'cloudformation', 'describe-stack-events', '--stack-name', stackId, '--no-paginate');
            events = (Array.isArray(read) ? read : []).filter(isObject).filter(event => event.ClientRequestToken === requestToken);
            readFailures = 0;
        } catch (error) {
            readFailures += 1;
            if (readFailures >= MAX_READ_FAILURES) { throw unknown(error instanceof Error ? error.message : String(error)); }
            continue;
        }
        const status = String(events.find(event => event.PhysicalResourceId === stackId)?.ResourceStatus);
        if (status === 'UPDATE_COMPLETE') { return; }
        if (FAILED.includes(status)) {
            const reasons = events.filter(event => String(event.ResourceStatus).endsWith('_FAILED')).map(event => `\n  ${String(event.LogicalResourceId)} ${String(event.ResourceStatus)}: ${String(event.ResourceStatusReason ?? '')}`);
            throw new Stop(`the update failed and ended ${status}${reasons.join('')}`);
        }
    }
    throw unknown('the update did not finish in time');
}

/** Creates, checks and (unless `planOnly`) executes the change set for a plan. */
async function deploy(rt: Session, plan: Plan, planOnly: boolean, scratch: string): Promise<void> {
    const template = serialize(plan.template);
    // Refuses a template without the real settings, also after a mistake in this script.
    const target = targetOf(plan.template);
    const { settings: { account, bucket }, release } = plan;
    const wrong = differences({ account, bucket, ...release }, target);
    if (wrong.length > 0) { throw new Stop(`the template does not run the release that was asked for: ${wrong.join('; ')}`); }
    const stack = await readLive(rt, target.account, STACK_NAME);
    // Not before readLive, which hides the allowlist that is live now: the metadata may hold what SSM no longer does.
    if (plan.stored) { rt.out(`Artifact: version ${plan.stored.version}, commit ${plan.stored.commit}`); }
    if (stack.legacy && !plan.takeover) { throw new Stop(`the stack still has the output ${LEGACY_OUTPUT}: take it over from the Serverless Framework first (README, "Taking over the stack from the Serverless Framework")`); }
    if (plan.takeover) { rt.out('Takeover from the Serverless Framework: no resource may change.'); }
    const resourcesDiffer = checkAgainstLive(stack.template, plan.template, plan.takeover);

    const name = `deploy-${randomUUID()}`;
    // Named, not by the ARN in the answer, so that it also works when that answer was lost.
    const discardChangeSet = async (): Promise<boolean> => {
        const deleted = await rt.aws(['cloudformation', 'delete-change-set', '--change-set-name', name, '--stack-name', stack.id], CALL_TIMEOUT_MS);
        if (deleted.code !== 0) { rt.err(`WARNING: could not delete the unexecuted change set ${name} of ${STACK_NAME}; delete it by hand: ${deleted.stderr.trim()}`); }
        return deleted.code === 0;
    };
    /** The checks hold only for the stack as it was before the change set: stops when it is no longer the same. */
    const refuseConcurrentUpdate = async (): Promise<void> => {
        const concurrent = differences(stack.state, (await readLive(rt, target.account, stack.id)).state);
        if (concurrent.length > 0) { throw new Stop(`the stack changed while this deployment was being checked: ${concurrent.join('; ')}`); }
    };
    // In a private file, because other processes can read the arguments of a command.
    const templateFile = join(scratch, 'template.json');
    writeFileSync(templateFile, template, { mode: 0o600, flag: 'wx' });
    let unexecuted = true;
    /** Ends a run that executes nothing: it succeeds only if its change set is gone. */
    const finishUnexecuted = async (message: string): Promise<void> => {
        unexecuted = false;
        if (!await discardChangeSet()) { throw new Stop('nothing was executed, but the change set still exists'); }
        rt.out(message);
    };
    try {
        const { Id: changeSet, StackId: changedStack } = await call(rt, 'cloudformation', 'create-change-set', '--stack-name', stack.id, '--change-set-type', 'UPDATE',
            '--change-set-name', name, '--description', `template sha256 ${sha256Hex(template)}`, '--resource-types', ...RESOURCE_TYPES,
            '--template-body', `file://${templateFile}`, '--tags', JSON.stringify(Object.entries(STACK_TAGS).map(([Key, Value]) => ({ Key, Value }))));
        if (typeof changeSet !== 'string' || !changeSet.startsWith(`arn:aws:cloudformation:${REGION}:${target.account}:changeSet/${name}/`) || changedStack !== stack.id) {
            throw new Stop('create-change-set did not return this change set of this stack');
        }
        const changes = await readChangeSet(rt, stack.id, changeSet);
        if (changes === undefined) {
            if (resourcesDiffer) { throw new Stop('CloudFormation reports nothing to change, but the template changes a resource'); }
            if (stack.legacy) { throw new Stop(`CloudFormation reports nothing to change, but the stack still has the output ${LEGACY_OUTPUT}: it is not taken over`); }
            await refuseConcurrentUpdate();
            await finishUnexecuted('Nothing to change: the stack already matches the template.');
            return;
        }
        const verdicts = gate(changes, plan.takeover);
        rt.out(`${changes.length} resource change(s).`);
        for (const { summary, refusal } of verdicts) { rt.out(refusal === undefined ? `  ok       ${summary}` : `  REFUSED  ${summary}: ${refusal}`); }
        if (verdicts.some(verdict => verdict.refusal !== undefined)) { throw new Stop('the change set was refused'); }
        if (changes.length === 0 && resourcesDiffer) { throw new Stop('the change set lists no resource change, but the template changes a resource'); }
        // An update that starts after this check makes the change set obsolete, and CloudFormation refuses to execute it.
        await refuseConcurrentUpdate();
        if (planOnly) {
            await finishUnexecuted('Plan accepted; nothing was executed.');
            return;
        }
        if (plan.zip) { await store(rt, { ...target, sha256: plan.zip.sha256 }, plan.zip.path, scratch); }
        const requestToken = `deploy-${randomUUID()}`;
        unexecuted = false;
        const executed = await rt.aws(['cloudformation', 'execute-change-set', '--change-set-name', changeSet, '--client-request-token', requestToken], CALL_TIMEOUT_MS);
        if (executed.code !== 0 && !executed.timedOut && EXECUTE_REFUSED.test(executed.stderr)) {
            unexecuted = true;
            throw new Stop(`CloudFormation refused to execute the change set: ${executed.stderr.trim()}`);
        }
        // After any other failure the update may have started, and then its events show it.
        if (executed.code !== 0 || executed.timedOut) { rt.err(`execute-change-set gave no clear answer (${executed.stderr.trim()}); looking for the update`); }
        await waitForUpdate(rt, stack.id, requestToken);
    } catch (error) {
        if (unexecuted) { await discardChangeSet(); }
        throw error;
    }
    const after = outputsOf(await describeStack(rt, stack.id));
    const moved = ADDRESS_OUTPUTS.filter(output => after[output] !== stack.outputs[output]);
    if (moved.length > 0) { throw new Stop(`THE ADDRESS OF THE SERVICE CHANGED: the update completed, but it changed the output(s) ${moved.join(', ')}. The service may be offline: check it now`); }
    if (LEGACY_OUTPUT in after) { throw new Stop(`the update completed, but the stack still has the output ${LEGACY_OUTPUT}: it is not taken over`); }
    rt.out(`Deployed s3://${target.bucket}/${target.key}`);
}

/** Renders what the command line asks for; refuses whatever it can before it calls AWS. */
async function makePlan(rt: Session, argv: readonly string[], scratch: string): Promise<{ plan: Plan; planOnly: boolean }> {
    const { values } = parseArgs({ args: [...argv], options: {
        plan: { type: 'boolean', default: false }, takeover: { type: 'string' }, artifact: { type: 'string' },
        zip: { type: 'string' }, 'zip-sha256': { type: 'string' },
    } });
    if ((values.zip === undefined) !== (values['zip-sha256'] === undefined) || [values.zip, values.takeover, values.artifact].filter(value => value !== undefined).length > 1) {
        throw new Stop('use one of: no option, --artifact, --takeover, or both --zip and --zip-sha256');
    }
    const settings = readSettings(rt.env);
    /** Reads the edge settings, once, after checking that the credentials are for the right account. */
    const readEdge = async (): Promise<EdgeSettings> => {
        const caller = await call(rt, 'sts', 'get-caller-identity');
        if (caller.Account !== settings.account) { throw new Stop(`the AWS credentials are for account ${String(caller.Account)}, not ${settings.account}`); }
        const allowedSourceIps = await readEdgeSetting(rt, 'allowedSourceIps');
        rt.conceal(...allowedSourceIps.split(','));
        return { allowedSourceIps, rotationSerial: await readEdgeSetting(rt, 'rotationSerial') };
    };
    if (values.takeover !== undefined) {
        const live = readLiveTemplate(values.takeover);
        concealTemplate(rt, live);
        const template = renderTakeover(settings, await readEdge(), live);
        const unexpected = compareTemplates(live, template).differences;
        // Another allowlist or serial in SSM than in the live stack is a change too.
        if (unexpected.length > 0) { throw new Stop(`the takeover would change the stack:\n  ${unexpected.join('\n  ')}`); }
        // The code that runs now, under its old key.
        const { key, version } = targetOf(live);
        return { plan: { template, release: { key, version }, settings, takeover: true }, planOnly: values.plan };
    }
    if (values.artifact !== undefined) {
        const sha256 = values.artifact;
        if (!/^[0-9a-f]{64}$/u.test(sha256)) { throw new Stop('--artifact needs a sha256 of 64 lower-case hexadecimal digits'); }
        const edge = await readEdge();
        const stored = await verifyStored(rt, { ...settings, sha256 }, scratch);
        const release = { key: artifactKey(sha256), version: stored.version };
        return { plan: { template: render(settings, edge, release), release, settings, takeover: false, stored }, planOnly: values.plan };
    }
    const path = values.zip ?? DEFAULT_ZIP;
    const sha256 = sha256Hex(readFileSync(path));
    if (values['zip-sha256'] !== undefined && sha256 !== values['zip-sha256']) { throw new Stop('the zip is not the verified one: its sha256 differs'); }
    const release = { key: artifactKey(sha256), version: rt.release().version };
    return { plan: { template: render(settings, await readEdge(), release), release, settings, takeover: false, zip: { path, sha256 } }, planOnly: values.plan };
}

/** Wraps a runtime so that its output hides the concealed texts, whatever their letter case. */
function sessionOf(runtime: Runtime): Session {
    const concealed = new Set<string>();
    const clean = (line: string): string => {
        // The longest first, so that a part of one never leaves the rest of it readable.
        const texts = [...concealed].sort((a, b) => b.length - a.length).map(text => text.replaceAll(/[^\w]/gu, character => `\\u{${character.codePointAt(0)?.toString(16) ?? ''}}`));
        return texts.length === 0 ? line : line.replaceAll(new RegExp(texts.join('|'), 'giu'), '<hidden>');
    };
    return {
        ...runtime,
        out: (line) => { runtime.out(clean(line)); },
        err: (line) => { runtime.err(clean(line)); },
        conceal: (...texts) => { for (const text of texts.filter(value => value !== '')) { concealed.add(text); } },
    };
}

/** Runs the command line; returns the exit code. */
export async function main(argv: readonly string[], runtime: Runtime): Promise<number> {
    const rt = sessionOf(runtime);
    const scratch = mkdtempSync(join(tmpdir(), 'cfn-deploy-'));
    try {
        const { plan, planOnly } = await makePlan(rt, argv, scratch);
        await deploy(rt, plan, planOnly, scratch);
        return 0;
    } catch (error) {
        rt.err(`cfn-deploy: ${error instanceof Error ? error.message : String(error)}`);
        return error instanceof Stop ? error.exitCode : 1;
    } finally {
        rmSync(scratch, { recursive: true, force: true });
    }
}

async function awsCli(args: readonly string[], timeoutMs: number): Promise<AwsResult> {
    try {
        // Without retries: after a lost answer to a request that started the update, CloudFormation
        // refuses the repeated one, and that refusal would look as if nothing had been started.
        const attempts = args[0] === 'cloudformation' && args[1] === 'execute-change-set' ? { AWS_MAX_ATTEMPTS: '1' } : {};
        const child = Bun.spawn(['aws', ...args, '--region', REGION, '--output', 'json'], {
            // The legacy error format holds the code in parentheses, "(PreconditionFailed)", which is how this script recognises errors.
            stdin: 'ignore', stdout: 'pipe', stderr: 'pipe', env: { ...process.env, AWS_PAGER: '', AWS_CLI_ERROR_FORMAT: 'legacy', ...attempts }, timeout: timeoutMs, killSignal: 'SIGKILL',
        });
        const [stdout, stderr, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
        return { code, stdout, stderr, timedOut: child.signalCode !== null };
    } catch (error) {
        return { code: 127, stdout: '', stderr: `cannot run aws: ${error instanceof Error ? error.message : String(error)}`, timedOut: false };
    }
}

function checkedOutRelease(): { version: string; commit: string } {
    const version = packageVersion();
    try {
        const git = Bun.spawnSync(['git', 'describe', '--always', '--dirty', '--abbrev=40', '--exclude=*'], { cwd: join(import.meta.dir, '..') });
        if (git.success) { return { version, commit: git.stdout.toString().trim() }; }
    } catch { /* there is no git */ }
    return { version, commit: 'unknown' };
}

if (import.meta.main) {
    process.exitCode = await main(process.argv.slice(2), {
        aws: awsCli, now: Date.now, sleep: Bun.sleep, env: process.env, release: checkedOutRelease,
        out: (line) => { process.stdout.write(`${line}\n`); },
        err: (line) => { process.stderr.write(`${line}\n`); },
    });
}
