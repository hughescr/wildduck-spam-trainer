/**
 * Renders infra/app.yml into the CloudFormation template of the application stack.
 *
 *   bun scripts/cfn-template.ts --out FILE [--zip FILE]
 *
 * As a command it fills in obvious placeholders only, so that a job without AWS access can
 * render and lint the template; scripts/cfn-deploy.ts refuses those placeholders. For a
 * deployment that script renders the real template itself, with the settings from the
 * environment (the GitHub repository variables of the same names: AWS_DEPLOYMENT_BUCKET_NAME,
 * AWS_EXECUTION_ROLE_ARN, TRAINING_PROXY_KEY_PARAMETER and ORIGIN_VERIFY_SECRET_ID) and the two
 * edge settings from SSM.
 *
 * Uses only Bun and Node built-ins: the deploy job runs without installed packages.
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { join } from 'node:path';
import { parseArgs } from 'node:util';

/** The application stack, which must exist already. */
export const STACK_NAME = 'wildduck-spam-trainer-prod';
/** The region of the application stack. */
export const REGION = 'us-west-2';
/** The stack's own tags. CloudFormation copies them to every taggable resource, so a change touches all of them. */
export const STACK_TAGS: Readonly<Record<string, string>> = { Project: 'Email', Service: 'wildduck-spam-trainer', STAGE: 'prod' };
/**
 * The resource types that every change set declares. The deploy role may create a change set only
 * if it declares no type outside the same list in ServiceStackChangeSet (infra/bootstrap.yml),
 * which takes effect only when an administrator updates the bootstrap stack. The list has the
 * types of infra/app.yml and AWS::Lambda::Version, of which the stack has no resource:
 * scripts/cfn-gate.ts refuses every change to one.
 */
export const RESOURCE_TYPES: readonly string[] = [
    'AWS::CloudFront::Distribution', 'AWS::CloudFront::Function', 'AWS::Lambda::Function', 'AWS::Lambda::Permission', 'AWS::Lambda::Url', 'AWS::Lambda::Version', 'AWS::Logs::LogGroup', 'AWS::Route53::RecordSet',
];
/** The logical id of the Lambda function. */
export const FUNCTION_ID = 'WebhookLambdaFunction';
/** The logical id of the CloudFront viewer-request function. */
export const VIEWER_FUNCTION_ID = 'ViewerRequestFunction';
/** The logical id of the CloudFront distribution. */
export const DISTRIBUTION_ID = 'PublicDistribution';
/** The zip that `bun run build` writes. */
export const DEFAULT_ZIP = 'dist/function.zip';
const TRAINING_PROXY_KEY_PARAMETER = '/wildduck-spam-trainer/prod/training-proxy-key';
const ORIGIN_VERIFY_SECRET_ID = 'wildduck-spam-trainer/prod/origin-verify-key';
/** Inside the only prefix that the CI role may read and write (GitHubDeployRole in infra/bootstrap.yml). */
const ARTIFACT_PREFIX = 'serverless/wildduck-spam-trainer/prod/sha256/';
const PLACEHOLDER = 'UNCONFIGURED';
const PLACEHOLDER_BUCKET = 'wildduck-spam-trainer-artifacts-unconfigured';
const PLACEHOLDER_ACCOUNT = '000000000000';
const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/u;
const ROLE_ARN = /^arn:aws:iam::(\d{12}):role\/wildduck-spam-trainer-prod-execution$/u;
const VERSION = /^\d+\.\d+\.\d+$/u;

/** A JSON object of unknown content. */
export type JsonObject = { [key: string]: unknown };
/** The parts of a CloudFormation template that these scripts use. */
export interface Template extends JsonObject { Description: string; Resources: Record<string, JsonObject>; Outputs: Record<string, JsonObject> }
/** The checked deployment settings from the environment. */
export interface Settings { account: string; bucket: string; roleArn: string; trainingKeyParameter: string; originSecretId: string }
/** The two settings that the administrator keeps in SSM. */
export interface EdgeSettings { allowedSourceIps: string; rotationSerial: string }
/** The code to run: the S3 key of its zip and the version in the function's Description. */
export interface Release { key: string; version: string }

/**
 * Where the edge settings are and what they must look like. The patterns are those of
 * infra/bootstrap.yml: the allowlist becomes part of the viewer function's source, so nothing
 * that could end its string literal may pass.
 */
export const EDGE_SETTINGS: Readonly<Record<keyof EdgeSettings, { parameter: string; pattern: RegExp; label: string }>> = {
    allowedSourceIps: { parameter: '/wildduck-spam-trainer/prod/allowed-source-ips', pattern: /^[0-9A-Fa-f.:]{2,45}(,[0-9A-Fa-f.:]{2,45}){0,49}$/, label: 'source-IP allowlist' },
    rotationSerial: { parameter: '/wildduck-spam-trainer/prod/origin-secret-rotation-serial', pattern: /^[0-9]{1,9}$/, label: 'origin rotation serial' },
};

/** Whether a JSON value is an object, not an array or null. */
export const isObject = (value: unknown): value is JsonObject => typeof value === 'object' && value !== null && !Array.isArray(value);
/** The value at a path of object keys, or undefined. */
export const at = (value: unknown, ...path: string[]): unknown => path.reduce((inner, name) => isObject(inner) ? inner[name] : undefined, value);
/** The sha256 of the data in lower-case hexadecimal digits. */
export const sha256Hex = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex');
/** The S3 key of the zip whose bytes have this sha256. */
export const artifactKey = (sha256: string): string => `${ARTIFACT_PREFIX}${sha256}.zip`;
/** Whether the value is a release version, such as 1.2.3. */
export const isVersion = (value: unknown): value is string => typeof value === 'string' && VERSION.test(value);
/**
 * Whether this is an IP address for the viewer function, which skips an entry that it cannot
 * read. Like that function, and unlike isIP, it takes leading zeros in dotted octets of up to
 * three digits.
 */
const isAddress = (text: string): boolean => isIP(text.replace(/(?<![0-9])[0-9]{1,3}(?:\.[0-9]{1,3}){3}$/u, tail => tail.split('.').map(Number).join('.'))) !== 0;
/** Whether the whole value, to its last character, is a legal value of this edge setting. Every entry of an allowlist must be an address. */
export const isEdgeSetting = (name: keyof EdgeSettings, value: unknown): value is string => typeof value === 'string' && EDGE_SETTINGS[name].pattern.exec(value)?.[0] === value
    && (name !== 'allowedSourceIps' || value.split(',').every(isAddress));

/**
 * Every path at which two JSON values differ. The order of object keys does not matter. It names
 * paths and never values, because values can hold the allowlist or the viewer function's source.
 */
export function differences(live: unknown, rendered: unknown, path = ''): string[] {
    if (Array.isArray(live) && Array.isArray(rendered) && live.length === rendered.length) {
        return live.flatMap((value, index) => differences(value, rendered[index], `${path}[${index}]`));
    }
    if (isObject(live) && isObject(rendered)) {
        return [...new Set([...Object.keys(live), ...Object.keys(rendered)])].flatMap(key => differences(live[key], rendered[key], path ? `${path}.${key}` : key));
    }
    if (Object.is(live, rendered)) { return []; }
    if (live === undefined) { return [`${path} is added`]; }
    return [rendered === undefined ? `${path} is removed` : `${path} differs`];
}

/** Reads and checks the deployment settings of the environment. It never reads an edge setting from there. */
export function readSettings(env: Readonly<Record<string, string | undefined>>): Settings {
    const required = (name: string): string => {
        const value = env[name];
        if (!value) { throw new Error(`${name} is not set`); }
        return value;
    };
    const bucket = required('AWS_DEPLOYMENT_BUCKET_NAME');
    const roleArn = required('AWS_EXECUTION_ROLE_ARN');
    const account = ROLE_ARN.exec(roleArn)?.[1];
    if (!BUCKET.test(bucket)) { throw new Error('AWS_DEPLOYMENT_BUCKET_NAME is not a bucket name'); }
    if (account === undefined) { throw new Error('AWS_EXECUTION_ROLE_ARN is not the ARN of the role wildduck-spam-trainer-prod-execution'); }
    if (bucket === PLACEHOLDER_BUCKET || account === PLACEHOLDER_ACCOUNT) { throw new Error('the deployment settings are placeholders'); }
    const trainingKeyParameter = required('TRAINING_PROXY_KEY_PARAMETER');
    if (trainingKeyParameter !== TRAINING_PROXY_KEY_PARAMETER) { throw new Error('Unexpected training proxy key parameter name'); }
    const originSecretId = required('ORIGIN_VERIFY_SECRET_ID');
    if (originSecretId !== ORIGIN_VERIFY_SECRET_ID) { throw new Error('Unexpected origin verification secret name'); }
    return { account, bucket, roleArn, trainingKeyParameter, originSecretId };
}

/** The template that runs this release with these settings. */
export function render(settings: Settings, edge: EdgeSettings, release: Release): Template {
    const values = new Map<string, string>([
        ['ArtifactBucket', settings.bucket],
        ['ArtifactKey', release.key],
        ['ReleaseVersion', release.version],
        ['ExecutionRoleArn', settings.roleArn],
        ['TrainingProxyKeyParameter', settings.trainingKeyParameter],
        ['OriginVerifySecretId', settings.originSecretId],
        ['AllowedSourceIps', edge.allowedSourceIps],
        ['OriginSecretRotationSerial', edge.rotationSerial],
    ]);
    // One pass, with a function: what a value contains is never read as a placeholder or as a replacement pattern.
    const fillText = (text: string): string => text.replaceAll(/<<([A-Za-z]+)>>/gu, (_placeholder, name: string) => {
        const value = values.get(name);
        if (value === undefined) { throw new Error(`infra/app.yml uses the unknown placeholder <<${name}>>`); }
        return value;
    });
    const fill = (value: unknown): unknown => {
        if (Array.isArray(value)) { return value.map(fill); }
        if (isObject(value)) { return Object.fromEntries(Object.entries(value).map(([name, inner]) => [name, fill(inner)])); }
        return typeof value === 'string' ? fillText(value) : value;
    };
    return fill(Bun.YAML.parse(readFileSync(join(import.meta.dir, '..', 'infra', 'app.yml'), 'utf8'))) as Template;
}

/** The template with placeholders for every setting, for linting only. */
export function renderPlaceholders(release: Release): Template {
    return render({
        account: PLACEHOLDER_ACCOUNT, bucket: PLACEHOLDER_BUCKET, roleArn: `arn:aws:iam::${PLACEHOLDER_ACCOUNT}:role/wildduck-spam-trainer-prod-execution`,
        trainingKeyParameter: PLACEHOLDER, originSecretId: PLACEHOLDER,
    }, { allowedSourceIps: PLACEHOLDER, rotationSerial: PLACEHOLDER }, release);
}

/** The edge settings that a template holds: the allowlist in the viewer function's first line, and the serial in the distribution's Comment. */
export function edgeSettingsOf(template: JsonObject): EdgeSettings {
    const code = at(template, 'Resources', VIEWER_FUNCTION_ID, 'Properties', 'FunctionCode');
    const comment = at(template, 'Resources', DISTRIBUTION_ID, 'Properties', 'DistributionConfig', 'Comment');
    const allowedSourceIps = typeof code === 'string' ? /^var ALLOWED_SOURCE_IPS = '([^'\n]*)';\n/u.exec(code)?.[1] : undefined;
    const rotationSerial = typeof comment === 'string' ? /^wildduck-spam-trainer webhook edge \(origin secret serial ([^)]*)\)$/u.exec(comment)?.[1] : undefined;
    if (!isEdgeSetting('allowedSourceIps', allowedSourceIps)) { throw new Error('the template holds no valid source-IP allowlist'); }
    if (!isEdgeSetting('rotationSerial', rotationSerial)) { throw new Error('the template holds no valid origin rotation serial'); }
    return { allowedSourceIps, rotationSerial };
}

/** The artifact location, account and release version of a template; refuses unexpected or placeholder settings. */
export function targetOf(template: JsonObject): { bucket: string; key: string; account: string; version: string } {
    const properties = at(template, 'Resources', FUNCTION_ID, 'Properties');
    const code = at(properties, 'Code');
    // Nothing else, above all no S3ObjectVersion: the key names the bytes, and a version could select others.
    const { S3Bucket: bucket, S3Key: key, ...others } = isObject(code) ? code : {};
    if (typeof bucket !== 'string' || typeof key !== 'string' || Object.keys(others).length > 0) { throw new Error(`the Code of the template's ${FUNCTION_ID} must be exactly S3Bucket and S3Key`); }
    const account = ROLE_ARN.exec(String(at(properties, 'Role')))?.[1];
    if (account === undefined || account === PLACEHOLDER_ACCOUNT || bucket === PLACEHOLDER_BUCKET) { throw new Error('the template was rendered without the real deployment settings'); }
    const names = at(properties, 'Environment', 'Variables');
    if (at(names, 'TRAINING_PROXY_KEY_PARAMETER') !== TRAINING_PROXY_KEY_PARAMETER) { throw new Error('Unexpected training proxy key parameter name'); }
    if (at(names, 'ORIGIN_VERIFY_SECRET_ID') !== ORIGIN_VERIFY_SECRET_ID) { throw new Error('Unexpected origin verification secret name'); }
    edgeSettingsOf(template);
    const [service, version, ...rest] = String(at(properties, 'Description')).split(' ');
    if (service !== 'wildduck-spam-trainer' || !isVersion(version) || rest.length > 0) { throw new Error(`the Description of the template's ${FUNCTION_ID} is not a release of wildduck-spam-trainer`); }
    return { bucket, key, account, version };
}

/** The version in package.json. */
export function packageVersion(): string {
    const { version } = JSON.parse(readFileSync(join(import.meta.dir, '..', 'package.json'), 'utf8')) as { version?: unknown };
    if (!isVersion(version)) { throw new Error('package.json has no release version'); }
    return version;
}

/** The exact text of a template that is written to a file or sent to CloudFormation. */
export const serialize = (template: Template): string => `${JSON.stringify(template, null, 2)}\n`;

if (import.meta.main) {
    try {
        const { values } = parseArgs({ options: { out: { type: 'string' }, zip: { type: 'string', default: DEFAULT_ZIP } } });
        if (!values.out) { throw new Error('--out FILE is required'); }
        const text = serialize(renderPlaceholders({ key: artifactKey(sha256Hex(readFileSync(values.zip))), version: packageVersion() }));
        writeFileSync(values.out, text);
        process.stdout.write(`Rendered ${values.out} with placeholders, for linting only: sha256 ${sha256Hex(text)}\n`);
    } catch (error) {
        process.stderr.write(`cfn-template: ${error instanceof Error ? error.message : String(error)}\n`);
        process.exitCode = 1;
    }
}
