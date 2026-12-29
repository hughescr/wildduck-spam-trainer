import { afterAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { artifactKey, at, differences, EDGE_SETTINGS, edgeSettingsOf, isEdgeSetting, type JsonObject, readSettings, render, renderPlaceholders, serialize, sha256Hex, targetOf, type Template } from '../scripts/cfn-template';

const root = join(import.meta.dir, '..');
const scratch = mkdtempSync(join(tmpdir(), 'cfn-template-test-'));
afterAll(() => { rmSync(scratch, { recursive: true, force: true }); });

const ENV = {
    AWS_DEPLOYMENT_BUCKET_NAME: 'wildduck-spam-trainer-artifacts-example', AWS_EXECUTION_ROLE_ARN: 'arn:aws:iam::111122223333:role/wildduck-spam-trainer-prod-execution',
    TRAINING_PROXY_KEY_PARAMETER: '/wildduck-spam-trainer/prod/training-proxy-key', ORIGIN_VERIFY_SECRET_ID: 'wildduck-spam-trainer/prod/origin-verify-key',
};
const settings = readSettings(ENV);
/** The edge settings of the fixture: documentation addresses. */
const EDGE = { allowedSourceIps: '192.0.2.10,2001:db8::a11:10', rotationSerial: '1' };
const SHA = 'a'.repeat(64);
const release = { key: artifactKey(SHA), version: '1.2.3' };
const codeOf = (template: JsonObject) => String(at(template, 'Resources', 'ViewerRequestFunction', 'Properties', 'FunctionCode'));
const functionOf = (template: Template) => template.Resources.WebhookLambdaFunction as { Properties: JsonObject };

/**
 * The fixture is the complete template of the live stack, with an example account, bucket, zip,
 * version and allowlist. The deployment refuses most changes to it, and another logical id, type
 * or name would replace a resource of the public endpoint.
 */
test('the render is exactly the known template', () => {
    const template = render(settings, EDGE, release);
    const known = JSON.parse(readFileSync(join(import.meta.dir, 'fixtures', 'app-template.json'), 'utf8')) as Template;
    expect(template).toEqual(known);
    // Also in the order of its keys.
    expect(serialize(template)).toBe(serialize(known));
});

describe('placeholders', () => {
    test('another allowlist changes only the first line of the viewer function', () => {
        const [first, ...rest] = codeOf(render(settings, { ...EDGE, allowedSourceIps: '198.51.100.7' }, release)).split('\n');
        expect(first).toBe('var ALLOWED_SOURCE_IPS = \'198.51.100.7\';');
        expect(rest).toEqual(codeOf(render(settings, EDGE, release)).split('\n').slice(1));
    });

    test('are filled in inside longer strings', () => {
        const template = render(settings, { ...EDGE, rotationSerial: '42' }, release);
        const config = at(template, 'Resources', 'PublicDistribution', 'Properties', 'DistributionConfig') as { Comment: string; Origins: { OriginCustomHeaders: unknown }[] };
        expect(config.Comment).toBe('wildduck-spam-trainer webhook edge (origin secret serial 42)');
        expect(config.Origins[0]?.OriginCustomHeaders).toEqual([{ HeaderName: 'X-Origin-Verify', HeaderValue: '{{resolve:secretsmanager:wildduck-spam-trainer/prod/origin-verify-key:SecretString}}' }]);
        expect(edgeSettingsOf(template)).toEqual({ ...EDGE, rotationSerial: '42' });
    });

    test('a value is never read as a placeholder or as a replacement pattern', () => {
        for (const version of ['<<AllowedSourceIps>>', '$&', '$\'', '$$']) {
            expect(functionOf(render(settings, EDGE, { ...release, version })).Properties.Description).toBe(`wildduck-spam-trainer ${version}`);
        }
    });

    test('the lint template uses them for every setting, and cannot be deployed', () => {
        const template = renderPlaceholders(release);
        expect(serialize(template)).not.toContain('<<');
        expect(codeOf(template)).toStartWith('var ALLOWED_SOURCE_IPS = \'UNCONFIGURED\';\n');
        expect(() => targetOf(template)).toThrow('without the real deployment settings');
        // Not even with a real function, because its edge settings are placeholders too.
        template.Resources.WebhookLambdaFunction = render(settings, EDGE, release).Resources.WebhookLambdaFunction ?? {};
        expect(() => targetOf(template)).toThrow('no valid source-IP allowlist');
        template.Resources.ViewerRequestFunction = render(settings, EDGE, release).Resources.ViewerRequestFunction ?? {};
        expect(() => targetOf(template)).toThrow('no valid origin rotation serial');
    });
});

describe('settings', () => {
    test('missing, malformed, wrong and placeholder settings are refused', () => {
        // GitHub passes a missing variable as an empty string.
        for (const name of Object.keys(ENV)) { expect(() => readSettings({ ...ENV, [name]: '' })).toThrow(`${name} is not set`); }
        for (const [name, value, message] of [
            ['AWS_DEPLOYMENT_BUCKET_NAME', 'Not A Bucket', 'not a bucket name'], ['AWS_EXECUTION_ROLE_ARN', 'arn:aws:iam::111122223333:role/other', 'not the ARN of the role'],
            ['AWS_EXECUTION_ROLE_ARN', `${ENV.AWS_EXECUTION_ROLE_ARN}\n`, 'not the ARN of the role'], ['TRAINING_PROXY_KEY_PARAMETER', '/other', 'Unexpected training proxy key parameter name'], ['ORIGIN_VERIFY_SECRET_ID', 'other', 'Unexpected origin verification secret name'],
            ['AWS_DEPLOYMENT_BUCKET_NAME', 'wildduck-spam-trainer-artifacts-unconfigured', 'placeholders'], ['AWS_EXECUTION_ROLE_ARN', 'arn:aws:iam::000000000000:role/wildduck-spam-trainer-prod-execution', 'placeholders'],
        ] as const) { expect(() => readSettings({ ...ENV, [name]: value })).toThrow(message); }
        expect(readSettings({ ...ENV, ALLOWED_SOURCE_IPS: 'x', ORIGIN_SECRET_ROTATION_SERIAL: 'x' })).toEqual(settings);
    });

    test('the edge settings have exactly the patterns of infra/bootstrap.yml, matched to the last character', async () => {
        const { Parameters: parameters } = Bun.YAML.parse(await Bun.file(join(root, 'infra', 'bootstrap.yml')).text()) as { Parameters: Record<string, { AllowedPattern: string }> };
        expect(EDGE_SETTINGS.allowedSourceIps.pattern.source).toBe(parameters.AllowedSourceIps?.AllowedPattern ?? '');
        expect(EDGE_SETTINGS.rotationSerial.pattern.source).toBe(parameters.OriginSecretRotationSerial?.AllowedPattern ?? '');
        for (const value of [EDGE.allowedSourceIps, Array.from({ length: 50 }, () => '::1').join(',')]) { expect(isEdgeSetting('allowedSourceIps', value)).toBe(true); }
        for (const value of [`${EDGE.allowedSourceIps}\n`, '192.0.2.1\';x', '', undefined, ['192.0.2.1']]) { expect(isEdgeSetting('allowedSourceIps', value)).toBe(false); }
        // Every entry is an address that the viewer function can read: one that it cannot is skipped there, and that client is locked out.
        for (const address of ['192.0.2.1', '010.000.000.001', '::ffff:192.0.2.2', '::ffff:192.000.002.002', '2001:DB8::1', '::']) {
            expect(isEdgeSetting('allowedSourceIps', address)).toBe(true);
            expect(isEdgeSetting('allowedSourceIps', `192.0.2.1,${address},::1`)).toBe(true);
        }
        for (const text of ['deadbeef', '1.2.3', '192.0.2.256', '1000.0.0.1', '0010.0.0.1', '1.2.3.4.5', '192.0.2.', '2001:db8', '1::2::3', '1:2:3:4:5:6:7:8:9', '::ffff:192.0.2.2:1', '12345::', '..', '::1.2.3']) {
            expect(isEdgeSetting('allowedSourceIps', text)).toBe(false);
            expect(isEdgeSetting('allowedSourceIps', `192.0.2.1,${text},::1`)).toBe(false);
        }
        for (const value of ['1', '123456789']) { expect(isEdgeSetting('rotationSerial', value)).toBe(true); }
        for (const value of ['1\n', '', '1234567890', 1]) { expect(isEdgeSetting('rotationSerial', value)).toBe(false); }
    });
});

describe('a template is a deployment target only', () => {
    test('with the expected settings, whose values it names', () => {
        expect(targetOf(render(settings, EDGE, release))).toEqual({ bucket: ENV.AWS_DEPLOYMENT_BUCKET_NAME, key: release.key, account: '111122223333', version: '1.2.3' });
    });

    test('with a code location of exactly a bucket and a key', () => {
        for (const code of [{ S3ObjectVersion: 'v1' }, { ZipFile: 'x' }, { S3Key: undefined }]) {
            const template = render(settings, EDGE, release);
            const { Properties: properties } = functionOf(template);
            properties.Code = { ...properties.Code as JsonObject, ...code };
            expect(() => targetOf(template)).toThrow('exactly S3Bucket and S3Key');
        }
    });

    test('with the expected resource names and a release version', () => {
        for (const [over, message] of [
            [{ Environment: { Variables: { ...ENV, TRAINING_PROXY_KEY_PARAMETER: 'x' } } }, 'training proxy key parameter name'], [{ Environment: { Variables: { ...ENV, ORIGIN_VERIFY_SECRET_ID: 'x' } } }, 'origin verification secret name'],
            [{ Description: 'wildduck-spam-trainer latest' }, 'not a release'], [{ Description: 'other 1.2.3' }, 'not a release'], [{ Description: 'wildduck-spam-trainer 1.2.3 x' }, 'not a release'],
            [{ Description: 'wildduck-spam-trainer 1.2.3+192.0.2.1' }, 'not a release'], [{ Description: 'wildduck-spam-trainer 1.2.3-rc.1' }, 'not a release'],
        ] as const) {
            const template = render(settings, EDGE, release);
            Object.assign(functionOf(template).Properties, over);
            expect(() => targetOf(template)).toThrow(message);
        }
    });
});

test('differences are paths, without values', () => {
    expect(differences({ a: { b: 'secret 1', same: [1, { c: null }] }, gone: 'secret 2', list: ['x', 'secret 3'] }, { a: { same: [1, { c: null }], b: 'secret 4' }, list: ['x', 'y'], fresh: 'secret 5' }))
        .toEqual(['a.b differs', 'gone is removed', 'list[1] differs', 'fresh is added']);
    expect(differences({ a: [1] }, { a: [1, 2] })).toEqual(['a differs']);
    expect(differences({ a: 1, b: 2 }, { b: 2, a: 1 })).toEqual([]);
});

test('the render command writes placeholders only, whatever the environment holds', () => {
    const run = (args: string[], env: Record<string, string>) => {
        const result = Bun.spawnSync([process.execPath, '--no-install', join(root, 'scripts', 'cfn-template.ts'), ...args], { cwd: scratch, env });
        return { code: result.exitCode, err: result.stderr.toString() };
    };
    const zip = join(scratch, 'function.zip');
    const out = join(scratch, 'template.json');
    writeFileSync(zip, 'zip bytes');
    const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version: string };
    for (const env of [{}, ENV]) {
        expect(run(['--zip', zip, '--out', out], env)).toEqual({ code: 0, err: '' });
        expect(readFileSync(out, 'utf8')).toBe(serialize(renderPlaceholders({ key: artifactKey(sha256Hex('zip bytes')), version })));
    }
    expect(run(['--zip', zip], ENV)).toEqual({ code: 1, err: 'cfn-template: --out FILE is required\n' });
});
