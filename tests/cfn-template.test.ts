import { afterAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compareTemplates, renderTakeover } from '../scripts/cfn-equivalence';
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
const liveFile = join(import.meta.dir, 'fixtures', 'live-template.json');
type Live = { Description: string; Resources: Record<string, { Type: string; Properties: JsonObject; [key: string]: unknown }>; Outputs: Record<string, JsonObject>; [key: string]: unknown };
/** A fresh copy of the template that the Serverless Framework deployed (account, bucket name, code key, published version and allowlist replaced). */
const liveTemplate = () => JSON.parse(readFileSync(liveFile, 'utf8')) as Live;
const codeOf = (template: JsonObject) => String(at(template, 'Resources', 'ViewerRequestFunction', 'Properties', 'FunctionCode'));
const functionOf = (template: Template) => template.Resources.WebhookLambdaFunction as { Properties: JsonObject };

test('a normal render holds the live resources with the new code location and version, without a published version or exports', () => {
    const template = render(settings, EDGE, release);
    const expected = Object.fromEntries(Object.entries(liveTemplate().Resources).filter(([, resource]) => resource.Type !== 'AWS::Lambda::Version'));
    Object.assign((expected.WebhookLambdaFunction as { Properties: JsonObject }).Properties, {
        Code: { S3Bucket: ENV.AWS_DEPLOYMENT_BUCKET_NAME, S3Key: `serverless/wildduck-spam-trainer/prod/sha256/${SHA}.zip` }, Description: 'wildduck-spam-trainer 1.2.3',
    });
    expect(template.Resources).toEqual(expected);
    expect(Object.keys(template.Outputs).sort()).toEqual(['DistributionDomainName', 'DistributionId', 'PublicWebhookUrl', 'WebhookLambdaFunctionUrl']);
    for (const [name, output] of Object.entries(template.Outputs)) {
        expect(output.Value).toEqual(liveTemplate().Outputs[name]?.Value);
        expect(output).not.toHaveProperty('Export');
    }
    expect(serialize(template)).not.toContain('<<');
});

describe('placeholders', () => {
    test('the source of the viewer function is byte-identical to the live one with the live allowlist', () => {
        expect(codeOf(render(settings, EDGE, release))).toBe(codeOf(liveTemplate()));
        // Another allowlist changes its first line only.
        const other = codeOf(render(settings, { ...EDGE, allowedSourceIps: '198.51.100.7' }, release));
        expect(other.split('\n')[0]).toBe('var ALLOWED_SOURCE_IPS = \'198.51.100.7\';');
        expect(other.slice(other.indexOf('\n'))).toBe(codeOf(liveTemplate()).slice(codeOf(liveTemplate()).indexOf('\n')));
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

describe('the takeover', () => {
    test('its template differs from the live one only in what is expected', () => {
        const live = liveTemplate();
        const takeover = renderTakeover(settings, EDGE, live);
        expect(takeover.Resources).toEqual(live.Resources);
        expect(takeover.Outputs.WebhookLambdaFunctionQualifiedArn).toEqual(live.Outputs.WebhookLambdaFunctionQualifiedArn ?? {});
        expect(compareTemplates(live, takeover)).toEqual({ differences: [], notes: [
            'output ServerlessDeploymentBucketName is dropped, with its export', 'output WebhookLambdaFunctionUrl stays, without its export', 'the Description of the template changes',
        ] });
    });

    test('the comparison reports every other difference by its path', () => {
        const different = (edit: (live: Live) => void, edge = EDGE) => {
            const live = liveTemplate();
            edit(live);
            return compareTemplates(live, renderTakeover(settings, edge, live)).differences;
        };
        const distribution = (live: Live) => live.Resources.PublicDistribution as Live['Resources'][string];
        expect(different((live) => { distribution(live).Properties.Tags = []; })).toEqual(['Resources.PublicDistribution.Properties.Tags differs']);
        expect(different((live) => { delete distribution(live).DeletionPolicy; })).toEqual(['Resources.PublicDistribution.DeletionPolicy is added']);
        expect(different((live) => { live.Resources.Extra = { Type: 'AWS::SNS::Topic', Properties: {} }; })).toEqual(['Resources.Extra is removed']);
        expect(different((live) => { live.Outputs.Extra = { Value: 'x' }; })).toEqual(['Outputs.Extra is removed']);
        expect(different((live) => { live.Parameters = {}; })).toEqual(['Parameters is removed']);
        // SSM was changed after the last deployment.
        expect(different(() => undefined, { ...EDGE, allowedSourceIps: '198.51.100.7' })).toEqual(['Resources.ViewerRequestFunction.Properties.FunctionCode differs']);
        expect(different(() => undefined, { ...EDGE, rotationSerial: '2' })).toEqual(['Resources.PublicDistribution.Properties.DistributionConfig.Comment differs']);
        expect(() => renderTakeover({ ...settings, bucket: 'other' }, EDGE, liveTemplate())).toThrow('not the bucket of the live template');
    });
});

const run = (script: string, args: string[], env: Record<string, string>) => {
    const result = Bun.spawnSync([process.execPath, '--no-install', join(root, 'scripts', script), ...args], { cwd: scratch, env });
    return { code: result.exitCode, out: result.stdout.toString(), err: result.stderr.toString() };
};

test('the render command writes placeholders only, whatever the environment holds', () => {
    const zip = join(scratch, 'function.zip');
    const out = join(scratch, 'template.json');
    writeFileSync(zip, 'zip bytes');
    const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { version: string };
    for (const env of [{}, ENV]) {
        expect(run('cfn-template.ts', ['--zip', zip, '--out', out], env)).toMatchObject({ code: 0, err: '' });
        expect(readFileSync(out, 'utf8')).toBe(serialize(renderPlaceholders({ key: artifactKey(sha256Hex('zip bytes')), version })));
    }
    expect(run('cfn-template.ts', ['--zip', zip], ENV)).toMatchObject({ code: 1, err: 'cfn-template: --out FILE is required\n' });
});

test('the equivalence command succeeds only without an unexpected difference, and shows no value', () => {
    const accepted = run('cfn-equivalence.ts', [liveFile], ENV);
    expect(accepted).toMatchObject({ code: 0, err: '' });
    expect(accepted.out).toEndWith('No unexpected difference: the takeover changes no resource.\n');
    const changed = liveTemplate();
    const { Properties: viewer } = changed.Resources.ViewerRequestFunction as Live['Resources'][string];
    viewer.FunctionCode = `${String(viewer.FunctionCode)}// 192.0.2.10\n`;
    const file = join(scratch, 'changed.json');
    writeFileSync(file, JSON.stringify(changed));
    expect(run('cfn-equivalence.ts', [file], ENV)).toMatchObject({ code: 1, err: 'DIFFERENT: Resources.ViewerRequestFunction.Properties.FunctionCode differs\n' });
    writeFileSync(file, '{"FunctionCode": 192.0.2.10');
    expect(run('cfn-equivalence.ts', [file], ENV)).toEqual({ code: 1, out: '', err: `cfn-equivalence: ${file} cannot be read as JSON\n` });
    writeFileSync(file, '{"TemplateBody": {}}');
    expect(run('cfn-equivalence.ts', [file], ENV).err).toContain('is not a template: save the TemplateBody');
    expect(run('cfn-equivalence.ts', [], ENV)).toMatchObject({ code: 1, err: 'cfn-equivalence: usage: bun scripts/cfn-equivalence.ts LIVE.json\n' });
});
