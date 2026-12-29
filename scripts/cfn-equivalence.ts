/**
 * The takeover of the stack that the Serverless Framework deployed: renders infra/app.yml with
 * the live template's own code location, release version and published version, and shows that
 * this changes no resource.
 *
 *   bun scripts/cfn-equivalence.ts LIVE.json
 *
 * LIVE.json is the TemplateBody that `aws cloudformation get-template` returns. The command does
 * not call AWS: it takes the allowlist and the rotation serial from LIVE.json. Expected
 * differences are printed as notes; any other difference fails. The output names paths, never
 * values, because LIVE.json holds the allowlist.
 */
import { readFileSync } from 'node:fs';
import { differences, type EdgeSettings, edgeSettingsOf, isObject, type JsonObject, readSettings, render, type Settings, targetOf, type Template } from './cfn-template';

/** An output that only the Serverless Framework adds: while the stack has it, the stack has not been taken over. */
export const LEGACY_OUTPUT = 'ServerlessDeploymentBucketName';
/** The output that names the published version, and leaves the stack together with it. */
export const VERSION_OUTPUT = 'WebhookLambdaFunctionQualifiedArn';
const URL_OUTPUT = 'WebhookLambdaFunctionUrl';

/** The render that keeps the live code, Description, published version and version output. The next normal deployment drops the last two. */
export function renderTakeover(settings: Settings, edge: EdgeSettings, live: JsonObject): Template {
    const { bucket, key, version } = targetOf(live);
    if (bucket !== settings.bucket) { throw new Error('AWS_DEPLOYMENT_BUCKET_NAME is not the bucket of the live template'); }
    const versions = Object.entries(isObject(live.Resources) ? live.Resources : {}).filter(([, resource]) => isObject(resource) && resource.Type === 'AWS::Lambda::Version');
    const versionOutput = isObject(live.Outputs) ? live.Outputs[VERSION_OUTPUT] : undefined;
    const template = render(settings, edge, { key, version });
    return {
        ...template,
        Resources: { ...template.Resources, ...Object.fromEntries(versions) as Record<string, JsonObject> },
        Outputs: { ...template.Outputs, ...isObject(versionOutput) ? { [VERSION_OUTPUT]: versionOutput } : {} },
    };
}

/** Compares everything except the expected differences, which are returned as notes. */
export function compareTemplates(live: JsonObject, rendered: Template): { differences: string[]; notes: string[] } {
    const notes: string[] = [];
    const outputs: JsonObject = isObject(live.Outputs) ? { ...live.Outputs } : {};
    if (outputs[LEGACY_OUTPUT] !== undefined) {
        notes.push(`output ${LEGACY_OUTPUT} is dropped, with its export`);
        delete outputs[LEGACY_OUTPUT];
    }
    const url = outputs[URL_OUTPUT];
    if (isObject(url) && url.Export !== undefined) {
        const { Export: _export, ...kept } = url;
        notes.push(`output ${URL_OUTPUT} stays, without its export`);
        outputs[URL_OUTPUT] = kept;
    }
    if (live.Description !== rendered.Description) { notes.push('the Description of the template changes'); }
    return { differences: differences({ ...live, Description: null, Outputs: outputs }, { ...rendered, Description: null }), notes };
}

/** Reads a saved TemplateBody. */
export function readLiveTemplate(file: string): JsonObject {
    let live: unknown;
    // The parser's own message can repeat a part of the file.
    try { live = JSON.parse(readFileSync(file, 'utf8')); } catch { throw new Error(`${file} cannot be read as JSON`); }
    if (!isObject(live) || !isObject(live.Resources)) { throw new Error(`${file} is not a template: save the TemplateBody of get-template`); }
    return live;
}

if (import.meta.main) {
    const out = (line: string): void => { process.stdout.write(`${line}\n`); };
    const err = (line: string): void => { process.stderr.write(`${line}\n`); };
    try {
        const file = process.argv[2];
        if (!file) { throw new Error('usage: bun scripts/cfn-equivalence.ts LIVE.json'); }
        const live = readLiveTemplate(file);
        const result = compareTemplates(live, renderTakeover(readSettings(process.env), edgeSettingsOf(live), live));
        for (const note of result.notes) { out(`expected: ${note}`); }
        for (const difference of result.differences) { err(`DIFFERENT: ${difference}`); }
        out(result.differences.length === 0 ? 'No unexpected difference: the takeover changes no resource.' : `${result.differences.length} unexpected difference(s).`);
        process.exitCode = result.differences.length === 0 ? 0 : 1;
    } catch (error) {
        err(`cfn-equivalence: ${error instanceof Error ? error.message : String(error)}`);
        process.exitCode = 1;
    }
}
