import { describe, expect, test } from 'bun:test';
import { gate } from '../scripts/cfn-gate';

type Change = Record<string, unknown>;
type Detail = { Target: Record<string, unknown>; [key: string]: unknown };

const wrap = (change: Change) => ({ Type: 'Resource', ResourceChange: change });
const edit = (Name: string, over: Change = {}, target: Change = {}): Detail => ({ Target: { Attribute: 'Properties', Name, RequiresRecreation: 'Never', ...target }, Evaluation: 'Static', ChangeSource: 'DirectModification', ...over });
const reevaluated = (Name: string, CausingEntity: string, over: Change = {}, target: Change = {}): Detail => ({ Target: { Attribute: 'Properties', Name, ...target }, Evaluation: 'Dynamic', ChangeSource: 'ResourceAttribute', CausingEntity, ...over });
const modify = (LogicalResourceId: string, ResourceType: string, Details: unknown, over: Change = {}): Change => ({ Action: 'Modify', LogicalResourceId, ResourceType, Replacement: 'False', Scope: ['Properties'], Details, ...over });

const lambda = (over: Change = {}) => modify('WebhookLambdaFunction', 'AWS::Lambda::Function', [edit('Code'), edit('Description')], over);
const logGroup = (over: Change = {}) => modify('WebhookLogGroup', 'AWS::Logs::LogGroup', [edit('RetentionInDays')], over);
const viewer = (over: Change = {}) => modify('ViewerRequestFunction', 'AWS::CloudFront::Function', [edit('FunctionCode'), edit('FunctionConfig')], over);
const url = (over: Change = {}) => modify('WebhookLambdaFunctionUrl', 'AWS::Lambda::Url', [reevaluated('TargetFunctionArn', 'WebhookLambdaFunction.Arn')], { Replacement: 'Conditional', ...over });
const permission = (id: string) => (over: Change = {}) => modify(id, 'AWS::Lambda::Permission', [reevaluated('FunctionName', 'WebhookLambdaFunction.Arn')], { Replacement: 'Conditional', ...over });
const distribution = (over: Change = {}) => modify('PublicDistribution', 'AWS::CloudFront::Distribution', [reevaluated('DistributionConfig', 'WebhookLambdaFunctionUrl.FunctionUrl')], over);
const dns = (id: string) => (over: Change = {}) => modify(id, 'AWS::Route53::RecordSet', [reevaluated('AliasTarget', 'PublicDistribution.DomainName')], over);
const oldVersion = (over: Change = {}): Change => ({ Action: 'Remove', LogicalResourceId: 'WebhookLambdaVersionOld', ResourceType: 'AWS::Lambda::Version', PolicyAction: 'Retain', ...over });
const permissions = ['WebhookLambdaPermissionFnUrl', 'WebhookLambdaPermissionFnUrlInvokeFunction'].map(id => permission(id)());
const records = ['PublicDnsA', 'PublicDnsAAAA'].map(id => dns(id)());
/** Everything that a code deployment is expected to list. */
const cascade = [lambda(), url(), ...permissions, distribution(), ...records];

/** Which of the changes the gate accepts. */
const accepted = (changes: Change[], noResourceChanges = false) => gate(changes.map(wrap), noResourceChanges).map(verdict => verdict.refusal === undefined);
const all = (changes: Change[], verdict: boolean) => { expect(accepted(changes)).toEqual(changes.map(() => verdict)); };

describe('accepts', () => {
    test('the first and every later code deployment, in any order', () => {
        all(cascade, true);
        all([...cascade].reverse(), true);
        all([...cascade, oldVersion(), logGroup()], true);
        all([], true);
    });

    test('an allowlist change, with the re-evaluations that it causes', () => {
        const byViewer = distribution({ Details: [reevaluated('DistributionConfig', 'ViewerRequestFunction.FunctionARN')] });
        all([viewer(), byViewer, ...records], true);
        all([viewer({ Details: [edit('FunctionCode')] })], true);
        // Code and allowlist together: two causes for one distribution.
        all([...cascade.filter(change => change.LogicalResourceId !== 'PublicDistribution'), viewer(), distribution({ Details: [...distribution().Details as Detail[], ...byViewer.Details as Detail[]] })], true);
    });

    test('an edit of DistributionConfig in place, alone or with re-evaluations', () => {
        for (const Evaluation of ['Static', 'Dynamic']) {
            all([distribution({ Details: [edit('DistributionConfig', { Evaluation })] }), ...records], true);
            all([...cascade.filter(change => change.LogicalResourceId !== 'PublicDistribution'), distribution({ Details: [edit('DistributionConfig', { Evaluation }), ...distribution().Details as Detail[]] })], true);
        }
    });
});

test('a takeover accepts no change at all', () => {
    const changes = [...cascade, viewer(), logGroup(), oldVersion()];
    expect(gate(changes.map(wrap), true).map(verdict => verdict.refusal)).toEqual(changes.map(() => 'no resource may change in the takeover'));
});

const every: [string, (over?: Change) => Change, string][] = [
    ['WebhookLambdaFunction', lambda, 'the function may only be modified in place, without a change to its name'],
    ['WebhookLogGroup', logGroup, 'the log group may only be modified in place, in RetentionInDays and Tags'],
    ['ViewerRequestFunction', viewer, 'the viewer function may only be modified in place, in FunctionCode and FunctionConfig'],
    ['PublicDistribution', distribution, 'the distribution may only be modified in place, in DistributionConfig'],
    ...(['WebhookLambdaPermissionFnUrl', 'WebhookLambdaPermissionFnUrlInvokeFunction'].map(id => [id, permission(id), 'only a re-evaluation caused by an allowed change'] as [string, (over?: Change) => Change, string])),
    ['WebhookLambdaFunctionUrl', url, 'only a re-evaluation caused by an allowed change'],
    ...(['PublicDnsA', 'PublicDnsAAAA'].map(id => [id, dns(id), 'only a re-evaluation caused by an allowed change'] as [string, (over?: Change) => Change, string])),
];

describe.each(every)('%s', (id, change, reason) => {
    const conditional = change().Replacement === 'Conditional';
    /** The verdict on this change, with everything that could cause it. */
    const refusal = (over: Change) => gate([...[...cascade, viewer()].filter(other => other.LogicalResourceId !== id), change(over)].map(wrap), false).at(-1)?.refusal;

    test('is accepted as it is', () => { expect(refusal({})).toBeUndefined(); });

    test.each<[string, Change]>([
        ['Replacement True', { Replacement: 'True' }], ['the other Replacement', { Replacement: conditional ? 'False' : 'Conditional' }], ['no Replacement', { Replacement: undefined }],
        ['a replacing policy action', { PolicyAction: 'ReplaceAndRetain' }], ['a removing policy action', { PolicyAction: 'Delete' }],
        ['Add', { Action: 'Add', Replacement: undefined, Scope: [], Details: [] }], ['Add in the form of a modification', { Action: 'Add' }], ['Remove', { Action: 'Remove' }], ['Remove with Retain', { Action: 'Remove', PolicyAction: 'Retain' }],
        ['Import', { Action: 'Import' }], ['Dynamic', { Action: 'Dynamic' }], ['SyncWithActual', { Action: 'SyncWithActual' }], ['an unknown action', { Action: 'Rename' }],
        ['another type', { ResourceType: 'AWS::Lambda::Alias' }],
    ])('refuses %s', (_label, over) => { expect(refusal(over)).toContain(reason); });

    test('refuses the same change of another logical id', () => { expect(refusal({ LogicalResourceId: `${id}2` })).toBe('no change to this resource is allowed'); });
});

describe('details that a change must have', () => {
    const refused = (changes: Change[], change: Change) => { expect(accepted([...changes, change]).at(-1)).toBe(false); };
    const malformed: unknown[] = [undefined, [], [null], [{}], [{ Target: {} }], [{ Target: { Attribute: 'Properties' } }], [{ Target: { Name: 'Code' } }]];

    test('the function: every one names what it changes, and none is the name', () => {
        for (const Details of [...malformed, [edit('Code'), null], [edit('Code'), edit('FunctionName', {}, { RequiresRecreation: 'Always' })]]) { refused([], lambda({ Details })); }
        all([lambda({ Scope: ['Tags'], Details: [{ Target: { Attribute: 'Tags', RequiresRecreation: 'Never' }, Evaluation: 'Static', ChangeSource: 'DirectModification' }] })], true);
    });

    test('the log group: its retention and tags only', () => {
        const tags = { Target: { Attribute: 'Tags', RequiresRecreation: 'Never' }, Evaluation: 'Static', ChangeSource: 'DirectModification' };
        for (const Details of [[edit('RetentionInDays')], [edit('Tags')], [tags], [edit('RetentionInDays'), tags]]) { all([logGroup({ Details })], true); }
        for (const name of ['ResourcePolicyDocument', 'KmsKeyId', 'DataProtectionPolicy', 'FieldIndexPolicies', 'LogGroupClass', 'DeletionProtectionEnabled', 'BearerTokenAuthenticationEnabled', 'LogGroupName']) {
            refused([], logGroup({ Details: [edit(name)] }));
            refused([], logGroup({ Details: [edit('RetentionInDays'), edit(name)] }));
        }
        for (const Details of [...malformed, [edit('RetentionInDays', {}, { Attribute: 'Metadata' })], [edit('RetentionInDays'), { Target: { Attribute: 'DeletionPolicy' }, Evaluation: 'Static', ChangeSource: 'DirectModification' }]]) { refused([], logGroup({ Details })); }
    });

    test('the viewer function: static edits of its code or configuration only', () => {
        const tags = { Target: { Attribute: 'Tags' }, Evaluation: 'Static', ChangeSource: 'DirectModification' };
        for (const Details of [
            ...malformed, [edit('Name', {}, { RequiresRecreation: 'Always' })], [edit('FunctionCode'), edit('Name')], [edit('FunctionCode'), edit('AutoPublish')], [edit('FunctionMetadata')], [tags], [edit('FunctionCode'), tags],
            [edit('FunctionCode', { Evaluation: 'Dynamic' })], [edit('FunctionCode', { ChangeSource: 'ParameterReference' })], [edit('FunctionCode', { ChangeSource: undefined })], [edit('FunctionCode', {}, { Attribute: 'Metadata' })],
        ]) { refused([], viewer({ Details })); }
        for (const Scope of [undefined, [], ['Tags'], ['Properties', 'Tags']]) { refused([], viewer({ Scope })); }
    });

    test('the distribution: only DistributionConfig, edited or re-evaluated for a known cause', () => {
        const causes = [lambda(), url(), viewer()];
        for (const Details of [
            ...malformed, [edit('Tags')], [{ Target: { Attribute: 'Tags' }, Evaluation: 'Static', ChangeSource: 'DirectModification' }], [edit('DistributionConfig'), { Target: { Attribute: 'DeletionPolicy' }, Evaluation: 'Static', ChangeSource: 'DirectModification' }],
            [edit('DistributionConfig', { Evaluation: undefined })], [edit('DistributionConfig', { ChangeSource: undefined })], [edit('DistributionConfig', { ChangeSource: 'NoModification' })], [edit('DistributionConfig', { CausingEntity: 'WebhookLambdaFunction.Arn' })],
            [reevaluated('DistributionConfig', 'WebhookLambdaFunction.Arn')], [reevaluated('DistributionConfig', 'ViewerRequestFunction.Stage')], [reevaluated('DistributionConfig', 'ViewerRequestFunction')],
            [reevaluated('DistributionConfig', 'WebhookLambdaFunctionUrl.FunctionUrl', { Evaluation: 'Static' })], [reevaluated('DistributionConfig', 'WebhookLambdaFunctionUrl.FunctionUrl', { ChangeSource: 'ResourceReference' })],
        ]) { refused(causes, distribution({ Details })); }
        for (const Scope of [undefined, [], ['Tags'], ['Properties', 'DeletionPolicy']]) { refused(causes, distribution({ Scope })); }
    });

    const pure: [string, (over?: Change) => Change, string, string][] = [
        ['WebhookLambdaFunctionUrl', url, 'TargetFunctionArn', 'WebhookLambdaFunction.Arn'],
        ...['WebhookLambdaPermissionFnUrl', 'WebhookLambdaPermissionFnUrlInvokeFunction'].map(id => [id, permission(id), 'FunctionName', 'WebhookLambdaFunction.Arn'] as [string, (over?: Change) => Change, string, string]),
        ...['PublicDnsA', 'PublicDnsAAAA'].map(id => [id, dns(id), 'AliasTarget', 'PublicDistribution.DomainName'] as [string, (over?: Change) => Change, string, string]),
    ];
    test.each(pure)('%s: a pure re-evaluation, and nothing else', (id, change, property, cause) => {
        const causes = [...cascade, viewer()].filter(other => other.LogicalResourceId !== id);
        for (const Details of [
            ...malformed, [edit(property)], [edit(property, { Evaluation: 'Dynamic' })], [reevaluated(property, cause), edit('AuthType')], [reevaluated(property, cause), edit(property)],
            [reevaluated(property, cause, { Evaluation: 'Static' })], [reevaluated(property, cause, { ChangeSource: 'DirectModification' })], [reevaluated(property, 'ViewerRequestFunction.FunctionARN')], [reevaluated(property, cause, { CausingEntity: undefined })],
            [reevaluated('Principal', cause)], [reevaluated(property, cause, {}, { Attribute: 'Metadata' })],
        ]) { refused(causes, change({ Details })); }
        for (const Scope of [undefined, [], ['Tags'], ['Properties', 'Tags']]) { refused(causes, change({ Scope })); }
    });
});

describe('a re-evaluation needs an accepted change of its cause in the same change set', () => {
    test('without the cause it is refused, and so is all that depends on it', () => {
        expect(accepted([url()])).toEqual([false]);
        expect(accepted([distribution()])).toEqual([false]);
        expect(accepted(records)).toEqual([false, false]);
        expect(accepted([url(), ...permissions, distribution(), ...records])).toEqual([false, false, false, false, false, false]);
    });

    test('a refused cause refuses the whole chain', () => {
        for (const over of [{ Replacement: 'True' }, { Replacement: 'Conditional' }, { Action: 'Add' }, { PolicyAction: 'ReplaceAndRetain' }, { Details: [edit('FunctionName')] }]) {
            expect(accepted([lambda(over), ...cascade.slice(1)])).toEqual(cascade.map(() => false));
        }
        expect(accepted([lambda(), url({ Replacement: 'True' }), distribution(), ...records])).toEqual([true, false, false, false, false]);
        expect(accepted([lambda(), url(), distribution({ Replacement: 'True' }), ...records])).toEqual([true, true, false, false, false]);
    });

    test('a cause that is listed twice counts as refused', () => {
        expect(accepted([lambda(), lambda({ Replacement: 'True' }), url()])).toEqual([true, false, false]);
        expect(accepted([lambda(), lambda(), url()])).toEqual([true, true, false]);
    });
});

test('a published version may leave the stack only when it is retained, and is never added', () => {
    all([oldVersion()], true);
    for (const over of [{ PolicyAction: 'Delete' }, { PolicyAction: undefined }, { Action: 'Add', PolicyAction: undefined }, { Action: 'Add' }, { Action: 'Modify', Replacement: 'False' }, { Action: 'Import' }]) {
        expect(gate([wrap(oldVersion(over))], false)[0]?.refusal).toBe('a published version may only leave the stack, with policy action Retain');
    }
});

test.each([
    ['Role', 'AWS::IAM::Role'], ['Other', 'AWS::Lambda::Permission'], ['Other', 'AWS::Lambda::Url'], ['Other', 'AWS::CloudFront::Distribution'], ['Other', 'AWS::CloudFront::Function'], ['Other', 'AWS::Route53::RecordSet'], ['toString', 'AWS::Lambda::Url'],
])('refuses every change to %s (%s)', (LogicalResourceId, ResourceType) => {
    for (const Action of ['Add', 'Modify', 'Remove', 'Import', 'Dynamic', 'SyncWithActual']) {
        expect(gate([lambda(), { Action, LogicalResourceId, ResourceType, Replacement: 'False', Scope: ['Properties'], Details: [] }].map(wrap), false).map(verdict => verdict.refusal)).toEqual([undefined, 'no change to this resource is allowed']);
    }
});

test('refuses what is not a resource change record, and does not show it', () => {
    for (const entry of [null, 'x', { Text: '192.0.2.10' }, { Type: 'Resource' }, { Type: 'Stack', ResourceChange: lambda() }, { Type: 'Resource', ResourceChange: [] }]) {
        expect(gate([entry], false)).toEqual([{ summary: 'an entry of the change set', refusal: 'not a resource change record' }]);
    }
    expect(gate([{ Type: 'Resource', ResourceChange: {} }], false)[0]?.refusal).toBe('no change to this resource is allowed');
});
