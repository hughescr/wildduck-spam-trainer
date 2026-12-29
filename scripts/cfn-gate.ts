/** The default-deny check of a CloudFormation change set for the application stack. */
import { DISTRIBUTION_ID, FUNCTION_ID, isObject, type JsonObject, VIEWER_FUNCTION_ID } from './cfn-template';

/**
 * A resource that CloudFormation lists because an attribute of another changed resource may have
 * a new value, although nothing about the resource itself was edited.
 */
interface Dependent {
    type: string;
    /** The property that takes the attributes through Fn::GetAtt. */
    property: string;
    /** The attributes, as CloudFormation names them in CausingEntity. */
    causes: readonly string[];
    /**
     * CloudFormation cannot tell before the update that an attribute keeps its value. So it calls
     * the change a conditional replacement when a new value of the property would need one.
     */
    replacement: 'False' | 'Conditional';
}

const DEPENDENTS: Readonly<Record<string, Dependent>> = {
    WebhookLambdaFunctionUrl: { type: 'AWS::Lambda::Url', property: 'TargetFunctionArn', causes: [`${FUNCTION_ID}.Arn`], replacement: 'Conditional' },
    WebhookLambdaPermissionFnUrl: { type: 'AWS::Lambda::Permission', property: 'FunctionName', causes: [`${FUNCTION_ID}.Arn`], replacement: 'Conditional' },
    WebhookLambdaPermissionFnUrlInvokeFunction: { type: 'AWS::Lambda::Permission', property: 'FunctionName', causes: [`${FUNCTION_ID}.Arn`], replacement: 'Conditional' },
    [DISTRIBUTION_ID]: { type: 'AWS::CloudFront::Distribution', property: 'DistributionConfig', causes: ['WebhookLambdaFunctionUrl.FunctionUrl', `${VIEWER_FUNCTION_ID}.FunctionARN`], replacement: 'False' },
    PublicDnsA: { type: 'AWS::Route53::RecordSet', property: 'AliasTarget', causes: [`${DISTRIBUTION_ID}.DomainName`], replacement: 'False' },
    PublicDnsAAAA: { type: 'AWS::Route53::RecordSet', property: 'AliasTarget', causes: [`${DISTRIBUTION_ID}.DomainName`], replacement: 'False' },
};

/** The resources that no deployment may edit: a change set may list them only as re-evaluated. */
export const FROZEN: readonly string[] = Object.keys(DEPENDENTS).filter(id => id !== DISTRIBUTION_ID);
/** The only properties of the log group that a deployment may edit. */
export const LOG_GROUP_EDITS: readonly string[] = ['RetentionInDays', 'Tags'];
/** The only properties of the viewer function that a deployment may edit. */
export const VIEWER_FUNCTION_EDITS: readonly string[] = ['FunctionCode', 'FunctionConfig'];

/** The verdict on one change: accepted unless there is a refusal. */
export interface Verdict { summary: string; refusal?: string }

const recordOf = (entry: unknown): JsonObject | undefined => isObject(entry) && entry.Type === 'Resource' && isObject(entry.ResourceChange) ? entry.ResourceChange : undefined;
const targetOf = (detail: JsonObject): JsonObject => isObject(detail.Target) ? detail.Target : {};
/** The details of a change, or none when one of them is malformed. */
const detailsOf = (change: JsonObject): JsonObject[] => Array.isArray(change.Details) && change.Details.every(isObject) ? change.Details : [];
const modifies = (change: JsonObject, type: string, replacement: Dependent['replacement']): boolean => change.ResourceType === type && change.Action === 'Modify' && change.Replacement === replacement && change.PolicyAction === undefined;
const onlyProperties = (change: JsonObject): boolean => Array.isArray(change.Scope) && change.Scope.length === 1 && change.Scope[0] === 'Properties';
const isProperty = (detail: JsonObject, names: readonly string[]): boolean => targetOf(detail).Attribute === 'Properties' && names.includes(String(targetOf(detail).Name));

/** A detail that says what it changes (a property is named; tags and the like are not), and that is not the function's name. */
function leavesNameAlone(detail: JsonObject): boolean {
    const { Attribute: attribute, Name: name } = targetOf(detail);
    return typeof attribute === 'string' && (attribute !== 'Properties' || typeof name === 'string') && name !== 'FunctionName';
}

/** Why this change is not allowed, or undefined when it is one of the few that are. `isAccepted` tells whether another resource is changed, by an allowed change. */
function refusalOf(change: JsonObject, isAccepted: (id: string) => boolean): string | undefined {
    const { Action: action, LogicalResourceId: id, ResourceType: type } = change;
    const details = detailsOf(change);
    if (type === 'AWS::Lambda::Version') {
        return action === 'Remove' && change.PolicyAction === 'Retain' ? undefined : 'a published version may only leave the stack, with policy action Retain';
    }
    if (id === FUNCTION_ID) {
        return modifies(change, 'AWS::Lambda::Function', 'False') && details.length > 0 && details.every(leavesNameAlone)
            ? undefined
            : 'the function may only be modified in place, without a change to its name';
    }
    if (id === 'WebhookLogGroup') {
        // CloudFormation names a change of the tags by the attribute Tags, not as a property.
        return modifies(change, 'AWS::Logs::LogGroup', 'False') && details.length > 0 && details.every(detail => isProperty(detail, LOG_GROUP_EDITS) || targetOf(detail).Attribute === 'Tags')
            ? undefined
            : `the log group may only be modified in place, in ${LOG_GROUP_EDITS.join(' and ')}`;
    }
    if (id === VIEWER_FUNCTION_ID) {
        return modifies(change, 'AWS::CloudFront::Function', 'False') && onlyProperties(change) && details.length > 0
            && details.every(detail => detail.ChangeSource === 'DirectModification' && detail.Evaluation === 'Static' && isProperty(detail, VIEWER_FUNCTION_EDITS))
            ? undefined
            : `the viewer function may only be modified in place, in ${VIEWER_FUNCTION_EDITS.join(' and ')}`;
    }
    const dependent = typeof id === 'string' && Object.hasOwn(DEPENDENTS, id) ? DEPENDENTS[id] : undefined;
    if (dependent) {
        const isReevaluation = (detail: JsonObject): boolean => detail.Evaluation === 'Dynamic' && detail.ChangeSource === 'ResourceAttribute'
            && dependent.causes.includes(String(detail.CausingEntity)) && isAccepted(String(detail.CausingEntity).split('.')[0] ?? '');
        // A change set does not say what the edit in DistributionConfig is. scripts/cfn-deploy.ts
        // compares the templates, and accepts only another rotation serial in the Comment.
        const isDistributionEdit = (detail: JsonObject): boolean => id === DISTRIBUTION_ID && detail.ChangeSource === 'DirectModification'
            && (detail.Evaluation === 'Static' || detail.Evaluation === 'Dynamic') && detail.CausingEntity === undefined;
        if (modifies(change, dependent.type, dependent.replacement) && onlyProperties(change) && details.length > 0
            && details.every(detail => isProperty(detail, [dependent.property]) && (isReevaluation(detail) || isDistributionEdit(detail)))) { return undefined; }
        return id === DISTRIBUTION_ID
            ? 'the distribution may only be modified in place, in DistributionConfig'
            : 'only a re-evaluation caused by an allowed change of another resource is allowed here';
    }
    return 'no change to this resource is allowed';
}

/**
 * Judges the complete list of changes, one verdict each. Allowed: modifying the function in
 * place, modifying the retention or tags of its log group, modifying the viewer function's code
 * or configuration in place, modifying the distribution in place, re-evaluations that these
 * cause in DEPENDENTS, and removing a published version that is retained. Everything else is
 * refused, whatever it is; with `noResourceChanges` every change is.
 */
export function gate(changes: readonly unknown[], noResourceChanges: boolean): Verdict[] {
    const records = changes.map(recordOf);
    // The causes in DEPENDENTS form no cycle, so this ends.
    const isAccepted = (id: string): boolean => {
        const own = records.filter(change => change?.LogicalResourceId === id);
        return own.length === 1 && own[0] !== undefined && refusalOf(own[0], isAccepted) === undefined;
    };
    return records.map((change) => {
        // The record itself is not shown: a malformed one could hold anything.
        if (change === undefined) { return { summary: 'an entry of the change set', refusal: 'not a resource change record' }; }
        const text = (value: unknown): string => typeof value === 'string' ? value : '?';
        const summary = [text(change.Action), text(change.LogicalResourceId), text(change.ResourceType), `Replacement=${text(change.Replacement)}`, `PolicyAction=${text(change.PolicyAction)}`].join(' ');
        const refusal = noResourceChanges ? 'no resource may change in the takeover' : refusalOf(change, isAccepted);
        return refusal === undefined ? { summary } : { summary, refusal };
    });
}
