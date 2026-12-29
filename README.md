# wildduck-spam-trainer

An AWS Lambda that receives WildDuck `marked.spam` / `marked.ham` webhooks at `https://wildduck-spam-training.rungie.com/hooks/wildduck` and trains the existing Rspamd Bayes classifier through the existing Nginx training proxies. The webhook URL is clean: it carries no query string and no shared secret.

## Architecture and trust chain

```
WildDuck (54.71.178.94 / 2600:1f14:e8d:b300:9114:71e8:b97:39c)
  │  POST https://wildduck-spam-training.rungie.com/hooks/wildduck
  ▼
CloudFront (custom domain, TLSv1.2_2021, http2and3, IPv6)
  │  1. viewer-request CloudFront Function: source-IP allowlist on event.viewer.ip
  │  2. origin custom header X-Origin-Verify: <Secrets Manager value>
  ▼
Lambda Function URL (AuthType NONE, reserved concurrency 5)
  │  3. constant-time check of X-Origin-Verify (AWSCURRENT or AWSPREVIOUS)
  ▼
Training proxies (X-Mail-Training-Key)
  ├─ https://wildduck-api.rungie.com/_mail-training/v1/…  (mailbox, message state, raw .eml)
  └─ https://spam.rungie.com/_mail-training/v1/learn-spam | learn-ham  (Rspamd controller)
```

1. **Edge source-IP check.** A CloudFront Function (`cloudfront-js-2.0`, viewer-request) allows a request only if `event.viewer.ip` is in the allowlist. That field is CloudFront's own TCP connection address, so viewers cannot spoof it; `X-Forwarded-For` and similar headers are never read. Both sides are normalized before comparison. The function normalizes the standard IPv4 and IPv6 text forms: IPv4 octets drop leading zeros; IPv6 is lower-cased, with `::` compression expanded, zero-padded groups accepted, embedded dotted IPv4 tails converted, and IPv4-mapped addresses compared as IPv4. Anything else, including zone IDs (`%eth0`), CIDR suffixes and out-of-range values, normalizes to nothing and never matches. Every viewer that does not match gets a 403 from the edge and never reaches Lambda.
   - **Path rule.** Only the exact URIs `/healthz` and `/readyz` skip the IP check. Every other URI needs an allowlisted viewer, however it is spelled: trailing slash, upper case, `//`, percent-encoding, dot segments. CloudFront forwards the same URI to the origin. Lambda routes on the exact raw path, so a request that skipped the IP check can only reach health or readiness. No path variant can reach the webhook route without passing the check.
2. **Origin header.** CloudFront adds `X-Origin-Verify` to every origin request. Its value is the bootstrap-generated Secrets Manager secret, inserted through a CloudFormation dynamic reference, so the value never appears in a template, output or log. Two independent layers stop a viewer from supplying it:
   - CloudFront origin custom headers override any viewer header with the same name.
   - The viewer function deletes any viewer-supplied `x-origin-verify`.
   The AWS managed origin request policy **AllViewerExceptHostHeader** (`b689b0a8-53d0-40ab-baf2-68738e2966ac`) forwards all query strings, cookies and viewer headers except `Host`; CloudFront supplies the origin's hostname instead. It also adds CloudFront protocol, device and location headers. The origin custom header still overrides a same-named viewer value.
3. **Lambda.** The only inbound authentication is the origin header. It is required on every route, health included. A direct request to the public Function URL without it gets a uniform 403. The Lambda reads only `X-Origin-Verify` from inbound headers; it does not trust `Host`, `X-Forwarded-For`, authorization, cookies or other newly forwarded viewer headers. It never uses the source address (`requestContext.http.sourceIp`) for any decision and has no other shared secret.

There is no API Gateway, WAF or Lambda@Edge. **CloudFront Origin Access Control is deliberately not used.** With OAC, AWS requires viewers that POST to a Lambda Function URL to send an `x-amz-content-sha256` header carrying the payload hash. WildDuck's webhook sender (axios) does not send it, so OAC would break every webhook delivery. The Function URL therefore stays public (`AuthType NONE`), and the origin header authenticates CloudFront instead.

`reservedConcurrency: 5` bounds what abusive direct traffic to the public Function URL can cost. Such traffic is rejected after a hash comparison, so it stays cheap. Requests without a well-formed header never trigger a Secrets Manager call. WildDuck posts one delivery at a time, so five instances are ample. The 1024 MB memory size is an intentional floor and must not be lowered.

Anyone who can read the origin secret can call the Function URL directly and bypass the edge IP check. Readers include principals with `secretsmanager:GetSecretValue` on it, and those with `cloudfront:GetDistributionConfig`, because the resolved header value is part of the distribution configuration. Treat both permissions as sensitive and grant them only where needed. CloudFormation resolves the dynamic reference with the deploy role's credentials, so the deploy role can read the secret and manage the distribution; guard the role accordingly (see [Deployment and bootstrap](#deployment-and-bootstrap)).

## HTTP behavior

Processing order: origin verification, then route and method, then a 1 MiB body cap (`isBase64Encoded` bodies are decoded first), then JSON parse, then validation.

| Request | Response |
|---|---|
| Missing or wrong `X-Origin-Verify` (any route) | 403 `{"error":"forbidden"}` |
| Origin secret cannot be loaded | 503 (fail closed) |
| `GET /healthz` | 200 `{"service":"wildduck-spam-trainer","version":"<package version>","status":"ok"}` |
| `GET /readyz` | 200 `{"ready":true}` when the training key loads, else 503 `{"ready":false}` |
| `POST /hooks/wildduck` (exact path) | see below |
| Other path | 404; wrong method on a known path: 405 with `Allow` |
| Body over 1 MiB | 413 |
| Invalid JSON, `user`/`mailbox` not a 24-hex ObjectId, `message` not a positive safe integer | 400 (WildDuck retries are pointless but harmless) |
| `ev` other than `marked.spam` / `marked.ham` | 200 `{"action":"ignored"}` |

All responses are small JSON with `cache-control: no-store`. **The service never returns 410**, because WildDuck deletes a webhook that answers 410 Gone. Every response passes through a central guard that rewrites a 410, and a test asserts this for upstream 410s at every step.

WildDuck treats only 2xx as delivered. It makes 5 delivery attempts in total (1 initial attempt and 4 retries) with exponential backoff starting at 2 s, about 30 s of cumulative backoff, one delivery at a time and without a client timeout.

One request deadline bounds the whole invocation. It is created when the invocation starts, before origin verification: 20 s, or `context.getRemainingTimeInMillis()` minus a 3 s response reserve when that is lower. Origin-secret and training-key loads, every upstream call and the message download and upload all abort at that deadline, so the total time to a response is bounded by it. A hung upstream or secret load yields a clean 503, not a Lambda timeout.

## Training logic

The proxies are reached with `redirect: 'error'` and exactly one credential, `X-Mail-Training-Key`. No WildDuck access token or Rspamd password is ever sent. Identifiers are validated before they are interpolated into paths. Base URLs are fixed in code; `TRAINING_API_BASE_URL` and `TRAINING_LEARN_BASE_URL` override them only for tests and loopback work.

**`marked.spam`**
1. Fetch the mailbox.
2. Continue only if `specialUse` is exactly `\Junk`; otherwise answer `ignored`.
3. Read and validate the raw message's header section, then stream the normalized message into `learn-spam` (see [Header normalization](#header-normalization)).

**`marked.ham`** WildDuck also emits this event when a message is merely starred, so the event alone is not a ham signal.
1. Fetch the mailbox. Ignore the event if it is `\Junk` or `\Trash`.
2. Fetch the message state. Require the returned `user`, `mailbox` and `id` to equal the event's values.
3. Ignore the event if `flagged` is true or `flags` contains `\Flagged` (case-insensitive).
4. Read and validate the raw message's header section, then stream the normalized message into `learn-ham`.

**Learn hand-off semantics.** The service is a pipeline between WildDuck and Rspamd: its job is to hand the message off correctly, not to judge whether Rspamd used it. The learn response is classified by HTTP status only. Its body is never read; it is cancelled so the connection is released. Any 2xx means the message was handed off and is answered HTTP 200, but only once the upload has completed. The body says what Rspamd did: 208 (already learned) is `{"action":"skipped","reason":"already_learned"}`, 204 (not learnable: too few or too many tokens for the classifier, a passthrough result on the message, or a learn guard that still denies it; the "already confidently in this class" probability check is bypassed by `Learn-Type: bulk`) is `{"action":"skipped","reason":"not_learnable"}`, and every other 2xx (200, 201, …) is `{"action":"trained"}`. All are HTTP 200 because WildDuck must never retry them: a retry cannot change the result. A hand-off counts only once the upload has completed: the stream reached the message's real end and the request consumed every byte. A 2xx that arrives while the upload is still running is held until the upload completes or fails, bounded by the request deadline. If it fails, the answer is that failure's decision (502 for an `.eml` read failure, 503 for the deadline, `too_large` for the 25 MiB cap), or 502 `upload_incomplete` if the learn side stopped reading. An early non-2xx stops the upload and is classified by status. An interrupted upload always ends the request by error and abort, never by a normal end, so the proxy cannot mistake a partial message for a complete one. Response bodies are cancelled without waiting, so a cancel that never settles cannot hold the answer. The 208 and 204 answers are logged at info level as the outcomes `already_learned` and `not_learnable`. An error status where a later attempt can help (408, 425, 429, 5xx, and 401/403, which mean a misconfigured key) is answered 502 so WildDuck retries; every other 4xx (400, 404, 413, 415, 422, …) is permanent, so it is answered 200 `skipped` with a warning, because retrying cannot help.

| Condition | Response to WildDuck | Log level |
|---|---|---|
| Learn 2xx other than 204 and 208 (200, 201, …) | 200 `{"action":"trained"}`; logged outcome `trained` | info |
| Learn 208 (already learned) | 200 `skipped`/`already_learned`; logged outcome `already_learned` | info |
| Learn 204 (not learnable) | 200 `skipped`/`not_learnable`; logged outcome `not_learnable` | info |
| 404 from mailbox, message or `.eml` (moved or deleted since the event) | 200 `skipped`/`stale` | info |
| Not Junk / in Junk or Trash / flagged | 200 `ignored` with a reason | info |
| Identity mismatch | 200 `skipped`/`identity_mismatch` | warn |
| Malformed message (see [Header normalization](#header-normalization)); the learn endpoint is never called | 200 `skipped`/`malformed_message` | warn |
| Message over 25 MiB (`size`, `Content-Length` or counted while streaming), or learn 413 | 200 `skipped`/`too_large` | warn |
| Header section over 1 MiB; the learn endpoint is never called | 200 `skipped`/`header_too_large` | warn |
| Other permanent 4xx: lookups (`upstream_rejected`) or learn, e.g. 400, 404, 415, 422 (`learn_rejected`) | 200 `skipped` with that reason | warn |
| Network error, 5xx, 408, 425, 429 (`upstream_unreachable` / `upstream_unavailable`); a lookup 200 without `success: true` or with malformed state; `.eml` read failure (`eml_read_failed`); a learn 2xx whose upload the learn side stopped reading (`upload_incomplete`) | 502 `retry` (WildDuck retries) | error |
| Proxy 401/403 on any request (key misconfigured; the cached key is reloaded) | 502 `retry`/`proxy_auth_failed` | error |
| Timeout or request deadline, training key unavailable | 503 `retry` | error |

**Rspamd learn responses.** These come from the controller source in Rspamd 3.14 and 4.x (`src/controller.c` and `src/libstat/stat_process.c`). The stat-layer error code becomes the HTTP status. Success is 200. A same-class repeat is 208 with the Redis learn cache (the default since 1.8.3) and 404 with the SQLite cache, which this service treats as an ordinary permanent 404. A message previously learned as the opposite class is unlearned and relearned automatically, and returns 200. Unlearnable messages return 204: a message with fewer tokens than the classifier's `min_tokens` or more than its `max_tokens`, a message with a passthrough result, or a message that a learn condition denies. Rspamd's default Bayes learn condition (`can_learn` in `lualib/lua_bayes_learn.lua`) refuses a message whose current Bayes probability already puts it in the requested class (95% or more) and answers 204, unless the request header `Learn-Type` equals `bulk` (compared case-insensitively). Every learn request from this service sends `Learn-Type: bulk`, because each webhook is an explicit user decision, including a reversal of earlier training. With it, the default probability check is skipped; the token limits, the passthrough rule and any additional learn guard configured on the Rspamd side still apply and still answer 204. A same-class repeat is still stopped by the learn cache (208), which `Learn-Type` does not affect. A bad Rspamd password is 401.

**No dedup database.** Rspamd's Bayes learn cache recognizes same-class repeats and relearns opposite-class messages. Duplicate deliveries, such as WildDuck retries after a lost response, are therefore expected and safe.

### Proxy API contract

Every request carries `X-Mail-Training-Key: <trainingProxyKey>`.

| Request | Success response |
|---|---|
| `GET https://wildduck-api.rungie.com/_mail-training/v1/users/{user}/mailboxes/{mailbox}` | `{"success":true,"id","path","specialUse"}` |
| `GET …/users/{user}/mailboxes/{mailbox}/messages/{uid}` | `{"success":true,"id":<uid>,"mailbox","user","size","flagged","flags",…}` |
| `GET …/users/{user}/mailboxes/{mailbox}/messages/{uid}/message.eml` | RFC 5322 bytes |
| `POST https://spam.rungie.com/_mail-training/v1/learn-spam` or `/learn-ham` | Rspamd controller answer |

The learn requests send `Content-Type: message/rfc822`, `Learn-Type: bulk` (learn requests only, never the WildDuck requests) and a chunked streaming body. Nginx limits the body to 25 MiB. The Nginx proxy must pass the `Learn-Type` request header through to the Rspamd controller unchanged. Do not clear it with `proxy_set_header Learn-Type ""`. The production training locations use `proxy_pass_request_headers off`, so Nginx forwards no client header unless it is set explicitly; both learn locations therefore need

```nginx
proxy_set_header Learn-Type $http_learn_type;
```

Without it Rspamd never sees the header and answers 204 (`not_learnable`) for messages it already rates in the requested class, and a class reversal leaves the earlier training in place. A quick check after any proxy change: repeat a mark on an already-learned message; the logged outcome must be `already_learned` (208), not `not_learnable` (204).

### Header normalization

**Principle: reconstruct the message as it was when Rspamd originally scanned it.** Header fields that our own pipeline adds after the scan, and the families of scan-result fields that Haraka's Rspamd hook and Rspamd itself add (including future ones), are removed. Every other header field is preserved byte for byte, and so is the body. When unsure, preserve. A message that looks malformed is not trained at all, so Bayes never learns from doubtful data.

The raw message passes through a byte-level transform (`src/header-strip.ts`) into the learn request body (`duplex: 'half'`). The transform never decodes, re-encodes, reorders or re-folds anything. The header section is read, buffered (capped at 1 MiB) and validated before the learn request starts; the body then streams through without buffering. The rules:

1. **Post-scan fields, removed wherever they appear.** Names are matched case-insensitively and also with whitespace before the colon (`X-Rspamd-Score : 1`). A removed field takes all its folded continuation lines with it. Removed are:
   - any field whose name starts with `X-Rspamd-`, `X-Spamd-` or `X-Spam-` (`POST_SCAN_HEADER_PREFIXES`). The hyphen is part of the prefix, so `X-Spam` and `X-Spammy` are kept.
   - the exact fields (`POST_SCAN_HEADER_NAMES`) `WD-Mail-Classification`, `WD-Mail-Classification-Source` and `WD-Mail-Classification-Info` (the only fields WildDuck's `lib/filter-handler.js` adds), and `BIMI-Location` and `BIMI-Indicator`.
2. **Leading delivery fields, removed by position.** WildDuck prepends exactly two lines to every stored message after the scan, `Delivered-To: …` then `Return-Path: <…>`, after first stripping any leading ones. They are removed only while they are the leading header fields: if the first field is `Delivered-To` or `Return-Path`, it is removed with its continuation lines, and if the next field is the other one of the two, it is removed too (either order, at most one of each). A `Delivered-To` or `Return-Path` anywhere later in the header block is preserved. A message that does not start with them loses nothing.
3. **Malformed messages are skipped.** The learn endpoint is not called, the download is cancelled, and WildDuck gets 200 `{"action":"skipped","reason":"malformed_message"}` with a warn-level `message_malformed` log line that carries only a category code (`reason`). A message is malformed when its header section contains a bare CR (`bare_cr`, a CR not immediately followed by LF) or a NUL byte (`nul`); a line that is neither a field start (a field name of bytes 33–126 except `:`, optional spaces or tabs, then `:`) nor a continuation line after a field (`invalid_line`); a continuation line before any field (`leading_continuation`); or an mbox `From ` envelope line as the first line (`mbox_envelope`); when its header section has no field at all, because it starts with the blank separator line or is only blank lines (`no_headers`; every real message has header fields, since Haraka adds some before the Rspamd scan, and the rule is judged on the original message, before any removal); or when the message is empty (`empty`). Lines are validated in order as they arrive, so a malformed message is refused without reading the rest. A header line that ends beyond 1 MiB is `header_too_large` instead.

Valid and unchanged: CRLF, bare LF and mixed line endings; a message with headers but no blank line or body; 8-bit bytes in header values; very long lines. After the header section the body passes through byte-identical, whatever it contains; a body line that looks like a removable header survives. The output of a valid message is the original bytes minus exactly the removed fields.

**Headers deliberately preserved.** Everything not named above is uploaded byte for byte, and so is the whole body. That includes `Authentication-Results`, `Original-Authentication-Results`, `Received`, `Received-SPF`, `DKIM-Signature`, the `ARC-*` fields, `X-Original-Rcpt`, `X-Zone-Original-Rcpt`, `WD-Mail-Classification-Other` and other look-alikes. The BIMI headers are removed because Haraka's rspamd hook runs before the WildDuck plugin generates them, whereas `X-Original-Rcpt` is kept because it is added at RCPT time, before the scan.

Tests compare the streaming transform against an independent whole-buffer reference implementation: split at every byte offset, one byte at a time, and thousands of seeded random messages (valid, malformed and oversized) with random chunkings.

## Logging

Logs are single-line JSON on stdout, never `console.*`. A typed allowlist validates every field before it is written. The allowed fields are:

- request id, delivery `id`, `ev`, `user`, `mailbox` and uid
- route, method and status
- outcome and reason (for a malformed message, only its category code)
- upstream name, upstream status and duration
- byte count and the number of removed header fields

There is no field that could carry the training key, the origin secret, header values, URLs or query strings, subjects, addresses, Message-IDs, message content or upstream bodies. Thrown errors are never serialized. Tests capture logs across success and failure paths and assert that none of these values appear.

## Local validation

Requires Bun 1.5.0 and Node 26.

```sh
bun install --frozen-lockfile --ignore-scripts
bun run validate   # typecheck, oxlint --deny-warnings, bun test, build dist/function.zip, Node 26 smoke
bun run package    # render dist/template.json with placeholders, for cfn-lint; needs no AWS access
bun run test:release
```

The typecheck is `bun check`. The dev dependency `tsrs` is there only for the editor's language server.

Tests inject `fetch`, SSM and Secrets Manager doubles and make no network calls. The smoke test runs the built artifact under Node 26. It checks the production wiring's fail-closed behavior without AWS calls, then runs spam-training passes and one malformed-message skip through Node's real `fetch` and streams against a loopback-only stand-in. The training passes cover a learn endpoint that answers after reading the body, one that sends its 200 before reading the body (the whole message must still arrive, properly ended), and one that sends a complete 200 before reading the body (`trained` only if the whole message arrived, otherwise a retry).

## Deployment and bootstrap

Main and develop pushes and their pull requests validate and build once into `dist/function.zip`. The main-only deploy job deploys that exact artifact: the verify job passes it the zip's sha256, and it refuses any other zip. It uses short-lived GitHub OIDC credentials and installs no npm package; no long-lived AWS key exists anywhere.

There are two stacks, both plain CloudFormation.

The administrator-owned bootstrap stack (`infra/bootstrap.yml`) owns:
- the certificate and the origin-verify secret
- the artifact bucket, the Lambda execution role and the GitHub deploy role
- two admin-owned SSM String parameters, `/wildduck-spam-trainer/prod/allowed-source-ips` and `/wildduck-spam-trainer/prod/origin-secret-rotation-serial`, set from the bootstrap parameters `AllowedSourceIps` and `OriginSecretRotationSerial`

It exports `wildduck-spam-trainer-prod-CertificateArn`, `wildduck-spam-trainer-prod-HostedZoneId` and `wildduck-spam-trainer-prod-PublicDomainName`, which the application stack imports.

The application stack `wildduck-spam-trainer-prod` (`infra/app.yml`) is updated by CI from `main`. It owns:
- the Lambda, its log group, its Function URL and the two permissions for that URL
- the CloudFront viewer-request function and the CloudFront distribution, using AWS's managed AllViewerExceptHostHeader origin request policy
- the DNS A and AAAA records for `wildduck-spam-training.rungie.com`

It imports the certificate ARN, hosted zone ID and domain name from the bootstrap exports. It resolves the origin secret by name (`ORIGIN_VERIFY_SECRET_ID`) through a CloudFormation dynamic reference. The execution role comes from bootstrap (`AWS_EXECUTION_ROLE_ARN`). Its outputs are `PublicWebhookUrl`, `DistributionId`, `DistributionDomainName` and `WebhookLambdaFunctionUrl`.

### How a deployment works

`scripts/cfn-template.ts` renders `infra/app.yml`, `scripts/cfn-deploy.ts` updates the existing stack with the result, and `scripts/cfn-gate.ts` decides which changes are allowed. No script creates a stack. In CI the verify job renders placeholders only and checks that template with `cfn-lint`. The deploy job renders the real template, because that template contains the source-IP allowlist.

The deployment first reads the allowlist and the rotation serial from SSM, once each. It requires full matches of the bootstrap patterns, `^[0-9A-Fa-f.:]{2,45}(,[0-9A-Fa-f.:]{2,45}){0,49}$` and `^[0-9]{1,9}$`, respectively, and that every allowlist entry is an IP address. It refuses missing, unreadable or invalid values with fixed messages only. No environment variable can replace these values, and they are not Lambda environment variables.

It then compares the rendered template with the live one, creates one change set, reads all of it, and executes exactly that change set only if every change is allowed:

- the Lambda function is modified in place, without a new name;
- the log group is modified in place, in its retention or tags only;
- the viewer function is modified in place, in its code or configuration only;
- the distribution is modified in place, and only the rotation serial in its Comment differs;
- the Function URL, a permission, the distribution or a DNS record is listed only because CloudFormation re-evaluates an attribute of one of the changed resources above;
- a published Lambda version leaves the stack but stays in AWS.

Everything else is refused: any new resource, any other removal, any replacement, and any edit of the Function URL, the permissions, the DNS records, or the origin, aliases, certificate or behaviors of the distribution. A change set does not list changed outputs, so the script itself refuses every difference outside the resources and the template's Description. The one exception is the output `WebhookLambdaFunctionQualifiedArn`, which leaves together with the published version. An administrator makes a refused change by hand, after thinking about the public endpoint.

Before it creates the change set, the script also checks that the template names the bucket, the zip and the release version that were asked for.

The script also refuses a wrong AWS account, stack status or stack tag. It stops if something else changes the stack meanwhile, waits for its own update for up to 30 minutes, and fails if CloudFormation rolls it back or if an output with an address of the service changed. A deployment that would change nothing succeeds. Exit code 124 means that the outcome is unknown and the update may still be running: check the stack before anything else. The output names paths, never values, and hides allowlisted addresses and lines of the viewer function's source.

The zip is stored as `serverless/wildduck-spam-trainer/prod/sha256/<sha256>.zip` in the artifact bucket, with its release version and commit in the S3 metadata. A stored zip is never overwritten: if it is already there, the deployment verifies it instead. The same source builds the same zip. Lambda runs the unpublished code; no function version is published.

### Deploying by hand

Install and validate in a shell without AWS credentials, because this runs npm packages:

```sh
bun install --frozen-lockfile --ignore-scripts
bun run validate      # also builds dist/function.zip
```

Then, with no CI deployment running, use a shell with administrator AWS credentials. The script runs the real `aws` command, so a shell alias or function that supplies credentials has no effect. Export the four settings that CI uses:

```sh
export AWS_DEPLOYMENT_BUCKET_NAME="$(gh variable get AWS_DEPLOYMENT_BUCKET_NAME --repo hughescr/wildduck-spam-trainer)"
export AWS_EXECUTION_ROLE_ARN="$(gh variable get AWS_EXECUTION_ROLE_ARN --repo hughescr/wildduck-spam-trainer)"
export TRAINING_PROXY_KEY_PARAMETER="$(gh variable get TRAINING_PROXY_KEY_PARAMETER --repo hughescr/wildduck-spam-trainer)"
export ORIGIN_VERIFY_SECRET_ID="$(gh variable get ORIGIN_VERIFY_SECRET_ID --repo hughescr/wildduck-spam-trainer)"
```

The deployment itself runs no npm package:

```sh
bun run deploy:plan   # prints the verdict, deletes the change set, uploads nothing
bun run deploy
AWS_REGION=us-west-2 node scripts/verify-deployment.mjs
```

### Taking over the stack from the Serverless Framework

The live stack was deployed by the Serverless Framework and has not been taken over yet. While it has the output `ServerlessDeploymentBucketName`, `scripts/cfn-deploy.ts` refuses everything except the takeover. The takeover changes no resource. It replaces the template's Description, and drops that output and the export of `WebhookLambdaFunctionUrl`, which nothing in this repository imports (CloudFormation refuses to drop an export that is in use).

An administrator does this once, in order, from a validated checkout of the release that is to follow, in a shell prepared as in [Deploying by hand](#deploying-by-hand). If a step fails, stop there. Do not change the allowlist or the rotation serial until step 7 is done.

**1. Check that no deployment is running.** Repeat this until it prints nothing, and push nothing to `main` before step 7:

```sh
gh api --paginate 'repos/hughescr/wildduck-spam-trainer/actions/workflows/ci.yml/runs?branch=main&per_page=100' \
  --jq '.workflow_runs[] | select(.status != "completed") | {id, status, created_at}'
```

**2. Update the bootstrap stack.** This changes only the policy of the deploy role. It also switches off the old way to deploy, because the role loses `UpdateStack`: neither the workflow on `main` nor a re-run of an old one can put the old template back. The first command only prepares the change; parameters that it does not name keep their values.

```sh
aws cloudformation deploy --region us-west-2 --tags Project=Email \
  --stack-name wildduck-spam-trainer-bootstrap --template-file infra/bootstrap.yml \
  --capabilities CAPABILITY_NAMED_IAM --no-execute-changeset
```

It prints a `describe-change-set` command that contains the ARN of the change set. Look at that change set. Its only change must be `Modify` of `GitHubDeployRole` with `Replacement` `False`:

```sh
CHANGE_SET='<the ARN after --change-set-name>'
aws cloudformation describe-change-set --region us-west-2 --change-set-name "$CHANGE_SET" \
  --query '[Status, ExecutionStatus, Changes[].ResourceChange.[Action, LogicalResourceId, Replacement]]'
```

Then execute exactly that change set, wait for the end of the update, and look at the result:

```sh
aws cloudformation execute-change-set --region us-west-2 --change-set-name "$CHANGE_SET" &&
aws cloudformation wait stack-update-complete --region us-west-2 --stack-name wildduck-spam-trainer-bootstrap &&
aws cloudformation describe-stacks --region us-west-2 --stack-name wildduck-spam-trainer-bootstrap \
  --query 'Stacks[0].[StackStatus, LastUpdatedTime]' --output text
```

Go on only if the last command prints `UPDATE_COMPLETE` with the time of this update. With an older time, the update had not started yet: repeat the `wait` and `describe-stacks` commands.

Until step 4 has run, deploying the `infra/bootstrap.yml` of `main` in the same way restores the old deployment.

**3. Save the live template, check it and plan the takeover.** The check must report no unexpected difference, and the plan must end with `0 resource change(s).` and `Plan accepted`. The template contains the allowlist, so each block here keeps it in a private directory and deletes it at the end, also after a failure.

```sh
(
set -e
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
aws cloudformation get-template --region us-west-2 --stack-name wildduck-spam-trainer-prod \
  --template-stage Original --query TemplateBody --output json > "$dir/live.json"
bun run takeover:check "$dir/live.json"
bun run takeover:plan "$dir/live.json"
)
```

If only the plan reports that the viewer function's `FunctionCode` or the distribution's `Comment` differs, SSM holds an allowlist or serial that was never deployed. Set the bootstrap parameter back to the deployed value first, and change it again after step 7.

**4. Take the stack over.** The command repeats the checks on a fresh copy.

```sh
(
set -e
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
aws cloudformation get-template --region us-west-2 --stack-name wildduck-spam-trainer-prod \
  --template-stage Original --query TemplateBody --output json > "$dir/live.json"
bun run takeover "$dir/live.json"
)
```

**5. Store the running zip under its sha256**, so that a rollback can reach it. The taken-over template still names the old key and the digest of the published version. The block checks the zip against that digest before it uploads, never overwrites a stored zip, and ends with a plan that reads the stored one again. It needs the tag of the running release in this clone (`git fetch --tags`), and must end with `Plan accepted`.

```sh
(
set -e
set -o pipefail
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
aws cloudformation get-template --region us-west-2 --stack-name wildduck-spam-trainer-prod \
  --template-stage Original --query TemplateBody --output json > "$dir/live.json"
VERSION=$(jq -er '.Resources.WebhookLambdaFunction.Properties.Description | ltrimstr("wildduck-spam-trainer ")' "$dir/live.json")
COMMIT=$(git rev-parse --verify "$VERSION^{commit}")
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
KEY=$(jq -er .Resources.WebhookLambdaFunction.Properties.Code.S3Key "$dir/live.json")
CHECKSUM=$(jq -er '[.Resources[] | select(.Type == "AWS::Lambda::Version").Properties.CodeSha256]
  | if length == 1 then .[0] else error("expected exactly one published version") end' "$dir/live.json")
SHA256=$(printf %s "$CHECKSUM" | base64 -d | xxd -p -c 64)
STORED="serverless/wildduck-spam-trainer/prod/sha256/$SHA256.zip"
aws s3api get-object --region us-west-2 --bucket "$AWS_DEPLOYMENT_BUCKET_NAME" --key "$KEY" \
  --expected-bucket-owner "$ACCOUNT" "$dir/function.zip" > /dev/null
echo "$SHA256  $dir/function.zip" | shasum -a 256 -c -
if aws s3api put-object --region us-west-2 --bucket "$AWS_DEPLOYMENT_BUCKET_NAME" --key "$STORED" \
  --body "$dir/function.zip" --if-none-match '*' --checksum-sha256 "$CHECKSUM" \
  --expected-bucket-owner "$ACCOUNT" --metadata "version=$VERSION,commit=$COMMIT" > /dev/null
then echo "Stored $STORED"
else echo 'Not stored. The plan now checks whether the same zip is already there.'
fi
bun run deploy:plan --artifact "$SHA256"
)
```

**6. Plan a deployment of this checkout.** It must end with `Plan accepted`. The expected changes are the Lambda function, the resources that depend on its ARN, and the published version leaving the stack. If a line says `REFUSED`, do not release: the gate then expects something else than CloudFormation reports.

```sh
bun run deploy:plan
```

**7. Release.** Go back to a shell without AWS credentials, because preparing a release runs npm packages. Follow [Branches and releases](#branches-and-releases). The push to `main` deploys once, for the first time with the deploy role's new policy. That deployment also drops the stack's published version and the output `WebhookLambdaFunctionQualifiedArn`; the version itself stays in AWS.

**8. Delete the old deployment's GitHub secret.** If nothing else uses the access key, revoke it in the Serverless dashboard too.

```sh
gh secret delete SERVERLESS_ACCESS_KEY --repo hughescr/wildduck-spam-trainer
```

### Deploy role

The deploy role can be assumed only by GitHub OIDC from this repository's `main` branch, with sessions of up to one hour. It can update the resources of the application stack, but cannot create or remove any of them except the two DNS records, because Route 53 has a single permission for all record changes. Its policy allows, briefly:
- CloudFormation: change sets, describe, cancel and continue-rollback on the `wildduck-spam-trainer-prod` stack only. It can create a change set only if the request declares its resource types (`--resource-types`) and all of them are types of the application; `RESOURCE_TYPES` in `scripts/cfn-template.ts` holds the same list. `TagResource` and `UntagResource` apply only to that stack and to change sets named `deploy-*`, with `aws:TagKeys` restricted to `Project`, `Service` and `STAGE` and a `Null` guard requiring tag keys.
- S3: reading and storing objects under `serverless/wildduck-spam-trainer/prod/` in the artifact bucket, and listing that bucket. It cannot delete objects.
- `lambda:*` on the `wildduck-spam-trainer-prod-webhook` function and its versions, `logs:*` on its log group, and `iam:GetRole` / `iam:PassRole` on the execution role only, for Lambda. An explicit Deny takes out creating and deleting the function, its Function URL, its permissions and its log group.
- Read access to the two edge SSM parameters and to the origin secret, because CloudFormation resolves the dynamic reference with the role's credentials.
- CloudFront: getting, updating and re-tagging only distributions already tagged `Service=wildduck-spam-trainer`; updating, publishing and testing only the `wildduck-spam-trainer-prod-viewer-request` function. There are no origin-request-policy management permissions.
- Resource-provider reads: CloudFront `ListDistributions` / `ListFunctions` and Logs `DescribeIndexPolicies` / `DescribeResourcePolicies` require `Resource: '*'` and are limited to calls through CloudFormation. Distribution-handler `GetConnectionGroup` / `GetVpcOrigin` reads are limited to those resource types in this account and calls through CloudFormation. These permissions add no mutation rights for those optional distribution features. The existing function/log-group scopes cover the Lambda URL, Lambda permission and remaining Logs handler reads.
- Route 53: record changes in the `rungie.com` hosted zone limited to A and AAAA records for the public domain name, read access to that zone and change status, and `ListHostedZones` on `*` as required by the RecordSet handler.

An explicit Deny also blocks `CreateStack`, `UpdateStack` and `DeleteStack`, the Cloud Control create/update/delete resource APIs, stack-refactor creation/execution and `ImportStacksToStackSet`, even if another policy grants them. Another one blocks a change set that names resources to import (`cloudformation:ImportResourceTypes`). That condition key does not cover the change set option `ImportExistingResources`, for which IAM has no condition key; the deployment script never uses that option. The declared resource types limit what the role could import with it to the types of the application. Of those it could not adopt another project's distribution, because it has no permission on a distribution that does not already carry this service's tag.

Treat the deploy role as sensitive: it can change the edge configuration and read the origin secret. Anyone who can write to `main` controls the deployed edge function code, including its allowlist enforcement. A principal with `ssm:PutParameter` on the allowlist parameter can change the list used by the next deploy; this ability is not exclusive to administrators updating bootstrap. The deploy role itself can only read that parameter.

All taggable AWS resources carry `Project=Email` (billing) and `Service=wildduck-spam-trainer`. The bootstrap deploy command also passes `--tags Project=Email`, and the application stack itself has the tags `Project`, `Service` and `STAGE=prod`, which every deployment repeats unchanged. The certificate custom resource has no verified tag support, and DNS records support no tags. The deploy role's CloudFront update permission matches on the `Service` tag, so do not change it.

Permission and lifecycle references: [CloudFormation SAR](https://docs.aws.amazon.com/service-authorization/latest/reference/list_cloudformation.html), [Cloud Control SAR](https://docs.aws.amazon.com/service-authorization/latest/reference/list_cloudcontrol.html), [CloudFront SAR](https://docs.aws.amazon.com/service-authorization/latest/reference/list_cloudfront.html), [Logs SAR](https://docs.aws.amazon.com/service-authorization/latest/reference/list_logs.html), [Route 53 SAR](https://docs.aws.amazon.com/service-authorization/latest/reference/list_route53.html), [public us-west-2 resource-provider schemas](https://schema.cloudformation.us-west-2.amazonaws.com/CloudformationSchema.zip), [managed origin request policies](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-origin-request-policies.html), [origin custom-header precedence](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/add-origin-custom-headers.html), [isolated function testing](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/test-function.html), and [RetainExceptOnCreate](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-deletionpolicy.html).

### First setup

**Required AWS exports**, from existing stacks in us-west-2: `GitHubOIDCProvider-Arn` and `CertificateAccepterLambda-Arn`.

**GitHub configuration**

| Kind | Name | Value |
|---|---|---|
| variable | `AWS_DEPLOY_ROLE_ARN` | bootstrap output `GitHubDeployRoleArn` |
| variable | `AWS_DEPLOYMENT_BUCKET_NAME` | bootstrap output `ArtifactBucketName` |
| variable | `AWS_EXECUTION_ROLE_ARN` | bootstrap output `ExecutionRoleArn` |
| variable | `TRAINING_PROXY_KEY_PARAMETER` | exactly `/wildduck-spam-trainer/prod/training-proxy-key` |
| variable | `ORIGIN_VERIFY_SECRET_ID` | exactly `wildduck-spam-trainer/prod/origin-verify-key` |
| variable | `DEPLOY_ENABLED` | `true`, set last |

Both CI and `scripts/cfn-deploy.ts` refuse any other parameter or secret name. No GitHub secret is needed.

Perform these steps in order.

**1. Create the repository and read its ID.** Create the GitHub repository, then read its immutable numeric ID and confirm that the OIDC subject format uses IDs:

```sh
REPO_ID="$(gh api repos/hughescr/wildduck-spam-trainer --jq .id)"
gh api repos/hughescr/wildduck-spam-trainer/actions/oidc/customization/sub
```

**2. Deploy bootstrap.** An administrator deploys the bootstrap stack. Nothing in CI modifies it afterwards; the administrator updates it when `infra/bootstrap.yml` changes, and for the parameters described in [Source-IP allowlist](#source-ip-allowlist) and [Origin secret rotation](#origin-secret-rotation).

```sh
aws cloudformation deploy --region us-west-2 --tags Project=Email \
  --stack-name wildduck-spam-trainer-bootstrap --template-file infra/bootstrap.yml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides "GitHubRepositoryId=$REPO_ID"
aws cloudformation describe-stacks --region us-west-2 --stack-name wildduck-spam-trainer-bootstrap --query 'Stacks[0].Outputs'
```

This creates:
- the certificate (validated in us-east-1 via the shared provider)
- the origin secret (its value is generated by AWS and never shown)
- the artifact bucket, the execution role and the deploy role
- the two SSM parameters, with `AllowedSourceIps` defaulting to the WildDuck addresses and `OriginSecretRotationSerial` to `1`

Its outputs are `CertificateArn`, `HostedZoneId`, `PublicDomainName` (these three are the exports above), `OriginVerifySecretArn`, `ArtifactBucketName`, `ExecutionRoleArn` and `GitHubDeployRoleArn`. Before the first deploy, verify that no other CloudFront distribution already claims the `wildduck-spam-training.rungie.com` alias.

**3. Install the training key.** See [Training key](#training-key) below. Until the key exists, `/readyz` and webhook requests answer 503.

**4. Create the application stack.** Only needed if `wildduck-spam-trainer-prod` does not exist. This is an administrator's manual task: the scripts and CI only update that stack, and the deploy role cannot create its resources. There is no ready-made command for it. The administrator stores the zip as described in [How a deployment works](#how-a-deployment-works), replaces every `<<Name>>` in `infra/app.yml` with its real value, and creates the stack in us-west-2 with the tags `Project=Email`, `Service=wildduck-spam-trainer` and `STAGE=prod`, which later deployments require. The filled-in template contains the allowlist, so keep it private.

**5. Set the GitHub variables** from the table above, with `DEPLOY_ENABLED=true` last. Then release to `main` as in [Branches and releases](#branches-and-releases). The push to `main` makes CI deploy the verified artifact.

**6. Verify.** Post-deploy verification (`scripts/verify-deployment.mjs`) runs in CI after the deploy. It checks:
- the live configuration: runtime, arm64, memory floor, 25 s timeout, reserved concurrency 5, `AuthType NONE`, release description, name-only environment
- the stack outputs `PublicWebhookUrl`, `DistributionId`, `DistributionDomainName` and `WebhookLambdaFunctionUrl` exist, and the last one matches the deployed Function URL
- CloudFront `TestFunction` against the viewer function's **LIVE** stage accepts `POST /hooks/wildduck` for every address in the current SSM allowlist and returns 403 for a non-listed address. These isolated function tests never send a request to Lambda and cannot trigger learning.
- `GET /healthz` on the public domain returns 200 with exactly the expected service, checked-out version and status, which proves CloudFront → origin header → Lambda. JSON `null`, arrays, primitives and malformed bodies are failed checks, not network errors. It is retried for up to about 10 minutes while DNS and CloudFront propagate.
- a `POST /hooks/wildduck` from the GitHub runner, which is not allowlisted, is rejected with the edge's 403
- direct Function URL requests with no header and with a fabricated header are rejected by the service itself, with a 403 and its own body

It also logs the `/readyz` status for information. None of these probes can trigger learning. Logs contain statuses and fixed check messages only, never addresses, response bodies, function execution logs or AWS error details. Manually, from an administrator machine (not allowlisted):

```sh
FUNCTION_URL="$(aws cloudformation describe-stacks --region us-west-2 --stack-name wildduck-spam-trainer-prod \
  --query "Stacks[0].Outputs[?OutputKey == 'WebhookLambdaFunctionUrl'].OutputValue" --output text)"
curl -sS https://wildduck-spam-training.rungie.com/healthz                    # 200 {"service":…,"status":"ok"}
curl -sS https://wildduck-spam-training.rungie.com/readyz                     # 200 {"ready":true} once the key is installed
curl -sS -o /dev/null -w '%{http_code}\n' -X POST -H 'Content-Type: application/json' \
  --data '{"ev":"probe"}' https://wildduck-spam-training.rungie.com/hooks/wildduck   # 403 from the edge
curl -sS -o /dev/null -w '%{http_code}\n' "${FUNCTION_URL%/}/healthz"        # 403 from Lambda (no origin header)
```

**7. Explicitly authorized integration test.** This step trains the real Bayes database. Run it only with the owner's explicit authorization. From the mail server, an allowlisted address, first send an unsupported event. It should be acknowledged with 200 `{"action":"ignored"}`, which proves the whole chain without learning:

```sh
curl -sS -X POST -H 'Content-Type: application/json' --data '{"ev":"integration.probe"}' \
  https://wildduck-spam-training.rungie.com/hooks/wildduck
```

Next, choose a dedicated test message that is already in a test account's Junk folder. Post a `marked.spam` for its user, mailbox and UID. Expect `{"action":"trained"}`; on a repeat the answer is `{"action":"skipped","reason":"already_learned"}` (logged outcome `already_learned`). Then check the structured logs (see [Monitoring](#monitoring)).

**8. Register the WildDuck webhook.** Do this only after steps 1–7. It needs an administrator access token with `createAny` permission on `webhooks`. Keep the token in a root-only header file containing the line `X-Access-Token: <token>`, so the token is never on a command line. Omitting `user` registers the webhook for all users.

```sh
sudo curl -sS -X POST "$WILDDUCK_API/webhooks" -H @/root/wildduck-admin-token.header \
  -H 'Content-Type: application/json' \
  --data '{"type":["marked.spam","marked.ham"],"url":"https://wildduck-spam-training.rungie.com/hooks/wildduck"}'
# → {"success":true,"id":"<webhook id>"}
sudo curl -sS "$WILDDUCK_API/webhooks?type=marked.spam" -H @/root/wildduck-admin-token.header   # confirm exactly one
```

The URL is the clean URL with no query string. WildDuck must run with `webhooks.enabled`. To stop training at any time, remove the webhook with `DELETE $WILDDUCK_API/webhooks/<webhook id>`. See the WildDuck [webhooks](https://docs.wildduck.email/docs/wildduck-api/webhooks/) and [create webhook](https://docs.wildduck.email/docs/wildduck-api/create-webhook/) documentation.

## Training key

`trainingProxyKey` is an operator-created SSM SecureString at `/wildduck-spam-trainer/prod/training-proxy-key`. It is never stored in CloudFormation, source, artifacts, GitHub variables or logs. The value already exists in root-only storage on the mail server. Copy it without putting it on a command line or echoing it. Either use a root-only file:

```sh
sudo aws ssm put-parameter --region us-west-2 --name /wildduck-spam-trainer/prod/training-proxy-key \
  --type SecureString --value file:///root/path/to/training-proxy-key --overwrite
```

Or stream it from the mail server to an administrator machine:

```sh
ssh mail.example 'sudo cat /root/path/to/training-proxy-key' | aws ssm put-parameter --region us-west-2 \
  --name /wildduck-spam-trainer/prod/training-proxy-key --type SecureString --value file:///dev/stdin --overwrite
```

The key must be printable ASCII with no spaces, at least 16 characters. One trailing newline from the file is tolerated. The Lambda caches the key for five minutes. A proxy 401/403 forces a reload, rate-limited to one attempt per 10 s. If a refresh fails, the last good key stays usable for at most ten more minutes.

**Rotation.** Install the new key on the proxies so that it accepts both the old and the new key. Overwrite the parameter. Within five minutes every warm Lambda uses the new key, and no deploy is needed. Then remove the old key from the proxies. If the proxies accept only one key at a time, expect up to five minutes of 502s, which WildDuck retries for only about 30 s; schedule the change for a quiet period.

## Origin secret rotation

1. Put a new random value. It must be alphanumeric so that it is a valid header value. It is written to a root-only temporary file without echoing:

   ```sh
   umask 077; f="$(mktemp)"
   aws secretsmanager get-random-password --region us-west-2 --password-length 64 --exclude-punctuation \
     --query RandomPassword --output text | tr -d '\n' > "$f"
   aws secretsmanager put-secret-value --region us-west-2 \
     --secret-id wildduck-spam-trainer/prod/origin-verify-key --secret-string "file://$f"
   rm -f "$f"
   ```

   The new value becomes `AWSCURRENT` and the old one `AWSPREVIOUS`. The Lambda accepts both. A mismatch triggers at most one refresh per minute, and caches also expire after five minutes.
2. Update the bootstrap stack (administrator) with a higher `OriginSecretRotationSerial`. This sets the SSM parameter `/wildduck-spam-trainer/prod/origin-secret-rotation-serial`:

   ```sh
   aws cloudformation deploy --region us-west-2 --tags Project=Email \
     --stack-name wildduck-spam-trainer-bootstrap --template-file infra/bootstrap.yml \
     --capabilities CAPABILITY_NAMED_IAM \
     --parameter-overrides OriginSecretRotationSerial=2
   ```
3. Re-run the deploy workflow on `main` (`gh workflow run ci.yml --ref main`). CloudFormation re-resolves a dynamic reference only when the resource itself updates. The deployment reads the serial from SSM and carries it into the distribution comment, so a changed serial forces CloudFront to pick up the new `AWSCURRENT` value.
4. The old value stops being accepted after the following rotation, when it drops out of `AWSPREVIOUS`.

## Source-IP allowlist

The allowlist is initialized by the bootstrap parameter `AllowedSourceIps`. It is a comma-separated list of exact IPv4/IPv6 addresses, with no spaces and no CIDR, defaulting to `54.71.178.94,2600:1f14:e8d:b300:9114:71e8:b97:39c`. Its `AllowedPattern` permits only hex digits, dots, colons and commas. The bootstrap stack stores it in the SSM parameter `/wildduck-spam-trainer/prod/allowed-source-ips` with the same pattern. `scripts/cfn-deploy.ts` independently validates the value that it fetched and inserts exactly that value into the function source, so changing the parameter's stored validation metadata cannot enable code injection through this deploy path. The pattern constrains source-code characters, not IP validity. The viewer function would ignore an invalid address, so the deployment refuses an allowlist with any invalid entry, and post-deploy verification fails if an entry is not a valid address or is not accepted.

An administrator can update the bootstrap parameter as below, but any principal with `ssm:PutParameter` on this parameter can change the list picked up at the next deploy. Anyone who can write to `main` controls the edge function code itself and can change or remove its enforcement. Protect both access paths; CI's deploy role can read but not write the SSM parameter.

1. Update the bootstrap stack parameter (administrator):

   ```sh
   aws cloudformation deploy --region us-west-2 --tags Project=Email \
     --stack-name wildduck-spam-trainer-bootstrap --template-file infra/bootstrap.yml \
     --capabilities CAPABILITY_NAMED_IAM \
     --parameter-overrides "AllowedSourceIps=54.71.178.94,2600:1f14:e8d:b300:9114:71e8:b97:39c,<new address>"
   ```
2. Re-run the deploy workflow on `main` (`gh workflow run ci.yml --ref main`) so the viewer function gets the new SSM value.

The function auto-publishes to the live stage. Add a new address before WildDuck starts using it, and remove an old one only afterwards.

## Monitoring

- **Lambda** (`wildduck-spam-trainer-prod-webhook`):
  - `Errors`: unhandled failures; expected to be zero.
  - `Throttles`: the reserved concurrency of 5 was exceeded, most likely by direct abusive traffic.
  - `Duration`: p99 should stay well under 20 s.
- **CloudFront:** 4xx error rate. Edge 403s are expected for scanners and are not WildDuck failures. 5xx rate.
- **Logs Insights** on `/aws/lambda/wildduck-spam-trainer-prod-webhook` (retention 14 days):

  ```
  filter event = "request_completed" and route = "/hooks/wildduck"
  | stats count() by ev, outcome, reason, status
  ```

  ```
  filter level = "error"
  | stats count() by event, reason, upstream, upstreamStatus
  ```

  ```
  filter event = "request_completed" and outcome = "forbidden"
  | stats count() by bin(1h)
  ```

  `filter event = "upstream_response" | stats avg(durationMs), max(durationMs) by upstream, upstreamStatus` shows upstream latency per proxy.

**Silent loss window.** WildDuck's retries span only about 30 s. Any outage longer than that silently loses training events: proxies down, key missing, edge misconfigured. Alert on any `level = "error"` and on `status >= 500` rather than relying on WildDuck's retries.

## Rollback

The artifact bucket keeps the zip of every deployed release under its sha256. A rollback deploys one of them through the same change set and the same checks as any deployment.

- **Emergency.** Stop training immediately by deleting the WildDuck webhook, or set the function's reserved concurrency to 0 (`aws lambda put-function-concurrency --region us-west-2 --function-name wildduck-spam-trainer-prod-webhook --reserved-concurrent-executions 0`). A later deployment does not necessarily undo that setting: set it back to 5 yourself.
- **Return to an earlier zip.** In a shell prepared as in [Deploying by hand](#deploying-by-hand), list the stored zips, oldest first, and read the release version and commit of a candidate:

  ```sh
  aws s3api list-objects-v2 --region us-west-2 --bucket "$AWS_DEPLOYMENT_BUCKET_NAME" \
    --prefix serverless/wildduck-spam-trainer/prod/sha256/ --query 'sort_by(Contents, &LastModified)[].[LastModified, Key]' --output text
  SHA256='<sha256 of the candidate>'
  aws s3api head-object --region us-west-2 --bucket "$AWS_DEPLOYMENT_BUCKET_NAME" \
    --key "serverless/wildduck-spam-trainer/prod/sha256/$SHA256.zip" --query Metadata
  ```

  Then plan the rollback, and deploy it if the plan is accepted:

  ```sh
  bun run deploy:plan --artifact "$SHA256"
  bun run deploy --artifact "$SHA256"
  ```

  The script refuses a zip whose bytes do not have that sha256 or that has no release version in its metadata; the function's Description gets that version. The rest of the template comes from the checkout, and the allowlist and serial are the current ones in SSM. If `infra/app.yml` changed since that release, check out the earlier release first, provided that it contains `scripts/cfn-deploy.ts`. `scripts/verify-deployment.mjs` expects the version of its own checkout. The next push to `main` deploys `main` again, so follow up with a revert commit.
- **Without hurry.** Revert the offending commit on `main`. CI rebuilds, verifies and deploys the previous behavior.
- **Allowlist.** Set the bootstrap parameter `AllowedSourceIps` back and re-run the deploy workflow on `main`.
- **Origin secret.** The serial only makes CloudFront read the secret again: an old serial does not bring back an old value. First make the known-good value current again. List the versions, then move `AWSCURRENT` to the version that holds that value, which after one rotation is the one marked `AWSPREVIOUS`:

  ```sh
  aws secretsmanager list-secret-version-ids --region us-west-2 --secret-id wildduck-spam-trainer/prod/origin-verify-key \
    --query "Versions[].[VersionId, CreatedDate, join(',', VersionStages)]" --output text
  aws secretsmanager update-secret-version-stage --region us-west-2 --secret-id wildduck-spam-trainer/prod/origin-verify-key \
    --version-stage AWSCURRENT --move-to-version-id '<known-good version>' --remove-from-version-id '<version marked AWSCURRENT>'
  ```

  This marks the other version `AWSPREVIOUS`, so the Lambda accepts both values until CloudFront sends the restored one. Then do steps 2 and 3 of [Origin secret rotation](#origin-secret-rotation), with a serial that is higher than the deployed one.
- **Never delete the stack as a rollback.** Deletion needs an administrator because the deploy role has no `DeleteStack`. Stack deletion removes the Lambda, Function URL, DNS A/AAAA records and log group, but retains the CloudFront distribution. The public endpoint is down: the DNS records are gone and the retained distribution's origin is deleted. The distribution still claims its custom-domain alias, so a fresh deployment cannot simply recreate the stack with that alias. Retaining the distribution can also prevent its associated viewer function from being deleted; administrative cleanup may be needed to finish stack deletion.

The distribution has `DeletionPolicy: RetainExceptOnCreate` and `UpdateReplacePolicy: Retain`. If the stack operation that initially creates it rolls back (including a failed first deploy), CloudFormation deletes that newly created distribution rather than orphaning it and leaving its alias claimed. Newly created DNS records are also removed on that rollback. Once creation succeeds, later stack deletion or removal of the distribution from the template retains it; replacement retains the old distribution. Normal update rollback restores prior configuration rather than intentionally deleting a successfully created distribution. Retention is not a backup of a working endpoint or its DNS.

Before recreating a removed stack, an administrator must release the retained distribution's alias or disable and delete the distribution, detach/delete the viewer function as needed, and complete cleanup in dependency order. The certificate, origin secret and artifact bucket are retained if the bootstrap stack is deleted and also require deliberate administrative cleanup. Do not remove either stack as a rollback shortcut.

## Branches and releases

Work happens on `develop`; `main` is the deployed branch. Tags are bare package versions. Configure git flow once per clone with `bun run gitflow:init`.

From a clean `develop`, release with `bun pm version --no-git-tag-version <patch|minor|major>`. The version in `package.json` starts at 0.0.0, so the first release is `minor`, giving 0.1.0. The `postversion` script (`scripts/postversion.sh`) then:
1. updates the lockfile and validates
2. commits the version bump
3. runs `git flow release start` and `git flow release finish`, which merges to `main` and tags the version
4. merges `main` back into `develop`

Then push everything; the push to `main` triggers the CI deploy:

```sh
git push origin develop main --tags
```

Nothing pushes automatically. Inspect the status before recovering any failed release. `bun run test:release` exercises the release path in a disposable local repository.
