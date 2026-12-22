# Donkit Guard

Donkit Guard checks LLM traffic and AI-agent actions.

**[Noncommercial use only](LICENSE).** For business use, resale or a customer pilot, [contact Donkit](https://donkit.ai) for a separate written agreement.

Guard answers three questions on every request and every tool call:

1. **What is this data allowed to reach?** Secrets, personal data and corporate rules are checked against the *full* payload before it leaves for a model provider: messages, retrieved context, tool results and structured arguments.
2. **What is this agent allowed to do?** Every tool call is checked before execution against the trusted context your runtime supplies: who is acting, on whose behalf, which tool, which resource, which operation, with which arguments. Identity comes from the authenticated session, never from fields the model produced.
3. **Why was it allowed or blocked?** Every decision is explained: the rules that fired, the detector versions, the policy version, and the actual execution outcome. "Allowed" and "executed successfully" are recorded as separate events.

The core is runtime-agnostic. It does not assume any particular identity or tenancy model: the decision context is a set of typed attributes, and well-known dimensions such as tenant, principal, agent, run, tool, resource and operation are optional conventions that policies can match on. Your integration maps its own model onto them through a small adapter interface, so a multi-tenant SaaS, a single-team internal tool and a personal coding assistant can all use the same policies and detectors.

Two deployment modes share one policy core, so behaviour never diverges:

- **Embedded** in an agent runtime (the reference integration is the [Donkit](https://donkit.ai) platform): hooks before the model call, before tool execution and on tool results, covering built-in tools, MCP servers and delegated sub-agents.
- **Standalone / self-hosted**: [agentgateway](https://github.com/agentgateway/agentgateway) in front of your application asks the `guard-standalone` service about every LLM request and response and every MCP tool call, with client authentication at the gateway, an admin API for pending approvals, and an audit trail in SQLite or PostgreSQL. No Donkit account, no external security API, no telemetry.

Both modes run the same `donkit_guard` package and the same policy documents: `examples/policies/standalone.yaml` decides alike embedded in a host and behind the gateway.

## Status

Alpha, core under construction. The first tagged pre-release (`v0.1.0a1`) contains the policy engine, the segment payload model, the secrets, checksum-PII, NER-PII and injection detectors, masking, asynchronous approvals, audit models and the in-memory adapters, plus the `guard-pii` service image. `v0.1.0a4` adds detectors declared in policy documents and background checks for detectors that only feed audit rules. `v0.1.0a5` adds the standalone service and its agentgateway integration. See [CHANGELOG.md](CHANGELOG.md).

## Standalone

```bash
export GUARD_ADMIN_TOKEN=$(openssl rand -hex 24)
export GUARD_API_KEYS='[{"sha256": "<sha256 of a client key>", "tenant": "default"}]'
mkdir -p deploy/agentgateway/secrets && printf %s "$OPENAI_API_KEY" > deploy/agentgateway/secrets/llm-api-key
docker compose up -d
```

Point an OpenAI-compatible client at `http://localhost:3000` and MCP clients at `http://localhost:3000/mcp`. Secrets in prompts are refused before they reach the model, personal data is masked in place (tool calls and tool definitions stay intact), streamed answers are released in checked windows and closed when one carries a secret, destructive MCP tools are refused, and writes wait for the user's approval through the admin API. See [docs/standalone.md](docs/standalone.md).

## What it will provide

| Area | Behaviour |
| --- | --- |
| Data classes | Per class: allow, block, mask, require approval, or route to an administrator-approved model. Masking keeps JSON and tool schemas valid and never changes the meaning of a business operation; when a safe transformation is impossible the call is blocked. |
| Prompt injection | Detection of suspicious instructions in user messages, documents, retrieval context and tool results, kept separate from enforcement: untrusted content can never widen an agent's permissions or stand in for a user's confirmation. |
| Declared detectors | A policy document can describe its own detectors: RE2 patterns with checksums, context words and JSON-key globs, word lists that survive case and Latin/Cyrillic look-alike letters, or a call to an organization's own analysis service over a public contract (OpenAPI file, conformance check and example service included). They are checked when the document loads and run isolated per tenant. See [docs/detectors.md](docs/detectors.md). |
| Background checks | A detector whose findings only feed `audit` rules scans in the background, on workers of its own, while the decision goes back, so a slow or failing one never denies a request; its findings are recorded under the same decision id. Only an approval card, which shows the arguments, waits for it, and only for a bounded time. Observe mode answers at once and evaluates in the background. |
| Tool control | Mandatory check below the agent logic, before execution. Explicit deny wins; a protected action without a matching allow is denied. Sub-agents inherit no extra rights from delegation. A risk class declared by the tool provider itself never lowers the gate. |
| Approvals | Dangerous operations pause *before* the side effect. An approval is bound to the action, the principal, the tenant (when there is one) and the policy version, expires, and cannot be replayed; changed arguments require a new decision. |
| Policies | Versioned, validated before activation, explainable, revertible. Two working modes: **observe** (events are marked "would have been blocked") and **enforce**; **off** allows every action of a tenant without applying rules. Layers compose towards the stricter setting, so a tenant layer cannot switch platform enforcement off. |
| Audit | Tenant, principal, agent, run, tool or model, operation, policy version, rules fired, decision, latency, execution result. No raw secrets, prompts or documents by default. Structured export for external monitoring. |
| Reliability | Fail-closed for mandatory checks in enforce mode: a detector outage, a policy error or a timeout never turns into a silent allow. Streaming responses are buffered within documented limits; streamed tool-call arguments are checked after assembly and before execution. |

## What it is not

Donkit Guard protects the traffic that passes through it. It is not a replacement for authorisation inside your business systems, not a sandbox, and not a full enterprise DLP. Processes and network calls that bypass the controlled path are not covered; the documentation describes how to restrict direct access to upstream models and tools in a strict deployment profile.

## Optional extras

The base install needs only `pydantic` and `pyyaml`. The standalone service is the `standalone` extra (`pip install 'donkit-guard[standalone]'`, then `guard-standalone`); the image `ghcr.io/donkit-ai/guard-standalone` carries it. Two features of the core use optional packages: declared pattern detectors need `pip install 'donkit-guard[re2]'` (declared word lists need no extra), and declared remote detectors and the HTTP client for the analyze contract need `pip install 'donkit-guard[http]'`. A feature whose extra is missing fails when it is used, with an error that names the extra.

## Development

```bash
poetry install --all-extras
poetry run pytest
poetry run ruff check . && poetry run ruff format --check .
poetry run mypy
```

Contributions are welcome; please read [CONTRIBUTING.md](CONTRIBUTING.md) (DCO sign-off is required) and the [code of conduct](CODE_OF_CONDUCT.md). Security issues go through the [private reporting channel](SECURITY.md), not public issues.

## License

This source tree is available under the [Donkit Guard Noncommercial License 1.0](LICENSE). You may use, modify and share it for noncommercial purposes under those terms.

Releases through [v0.1.0a5](https://github.com/donkit-ai/donkit-guard/tree/v0.1.0a5) remain under [Apache 2.0](https://github.com/donkit-ai/donkit-guard/blob/v0.1.0a5/LICENSE). This includes the published 0.1.0a5 images pinned in the Compose example. The new license does not restrict rights to previously released material.

Third-party components retain their own licenses. See [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES.md).
