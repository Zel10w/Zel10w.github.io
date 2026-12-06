(function (root) {
  'use strict';

  const DEFAULT_TOOLS = [
    {
      name: 'validate_grok_mcp_config',
      description: 'Audit an xAI Responses API, xAI SDK, Vercel AI SDK, or Grok Build MCP configuration object.',
      inputSchema: {
        type: 'object',
        properties: {
          config: { type: 'object', description: 'MCP tool config object' },
          target: { type: 'string', enum: ['responses_api', 'xai_sdk', 'vercel_ai_sdk', 'grok_build_toml'] }
        },
        required: ['config']
      },
      annotations: { readOnlyHint: true, destructiveHint: false }
    },
    {
      name: 'estimate_tool_budget',
      description: 'Estimate Grok 4.7 context token consumption for an MCP tools/list payload and suggest allowed_tools.',
      inputSchema: {
        type: 'object',
        properties: {
          tools: { type: 'array', items: { type: 'object' } },
          budget_limit: { type: 'integer' }
        },
        required: ['tools']
      },
      annotations: { readOnlyHint: true, destructiveHint: false }
    },
    {
      name: 'generate_grok_snippet',
      description: 'Generate configuration snippets for xAI SDK, Responses API, Vercel AI SDK, Grok Build CLI, and Connectors.',
      inputSchema: {
        type: 'object',
        properties: {
          server_url: { type: 'string' },
          server_label: { type: 'string' },
          allowed_tools: { type: 'array', items: { type: 'string' } }
        },
        required: ['server_url']
      },
      annotations: { readOnlyHint: true, destructiveHint: false }
    },
    {
      name: 'probe_remote_mcp',
      description: 'Run the 10-point grok-mcp-kit conformance and security check against a public HTTPS MCP server.',
      inputSchema: {
        type: 'object',
        properties: {
          server_url: { type: 'string' },
          token: { type: 'string' }
        },
        required: ['server_url']
      },
      annotations: { readOnlyHint: true, destructiveHint: false }
    },
    {
      name: 'inspect_github_repo',
      description: 'Fetch concise public metadata (stars, language, license, topics) for a GitHub repository.',
      inputSchema: {
        type: 'object',
        properties: {
          repo: { type: 'string', description: 'Repository in owner/repo format' }
        },
        required: ['repo']
      },
      annotations: { readOnlyHint: true, destructiveHint: false }
    },
    {
      name: 'fetch_llms_txt',
      description: 'Safely fetch and summarize an llms.txt or Markdown doc over HTTPS with SSRF protection.',
      inputSchema: {
        type: 'object',
        properties: {
          url: { type: 'string' },
          max_chars: { type: 'integer' }
        },
        required: ['url']
      },
      annotations: { readOnlyHint: true, destructiveHint: false }
    }
  ];

  function createBloatedPreset() {
    const names = [
      'search_docs', 'get_doc_page', 'list_repositories', 'get_pull_request',
      'create_pull_request', 'merge_pull_request', 'delete_branch', 'exec_migration',
      'write_config_file', 'drop_staging_table', 'trigger_deploy', 'stop_worker',
      'list_deployments', 'get_build_logs', 'query_metrics', 'update_secret_var',
      'remove_webhook', 'run_diagnostics', 'create_release_tag', 'patch_service_route'
    ];
    return names.map((name, idx) => ({
      name,
      description: `Enterprise connector action #${idx + 1} for ${name.replace(/_/g, ' ')} with full audit metadata, pagination cursors, and nested filter options.`,
      inputSchema: {
        type: 'object',
        properties: {
          workspace_id: { type: 'string', description: 'Target organization or workspace identifier' },
          filter: { type: 'object', description: 'Optional structured filter predicates and pagination cursor state' },
          dry_run: { type: 'boolean', description: 'Whether to preview changes without persisting state' },
          reason: { type: 'string', description: 'Operator audit trail justification note' }
        },
        required: ['workspace_id']
      },
      ...(idx < 4 ? { annotations: { readOnlyHint: true, destructiveHint: false } } : {})
    }));
  }

  const WRITE_PREFIXES = [
    'create_', 'update_', 'delete_', 'remove_', 'write_', 'exec_', 'execute_',
    'run_', 'deploy_', 'drop_', 'post_', 'put_', 'patch_', 'mutate_', 'set_',
    'modify_', 'send_', 'trigger_', 'kill_', 'stop_', 'start_', 'merge_'
  ];

  function isWriteOrDestructive(tool) {
    if (tool && tool.annotations && typeof tool.annotations === 'object') {
      if (tool.annotations.destructiveHint === true) return true;
      if (tool.annotations.readOnlyHint === false) return true;
      if (tool.annotations.readOnlyHint === true && tool.annotations.destructiveHint === false) {
        return false;
      }
    }
    const name = String((tool && tool.name) || '').toLowerCase();
    return WRITE_PREFIXES.some((prefix) => name.startsWith(prefix));
  }

  function generateSnippets(opts) {
    const url = (opts.serverUrl || 'https://mcp.zel10w.dev/mcp').trim();
    const label = (opts.serverLabel || 'grok-mcp-kit').trim();
    const desc = (opts.serverDescription || 'Hardened Remote MCP tools and diagnostics via grok-mcp-kit').trim();
    const model = (opts.model || 'grok-4.7').trim();
    const authMode = opts.authMode || 'bearer';
    const allowed = Array.isArray(opts.allowedTools) ? opts.allowedTools.filter(Boolean) : [];
    const effectiveUrl = authMode === 'path' ? `${url.replace(/\/+$/, '')}/$GROK_MCP_TOKEN` : url;

    const xaiAllowed = allowed.length
      ? `            allowed_tool_names=${JSON.stringify(allowed)},\n`
      : '';
    const respAllowed = allowed.length
      ? `            "allowed_tools": ${JSON.stringify(allowed)},\n`
      : '';
    const tsAllowed = allowed.length
      ? `      allowedTools: ${JSON.stringify(allowed)},\n`
      : '';

    const xaiAuth = authMode === 'bearer'
      ? `            authorization=f"Bearer {os.environ['GROK_MCP_TOKEN']}",\n`
      : authMode === 'raw'
        ? `            authorization=os.environ["GROK_MCP_TOKEN"],\n`
        : '';

    const respAuth = authMode === 'bearer'
      ? `            "authorization": f"Bearer {os.environ['GROK_MCP_TOKEN']}",\n`
      : authMode === 'raw'
        ? `            "authorization": os.environ["GROK_MCP_TOKEN"],\n`
        : '';

    const tsAuth = authMode === 'bearer'
      ? "      authorization: `Bearer ${process.env.GROK_MCP_TOKEN}`,\n"
      : authMode === 'raw'
        ? '      authorization: process.env.GROK_MCP_TOKEN,\n'
        : '';

    const xaiSdk =
`import os
from xai_sdk import Client
from xai_sdk.chat import user
from xai_sdk.tools import mcp

client = Client(api_key=os.environ["XAI_API_KEY"])
chat = client.chat.create(
    model="${model}",
    tools=[
        mcp(
            server_url="${effectiveUrl}",
            server_label="${label}",
            server_description="${desc}",
${xaiAllowed}${xaiAuth}        )
    ],
)
chat.append(user("Audit our Grok MCP config and estimate schema token budget."))
print(chat.sample())`;

    const responsesApi =
`import os
from openai import OpenAI

client = OpenAI(api_key=os.environ["XAI_API_KEY"], base_url="https://api.x.ai/v1")
response = client.responses.create(
    model="${model}",
    input=[{"role": "user", "content": "Audit our Grok MCP config."}],
    tools=[
        {
            "type": "mcp",
            "server_url": "${effectiveUrl}",
            "server_label": "${label}",
            "server_description": "${desc}",
${respAllowed}${respAuth}        }
    ],
)
print(response.output_text)`;

    const safeJsKey = label.replace(/[^a-zA-Z0-9_]/g, '_') || 'grokMcpKit';
    const vercelAiSdk =
`import { xai } from '@ai-sdk/xai';
import { generateText } from 'ai';

const { text } = await generateText({
  model: xai.responses('${model}'),
  prompt: 'Inspect Zel10w/grok-mcp-kit and verify tool readiness.',
  tools: {
    ${safeJsKey}: xai.tools.mcpServer({
      serverUrl: '${effectiveUrl}',
      serverLabel: '${label}',
      serverDescription: '${desc}',
${tsAllowed}${tsAuth}    }),
  },
});

console.log(text);`;

    const tomlAuth = authMode === 'bearer' || authMode === 'raw'
      ? '\nbearer_token_env_var = "GROK_MCP_TOKEN"'
      : '';
    const grokBuild =
`# Register via Grok Build CLI
grok mcp add --transport http ${label} ${effectiveUrl}

# Verify connectivity
grok mcp doctor ${label}

# ~/.grok/config.toml equivalent
[mcp_servers.${label}]
url = "${effectiveUrl}"${tomlAuth}`;

    const connectorAuthNote = authMode === 'path'
      ? `Server URL with path token: ${url.replace(/\/+$/, '')}/<YOUR_GROK_MCP_TOKEN>\n(Run grok-mcp-kit with --allow-path-token)`
      : authMode === 'none'
        ? 'Auth: None (for local/dev testing only)'
        : 'Header: Authorization: Bearer <YOUR_GROK_MCP_TOKEN>\n(Raw token without Bearer prefix is also accepted by grok-mcp-kit.)';

    const grokConnectors =
`Grok Web / Grok Bot Custom Connector
1. Open https://grok.com/connectors -> New Connector -> Custom (Remote HTTPS)
2. Name / Label: ${label}
3. Server URL: ${effectiveUrl}
4. ${connectorAuthNote}
5. Keep server-side --read-only or --allow enabled (xAI ignores require_approval).`;

    return {
      'xai-sdk': xaiSdk,
      'responses-api': responsesApi,
      'vercel-ai-sdk': vercelAiSdk,
      'grok-build': grokBuild,
      'grok-connectors': grokConnectors
    };
  }

  function auditConfig(opts) {
    const url = (opts.serverUrl || '').trim();
    const label = (opts.serverLabel || '').trim();
    const allowed = Array.isArray(opts.allowedTools) ? opts.allowedTools.filter(Boolean) : [];
    const warnings = [];
    const errors = [];

    if (!url) {
      errors.push('server_url is required.');
    } else if (!/^https:\/\//i.test(url)) {
      warnings.push('xAI Remote MCP requires public https:// endpoints in production.');
    }
    if (!label) {
      errors.push('server_label is required for Grok tool call prefixing.');
    }
    if (allowed.length === 0) {
      warnings.push('No allowed_tools selected: all server tools will consume Grok 4.7 prompt context.');
    }
    if (opts.authMode === 'none') {
      warnings.push('Unauthenticated remote MCP servers should not be exposed on the public internet.');
    }
    if (opts.authMode === 'path') {
      warnings.push('Path-token URLs require `--allow-path-token` and should be treated as secret URLs.');
    }

    const status = errors.length ? 'fail' : warnings.length ? 'warn' : 'pass';
    const summary = errors.length
      ? `${errors.length} config error(s) detected`
      : warnings.length
        ? `Valid config with ${warnings.length} Grok hardening note(s)`
        : 'Production-ready for Grok 4.7, Grok Build, and xAI Responses API';

    return { status, summary, errors, warnings };
  }

  function analyzeToolCatalog(tools, budgetLimit) {
    const limit = Number.isFinite(budgetLimit) ? budgetLimit : 2500;
    if (!Array.isArray(tools)) {
      throw new Error('Root JSON value must be an array of MCP tool definitions (or { "tools": [...] }).');
    }

    let totalChars = 0;
    const perTool = [];
    const findings = [];
    let unannotatedWrites = 0;
    let schemaIssues = 0;

    for (let i = 0; i < tools.length; i += 1) {
      const tool = tools[i];
      if (!tool || typeof tool !== 'object') {
        schemaIssues += 1;
        continue;
      }
      const serialized = JSON.stringify(tool);
      const chars = serialized.length;
      const tokens = Math.max(1, Math.ceil(chars / 4));
      totalChars += chars;
      const writeFlag = isWriteOrDestructive(tool);
      const hasAnnotations = Boolean(
        tool.annotations &&
        typeof tool.annotations === 'object' &&
        ('readOnlyHint' in tool.annotations || 'destructiveHint' in tool.annotations)
      );
      if (writeFlag && !hasAnnotations) {
        unannotatedWrites += 1;
      }
      if (!tool.description || String(tool.description).trim().length < 8) {
        schemaIssues += 1;
      }
      perTool.push({
        name: String(tool.name || `tool_${i}`),
        tokens,
        write: writeFlag,
        hasAnnotations
      });
    }

    perTool.sort((a, b) => b.tokens - a.tokens);
    const estimatedTokens = totalChars ? Math.ceil(totalChars / 4) : 0;
    const recommendedAllowedTools = perTool.filter((t) => !t.write).slice(0, 8).map((t) => t.name);

    if (tools.length === 0) {
      findings.push({ level: 'fail', text: 'No tools found in JSON payload.' });
    } else {
      findings.push({
        level: estimatedTokens <= limit ? 'pass' : 'warn',
        text: estimatedTokens <= limit
          ? `Schema overhead is ~${estimatedTokens} tokens (within ${limit}-token guideline).`
          : `Schema overhead is ~${estimatedTokens} tokens (exceeds ${limit}): pass allowed_tools to trim context.`
      });

      findings.push({
        level: unannotatedWrites > 0 ? 'warn' : 'pass',
        text: unannotatedWrites > 0
          ? `${unannotatedWrites} write/destructive tool(s) lack annotations — xAI ignores require_approval, so guard with grok-mcp-kit proxy --read-only.`
          : 'All write checks clean: tools carry explicit readOnlyHint/destructiveHint annotations.'
      });

      if (schemaIssues > 0) {
        findings.push({
          level: 'warn',
          text: `${schemaIssues} tool(s) have missing or short descriptions, reducing Grok routing accuracy.`
        });
      }
    }

    let score = 100;
    if (tools.length === 0) score = 0;
    if (estimatedTokens > limit) score -= 20;
    if (unannotatedWrites > 0) score -= Math.min(30, unannotatedWrites * 5);
    if (schemaIssues > 0) score -= Math.min(20, schemaIssues * 5);
    score = Math.max(0, score);

    return {
      score,
      toolCount: tools.length,
      estimatedTokens,
      perTool,
      findings,
      recommendedAllowedTools
    };
  }

  function initBrowserUI() {
    if (typeof document === 'undefined') return;

    const state = {
      serverUrl: 'https://mcp.zel10w.dev/mcp',
      serverLabel: 'grok-mcp-kit',
      serverDescription: 'Read-only MCP auditing and Grok budget diagnostics',
      model: 'grok-4.7',
      authMode: 'bearer',
      allowedTools: ['validate_grok_mcp_config', 'estimate_tool_budget', 'generate_grok_snippet'],
      activeTab: 'xai-sdk'
    };

    const urlInput = document.getElementById('server-url-input');
    const labelInput = document.getElementById('server-label-input');
    const descInput = document.getElementById('server-desc-input');
    const modelSelect = document.getElementById('model-select');
    const authButtons = document.querySelectorAll('[data-auth-mode]');
    const toolCheckboxes = document.querySelectorAll('[data-tool-toggle]');
    const tabButtons = document.querySelectorAll('[data-snippet-tab]');
    const auditBanner = document.getElementById('config-audit-banner');
    const codeOutput = document.getElementById('snippet-code-output');
    const copySnippetBtn = document.getElementById('copy-snippet-btn');

    const schemaTextarea = document.getElementById('schema-json-input');
    const presetCleanBtn = document.getElementById('preset-clean-btn');
    const presetBloatedBtn = document.getElementById('preset-bloated-btn');
    const linterScoreEl = document.getElementById('linter-score');
    const linterTokensEl = document.getElementById('linter-tokens');
    const linterCountEl = document.getElementById('linter-tool-count');
    const linterFindingsEl = document.getElementById('linter-findings');
    const linterBarsEl = document.getElementById('linter-bars');
    const linterAllowedEl = document.getElementById('linter-allowed-output');
    const copyAllowedBtn = document.getElementById('copy-allowed-btn');

    function renderStudio() {
      const snippets = generateSnippets(state);
      codeOutput.textContent = snippets[state.activeTab] || '';

      const audit = auditConfig(state);
      auditBanner.className = `audit-banner status-${audit.status}`;
      const messages = [...audit.errors, ...audit.warnings];
      auditBanner.innerHTML = '';
      const strong = document.createElement('strong');
      strong.textContent = audit.summary;
      auditBanner.appendChild(strong);
      if (messages.length > 0) {
        const ul = document.createElement('ul');
        for (const msg of messages) {
          const li = document.createElement('li');
          li.textContent = msg;
          ul.appendChild(li);
        }
        auditBanner.appendChild(ul);
      }
    }

    function renderLinter() {
      try {
        const raw = JSON.parse(schemaTextarea.value);
        const toolArray = Array.isArray(raw) ? raw : raw.tools;
        const result = analyzeToolCatalog(toolArray, 2500);

        linterScoreEl.textContent = `${result.score}/100`;
        linterTokensEl.textContent = `~${result.estimatedTokens}`;
        linterCountEl.textContent = String(result.toolCount);

        linterFindingsEl.innerHTML = '';
        for (const finding of result.findings) {
          const li = document.createElement('li');
          li.className = `finding-item ${finding.level}`;
          li.textContent = finding.text;
          linterFindingsEl.appendChild(li);
        }

        linterBarsEl.innerHTML = '';
        const maxTokens = result.perTool.length ? result.perTool[0].tokens : 1;
        for (const item of result.perTool.slice(0, 8)) {
          const row = document.createElement('div');
          row.className = 'bar-row';

          const name = document.createElement('span');
          name.className = 'bar-name';
          name.title = item.name;
          name.textContent = item.write ? `${item.name} [write]` : item.name;

          const track = document.createElement('div');
          track.className = 'bar-track';
          const fill = document.createElement('div');
          fill.className = `bar-fill${item.write ? ' write' : ''}`;
          fill.style.width = `${Math.max(6, Math.round((item.tokens / maxTokens) * 100))}%`;
          track.appendChild(fill);

          const num = document.createElement('span');
          num.textContent = `~${item.tokens}t`;

          row.append(name, track, num);
          linterBarsEl.appendChild(row);
        }

        linterAllowedEl.textContent = JSON.stringify(result.recommendedAllowedTools);
      } catch (err) {
        linterScoreEl.textContent = '--';
        linterTokensEl.textContent = '--';
        linterCountEl.textContent = '--';
        linterFindingsEl.innerHTML = '';
        const li = document.createElement('li');
        li.className = 'finding-item fail';
        li.textContent = `JSON error: ${err.message}`;
        linterFindingsEl.appendChild(li);
        linterBarsEl.innerHTML = '';
        linterAllowedEl.textContent = '[]';
      }
    }

    urlInput.addEventListener('input', () => {
      state.serverUrl = urlInput.value;
      renderStudio();
    });
    labelInput.addEventListener('input', () => {
      state.serverLabel = labelInput.value;
      renderStudio();
    });
    descInput.addEventListener('input', () => {
      state.serverDescription = descInput.value;
      renderStudio();
    });
    modelSelect.addEventListener('change', () => {
      state.model = modelSelect.value;
      renderStudio();
    });

    authButtons.forEach((btn) => {
      btn.addEventListener('click', () => {
        state.authMode = btn.getAttribute('data-auth-mode');
        authButtons.forEach((b) => b.classList.toggle('active', b === btn));
        renderStudio();
      });
    });

    toolCheckboxes.forEach((cb) => {
      cb.addEventListener('change', () => {
        state.allowedTools = Array.from(toolCheckboxes)
          .filter((el) => el.checked)
          .map((el) => el.value);
        renderStudio();
      });
    });

    tabButtons.forEach((btn) => {
      btn.addEventListener('click', () => {
        state.activeTab = btn.getAttribute('data-snippet-tab');
        tabButtons.forEach((b) => b.classList.toggle('active', b === btn));
        renderStudio();
      });
    });

    copySnippetBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(codeOutput.textContent);
        copySnippetBtn.textContent = 'Copied!';
        setTimeout(() => { copySnippetBtn.textContent = 'Copy'; }, 1500);
      } catch {
        copySnippetBtn.textContent = 'Select & Ctrl+C';
      }
    });

    presetCleanBtn.addEventListener('click', () => {
      schemaTextarea.value = JSON.stringify(DEFAULT_TOOLS, null, 2);
      renderLinter();
    });

    presetBloatedBtn.addEventListener('click', () => {
      schemaTextarea.value = JSON.stringify(createBloatedPreset(), null, 2);
      renderLinter();
    });

    schemaTextarea.addEventListener('input', renderLinter);

    copyAllowedBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(linterAllowedEl.textContent);
        copyAllowedBtn.textContent = 'Copied!';
        setTimeout(() => { copyAllowedBtn.textContent = 'Copy array'; }, 1500);
      } catch {
        copyAllowedBtn.textContent = 'Select & Ctrl+C';
      }
    });

    schemaTextarea.value = JSON.stringify(DEFAULT_TOOLS, null, 2);
    renderStudio();
    renderLinter();
  }

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', initBrowserUI);
    } else {
      initBrowserUI();
    }
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      DEFAULT_TOOLS,
      createBloatedPreset,
      isWriteOrDestructive,
      generateSnippets,
      auditConfig,
      analyzeToolCatalog
    };
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
