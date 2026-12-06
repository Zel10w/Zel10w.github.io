# Zel10w Builder Portfolio & Grok Remote MCP Workbench

Live site: **https://zel10w.github.io**

Static Swiss-editorial technical workbench built with zero frameworks (HTML5 + Vanilla CSS + Vanilla JS), featuring:

1. **Grok Remote MCP Config Studio** — generates and audits live configuration snippets across xAI Python SDK, OpenAI-compatible Responses API, Vercel AI SDK, Grok Build CLI, and `grok.com/connectors`.
2. **MCP Schema & Context Budget Linter** — calculates per-tool `grok-4.7` schema token overhead, flags unannotated write/destructive tools, and computes a recommended `allowed_tools` subset.
3. **Architecture & Roadmap** — documents [`Zel10w/grok-mcp-kit`](https://github.com/Zel10w/grok-mcp-kit).

## Verify Locally

```bash
node --check app.js
python3 -m http.server 8080
```
