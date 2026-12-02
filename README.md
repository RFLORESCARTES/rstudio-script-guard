# rstudio-script-guard

![R >= 4.1](https://img.shields.io/badge/R-%3E%3D%204.1-276DC3)
[![License: MIT](https://img.shields.io/badge/license-MIT-black)](LICENSE.md)

**Privacy-hardened live RStudio bridge and AST-based anti-slop R linter for Model Context Protocol (MCP) agents.**

`rstudio-script-guard` connects AI coding agents (Claude Code, Google Antigravity, Codex, Cursor) to your **live, interactive RStudio session** over non-blocking `nanonext` IPC sockets—without exposing sensitive clinical records or letting LLM-generated boilerplate pollute biostatistical scripts.

---

## Core Capabilities

1. **Deterministic Healthcare & PII Guardrails (Ley 21.719 / HIPAA-style):**
   - Inspects live `data.frame` / `tibble` objects in `.GlobalEnv` while masking national IDs (formatted, Unicode-dash, Modulo-11 unformatted RUN/RUT, and `integer64` IDs), emails, database URIs, and API tokens.
   - Enforces **both table-level and cell-level $k$-anonymity ($n \ge 10$)**: suppresses numeric summaries, dates, and rare categorical levels with `< 10` observations so individual records cannot be reconstructed by an LLM.
2. **AST-Based Anti-Slop Linter (Academic Biostatistics Standard):**
   - Validates generated R code via `utils::getParseData()` (no brittle regex false positives on strings or comments) before inserting into RStudio.
   - Blocks typical LLM anti-patterns in analytical scripts: unrequested `function()` wrappers, `pkg::fn()` namespace noise, `<<-` super-assignment, `;` chaining, `message()` / `tryCatch()` / `kable()` / `gt()` clutter, throwaway names (`temp`, `tmp`, `aux`), identifiers `> 16` chars, scripts `> 400` lines, verbose comment paragraphs, and column case mismatches against `.GlobalEnv`.

---

## MCP Tools Exposed

| Tool | Purpose | Deterministic Guardrail |
| :--- | :--- | :--- |
| `inspect_env_safe_ley21719` | Summarizes `data.frame` objects in `.GlobalEnv` (dimensions, exact column names, classes, `NA`s, $p_{25}/\text{median}/p_{75}$). | Masks PII/IDs across full columns; enforces $n \ge 10$ per table and per category cell. |
| `read_active_editor_safe` | Reads the active script and cursor selection in RStudio. | Redacts national IDs, emails, connection URIs, Bearer tokens, and API keys before returning text. |
| `lint_r_antislop_puc` | Parses R code AST and checks compliance with linear biostatistics rules. | Rejects violations with actionable diagnostics; verifies exact column casing against `.GlobalEnv`. |
| `insert_verified_r_block` | Runs `lint_r_antislop_puc` (`1:1` parity) and inserts verified code at the active RStudio cursor. | Human-in-the-loop execution (`Cmd+Enter`) by default. |

---

## Quickstart

### 1. Install R Dependencies

```r
install.packages(c("ellmer", "btw", "mcptools", "rstudioapi", "nanonext"))
```

### 2. Enable Non-Blocking Session Bridge in `~/.Rprofile`

```r
if (interactive() && requireNamespace("mcptools", quietly = TRUE)) {
  try(mcptools::mcp_session(), silent = TRUE)
}
```

### 3. Register in Your MCP Client (`mcp_config.json` / `.claude.json`)

```json
{
  "mcpServers": {
    "rstudio-script-guard": {
      "command": "Rscript",
      "args": ["/path/to/rstudio-script-guard/R/server_mcp.R"],
      "env": {
        "MCP_RSTUDIO_SCRIPT_GUARD_AUTORUN": "1"
      }
    }
  }
}
```

Optional environment variables:
- `MCP_RSTUDIO_PII_COLUMNS`: comma-separated list of custom project ID column names to mask unconditionally.
- `MCP_RSTUDIO_FORBIDDEN_SYMBOLS`: comma-separated list of deprecated or forbidden variable symbols to block in `lint_r_antislop_puc`.

---

## Running the Adversarial Eval & Test Suite

```bash
Rscript -e 'pkgload::load_all("."); testthat::test_local(".")'
# or standard R package check:
R CMD build . && R CMD check --no-manual rstudioScriptGuard_1.0.0.tar.gz
```

## License

MIT © [Raúl Flores Cartes](https://github.com/RFLORESCARTES) — see [`LICENSE.md`](LICENSE.md).
