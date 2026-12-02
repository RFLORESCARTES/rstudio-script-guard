#!/usr/bin/env Rscript
# Standalone CLI launcher for rstudio-script-guard MCP server
if (requireNamespace("rstudioScriptGuard", quietly = TRUE)) {
  rstudioScriptGuard::start_rstudio_script_guard_mcp()
} else {
  cmd_args <- commandArgs(trailingOnly = FALSE)
  file_hit <- grep("^--file=", cmd_args, value = TRUE)
  root_dir <- if (length(file_hit) > 0L) {
    normalizePath(file.path(dirname(sub("^--file=", "", file_hit[1L])), "..", ".."), mustWork = FALSE)
  } else {
    getwd()
  }
  for (f in c("antislop_linter.R", "privacy_filter.R", "rstudio_bridge.R", "server_mcp.R")) {
    p <- file.path(root_dir, "R", f)
    if (file.exists(p)) source(p, local = FALSE)
  }
  start_rstudio_script_guard_mcp()
}
