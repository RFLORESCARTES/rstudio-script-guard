# ==============================================================================
# R/server_mcp.R — RStudio Script Guard MCP Server & IPC-Safe Tool Builder
# ==============================================================================

# Self-bootstrap sibling R modules when executed directly via `Rscript R/server_mcp.R`
if (!exists("lint_r_antislop_puc", mode = "function") ||
    !exists("inspect_env_safe_ley21719", mode = "function") ||
    !exists("insert_verified_r_block", mode = "function")) {
  cmd_args <- commandArgs(trailingOnly = FALSE)
  file_hit <- grep("^--file=", cmd_args, value = TRUE)
  if (length(file_hit) > 0L) {
    script_dir <- dirname(normalizePath(sub("^--file=", "", file_hit[1L]), mustWork = FALSE))
    for (sib in c("antislop_linter.R", "privacy_filter.R", "rstudio_bridge.R")) {
      sib_path <- file.path(script_dir, sib)
      if (file.exists(sib_path)) {
        source(sib_path, local = FALSE)
      }
    }
  }
}

#' Build IPC-Safe MCP Tool Definitions (Baseenv-Parented for nanonext)
#' @export
posit_script_guard_tools <- function() {
  # Build a minimal baseenv-parented closure environment so nanonext IPC
  # serialization into any RStudio session never requires package installation
  ipc_env <- new.env(parent = baseenv())

  fn_sanitize <- sanitize_sensitive_text
  environment(fn_sanitize) <- baseenv()
  ipc_env$sanitize_sensitive_text <- fn_sanitize

  fn_lint <- lint_r_antislop_puc
  environment(fn_lint) <- baseenv()
  ipc_env$lint_r_antislop_puc <- fn_lint

  fn_inspect <- inspect_env_safe_ley21719
  environment(fn_inspect) <- ipc_env

  fn_editor <- read_active_editor_safe
  environment(fn_editor) <- ipc_env

  fn_insert <- insert_verified_r_block
  environment(fn_insert) <- ipc_env

  t_env <- ellmer::tool(
    fn_inspect,
    name = "inspect_env_safe_ley21719",
    description = "Inspecciona los data.frames en el .GlobalEnv vivo de RStudio con proteccion Ley 21.719 (enmascara RUT/RUN/PII, aplica k-anonimato n>=10 por tabla y por celda, y devuelve nombres exactos, tipos, NAs y p25/mediana/p75).",
    arguments = list(
      df_name = ellmer::type_string("Nombre opcional del data.frame a describir.", required = FALSE)
    )
  )
  t_ide <- ellmer::tool(
    fn_editor,
    name = "read_active_editor_safe",
    description = "Lee el script .R activo en RStudio y la posicion actual del cursor (sanitizando RUTs, emails, URIs y claves API).",
    arguments = list()
  )
  t_lint <- ellmer::tool(
    fn_lint,
    name = "lint_r_antislop_puc",
    description = "Valida mediante el AST de R que un bloque cumpla el Estilo R Academico PUC (<=400 lineas, lineal, sin function(), sin pkg::fn, sin <<-, sin ;, nombres <=16 chars sin temp/tmp/aux, comentarios <=65 chars y case exacto).",
    arguments = list(
      codigo = ellmer::type_string("Bloque de codigo R a validar.", required = TRUE),
      df_name = ellmer::type_string("Nombre del data.frame en .GlobalEnv para verificar mayusculas/minusculas de las variables.", required = FALSE),
      allow_functions = ellmer::type_boolean("TRUE solo si el usuario pidio explicitamente crear una funcion.", required = FALSE)
    )
  )
  t_insert <- ellmer::tool(
    fn_insert,
    name = "insert_verified_r_block",
    description = "Valida el bloque R con lint_r_antislop_puc y, si aprueba (PASS), lo inserta en el cursor del script activo de RStudio (y opcionalmente lo ejecuta en la consola si ejecutar_en_consola = TRUE).",
    arguments = list(
      codigo = ellmer::type_string("Bloque de codigo R validado a insertar en el editor.", required = TRUE),
      df_name = ellmer::type_string("Nombre del data.frame de referencia en .GlobalEnv.", required = FALSE),
      allow_functions = ellmer::type_boolean("Permitir definicion de function() si fue solicitada.", required = FALSE),
      ejecutar_en_consola = ellmer::type_boolean("TRUE solo si el usuario pidio explicitamente ejecutar el bloque en la consola; FALSE por defecto.", required = FALSE)
    )
  )
  safe_btw <- btw::btw_tools("docs", "sessioninfo")
  c(list(t_env, t_ide, t_lint, t_insert), safe_btw)
}

#' Start the RStudio Script Guard MCP Server
#' @export
start_rstudio_script_guard_mcp <- function() {
  tools <- posit_script_guard_tools()
  mcptools::mcp_server(tools = tools)
}

# Only auto-start when explicitly invoked as standalone CLI script or via env flag
if (sys.nframe() == 0L && (
  identical(Sys.getenv("MCP_RSTUDIO_SCRIPT_GUARD_AUTORUN"), "1") ||
  any(grepl("^--file=.*server_mcp\\.R$", commandArgs(trailingOnly = FALSE)))
)) {
  start_rstudio_script_guard_mcp()
}
