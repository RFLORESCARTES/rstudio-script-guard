# ==============================================================================
# R/rstudio_bridge.R — Safe Editor Reader and Verified Block Inserter
# ==============================================================================

#' Safely Read Active RStudio Editor with Deterministic PII/Secret Redaction
#' @export
read_active_editor_safe <- function() {
  if (!requireNamespace("rstudioapi", quietly = TRUE) || !rstudioapi::isAvailable()) {
    return("RStudio API no disponible en esta sesion.")
  }
  ctx <- rstudioapi::getSourceEditorContext()
  txt <- sanitize_sensitive_text(ctx$contents)
  sel_raw <- if (length(ctx$selection) >= 1L) ctx$selection[[1L]]$text else ""
  sel <- sanitize_sensitive_text(sel_raw)
  cursor_line <- if (length(ctx$selection) >= 1L) ctx$selection[[1L]]$range$start[[1L]] else 1L
  sprintf(
    "Archivo activo: `%s` (Cursor en linea %d)\nSeleccion actual: `%s`\n```r\n%s\n```",
    basename(ctx$path), cursor_line, sel, txt
  )
}

#' Insert Verified R Code Block into Active RStudio Editor
#' @param codigo R code block
#' @param df_name Reference data.frame name in .GlobalEnv
#' @param allow_functions Allow function definitions if requested
#' @param ejecutar_en_consola Also send to RStudio console if TRUE
#' @export
insert_verified_r_block <- function(codigo, df_name = "", allow_functions = FALSE, ejecutar_en_consola = FALSE) {
  lint_res <- lint_r_antislop_puc(
    codigo = codigo,
    df_name = df_name,
    allow_functions = allow_functions
  )
  if (!startsWith(lint_res, "STATUS: PASS")) {
    return(lint_res)
  }

  if (!requireNamespace("rstudioapi", quietly = TRUE) || !rstudioapi::isAvailable()) {
    return(paste0(lint_res, "\n```r\n", paste(codigo, collapse = "\n"), "\n```"))
  }
  block_str <- paste(codigo, collapse = "\n")
  rstudioapi::insertText(text = paste0("\n", block_str, "\n"))
  if (isTRUE(ejecutar_en_consola)) {
    rstudioapi::sendToConsole(code = block_str, execute = TRUE, echo = TRUE)
    return(paste0(lint_res, "\nBloque insertado en el script activo y ejecutado en la consola de RStudio."))
  }
  paste0(lint_res, "\nBloque insertado en la posicion del cursor en RStudio. El usuario tiene el control para ejecutarlo con Cmd+Enter.")
}
