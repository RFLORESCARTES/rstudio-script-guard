# ==============================================================================
# R/antislop_linter.R — AST Deterministic Anti-Slop Linter (PUC Biostatistics)
# ==============================================================================

#' Validate R Code Against the Classical Biostatistics PUC Anti-Slop Standard
#' @param codigo R code block to validate
#' @param df_name Optional name of data.frame in .GlobalEnv to verify column casing
#' @param allow_functions Logical, TRUE only if function creation was requested
#' @export
lint_r_antislop_puc <- function(codigo, df_name = "", allow_functions = FALSE) {
  if (is.null(codigo) || !is.character(codigo)) {
    return("STATUS: FAIL_SYNTAX\nError de sintaxis R: entrada vacia o invalida.")
  }
  codigo_str <- paste(codigo, collapse = "\n")
  lines <- unlist(strsplit(codigo_str, "\n", fixed = TRUE))
  issues <- character()

  if (length(lines) > 400L) {
    issues <- c(issues, sprintf(
      "- [Regla 1 PUC - Limite 400 Lineas]: Script tiene %d lineas (maximo 400). Divide en scripts secuenciales.",
      length(lines)
    ))
  }

  parsed <- tryCatch(parse(text = codigo_str, keep.source = TRUE), error = function(e) e)
  if (inherits(parsed, "error")) {
    return(sprintf("STATUS: FAIL_SYNTAX\nError de sintaxis R: %s", conditionMessage(parsed)))
  }

  pd <- utils::getParseData(parsed, includeText = TRUE)
  if (is.null(pd) || nrow(pd) == 0L) {
    if (length(issues) > 0L) {
      return(paste0("STATUS: REJECTED_BY_PUC_LINTER\n", paste(issues, collapse = "\n")))
    }
    return("STATUS: PASS_PUC_STYLE (Codigo lineal, limpio y sin AI slop)")
  }

  term_pd <- pd[pd$terminal, , drop = FALSE]

  # 1. Llamadas prohibidas en scripts analiticos
  call_syms <- unique(term_pd$text[term_pd$token == "SYMBOL_FUNCTION_CALL"])
  forbidden_calls <- intersect(call_syms, c("message", "kable", "gt", "reactable", "datatable", "tryCatch"))
  if (length(forbidden_calls) > 0L) {
    issues <- c(issues, sprintf(
      "- [Regla 7/11 PUC - Cero Logging/Reporte Slop]: Llamadas prohibidas: %s.",
      paste(forbidden_calls, collapse = ", ")
    ))
  }

  # 2. Definicion de function(...) o lambda \() via AST
  if (!isTRUE(allow_functions) && any(term_pd$token %in% c("FUNCTION", "'\\\\'"))) {
    issues <- c(issues, "- [Regla 1/11 PUC - Codigo Lineal]: Definicion de `function(...)` no permitida en flujo lineal.")
  }

  # 3. Prefijos paquete::funcion() o paquete:::funcion() via AST
  ns_pos <- which(term_pd$token %in% c("NS_GET", "NS_GET_INT"))
  if (length(ns_pos) > 0L) {
    ns_exprs <- vapply(ns_pos, function(p) {
      lhs <- if (p > 1L) term_pd$text[p - 1L] else ""
      rhs <- if (p < nrow(term_pd)) term_pd$text[p + 1L] else ""
      paste0(lhs, term_pd$text[p], rhs)
    }, character(1))
    issues <- c(issues, sprintf(
      "- [Regla 11 PUC - Sin `paquete::funcion()`]: Evita prefijos de namespace (%s). Carga library() arriba.",
      paste(unique(ns_exprs), collapse = ", ")
    ))
  }

  # 4. Superasignacion <<- y ->>
  if (any(term_pd$text %in% c("<<-", "->>") & term_pd$token %in% c("LEFT_ASSIGN", "RIGHT_ASSIGN"))) {
    issues <- c(issues, "- [Regla PUC - Sin Superasignacion]: Prohibido usar `<<-` o `->>` en scripts analiticos.")
  }

  # 5. Multiples sentencias en una linea con ';'
  if (any(term_pd$token == "';'")) {
    issues <- c(issues, "- [Regla 1 PUC - Flujo Lineal]: Evita encadenar sentencias con `;` en la misma linea.")
  }

  # 6. Nombres de objetos asignados (<= 16 chars y sin temp/tmp/aux)
  assign_rows <- pd[
    pd$token %in% c("LEFT_ASSIGN", "EQ_ASSIGN", "RIGHT_ASSIGN") & !(pd$text %in% c("<<-", "->>")),
    ,
    drop = FALSE
  ]
  if (nrow(assign_rows) > 0L) {
    assigned_syms <- character()
    for (i in seq_len(nrow(assign_rows))) {
      op <- assign_rows[i, ]
      siblings <- pd[pd$parent == op$parent, , drop = FALSE]
      siblings <- siblings[order(siblings$line1, siblings$col1), , drop = FALSE]
      if (nrow(siblings) < 2L) next
      target_node <- if (op$token == "RIGHT_ASSIGN") siblings[nrow(siblings), ] else siblings[1L, ]
      if (isTRUE(target_node$terminal) && target_node$token == "SYMBOL") {
        assigned_syms <- c(assigned_syms, target_node$text)
      } else {
        t_kids <- pd[pd$parent == target_node$id, , drop = FALSE]
        if (nrow(t_kids) == 1L && isTRUE(t_kids$terminal[1L]) && t_kids$token[1L] == "SYMBOL") {
          assigned_syms <- c(assigned_syms, t_kids$text[1L])
        }
      }
    }
    long_names <- unique(assigned_syms[nchar(assigned_syms) > 16L])
    if (length(long_names) > 0L) {
      issues <- c(issues, sprintf(
        "- [Regla 3 PUC - Nomenclatura Corta]: Nombres largos > 16 caracteres (%s).",
        paste(long_names, collapse = ", ")
      ))
    }
    generic_names <- unique(assigned_syms[tolower(assigned_syms) %in% c("temp", "tmp", "aux")])
    if (length(generic_names) > 0L) {
      issues <- c(issues, sprintf(
        "- [Regla 3 PUC - Sin Nombres Genericos]: Evita nombres descartables (%s); usa nombres descriptivos cortos.",
        paste(generic_names, collapse = ", ")
      ))
    }
  }

  # 7. Comentarios via AST (<= 65 chars y sin parrafos de >= 3 lineas)
  comm_rows <- term_pd[term_pd$token == "COMMENT", , drop = FALSE]
  if (nrow(comm_rows) > 0L) {
    trimmed_comm <- trimws(comm_rows$text)
    is_banner <- grepl("^#{5,}$", trimmed_comm)
    non_banner <- comm_rows[!is_banner, , drop = FALSE]
    if (nrow(non_banner) > 0L) {
      nb_txt <- trimws(non_banner$text)
      long_comm <- nb_txt[nchar(nb_txt) > 65L]
      if (length(long_comm) > 0L) {
        issues <- c(issues, sprintf(
          "- [Regla 6 PUC - Comentarios Cortos]: Comentarios de mas de 65 caracteres (%d lineas).",
          length(long_comm)
        ))
      }
      non_comm_terms <- term_pd[term_pd$token != "COMMENT", , drop = FALSE]
      busy_lines <- integer()
      if (nrow(non_comm_terms) > 0L) {
        for (j in seq_len(nrow(non_comm_terms))) {
          busy_lines <- c(busy_lines, seq.int(non_comm_terms$line1[j], non_comm_terms$line2[j]))
        }
        busy_lines <- unique(busy_lines)
      }
      pure_comm_lines <- setdiff(unique(non_banner$line1), busy_lines)
      is_pure_comm <- seq_along(lines) %in% pure_comm_lines
      rle_comm <- rle(is_pure_comm)
      if (any(rle_comm$values & rle_comm$lengths >= 3L)) {
        issues <- c(issues, "- [Regla 6 PUC - Sin Parrafos]: 3 o mas lineas consecutivas de comentarios explicativos.")
      }
    }
  }

  # 8. Simbolos prohibidos configurables por entorno (MCP_RSTUDIO_FORBIDDEN_SYMBOLS)
  sym_tokens <- unique(term_pd$text[term_pd$token == "SYMBOL"])
  raw_forbidden <- Sys.getenv("MCP_RSTUDIO_FORBIDDEN_SYMBOLS", "")
  if (nzchar(trimws(raw_forbidden))) {
    custom_forbidden <- trimws(unlist(strsplit(raw_forbidden, "[,;]")))
    custom_forbidden <- custom_forbidden[nzchar(custom_forbidden)]
    hit_forbidden <- intersect(sym_tokens, custom_forbidden)
    if (length(hit_forbidden) > 0L) {
      issues <- c(issues, sprintf(
        "- [Politica Local de Simbolos]: Simbolos bloqueados por configuracion (%s).",
        paste(hit_forbidden, collapse = ", ")
      ))
    }
  }

  # 9. Case exacto de columnas contra data.frame de referencia en .GlobalEnv
  if (!is.null(df_name) && nzchar(df_name) && exists(df_name, envir = .GlobalEnv)) {
    df_obj <- tryCatch(get(df_name, envir = .GlobalEnv), error = function(e) NULL)
    if (is.data.frame(df_obj)) {
      real_cols <- names(df_obj)
      for (sym in sym_tokens) {
        if (!(sym %in% real_cols)) {
          idx_ci <- which(tolower(real_cols) == tolower(sym))
          if (length(idx_ci) == 1L && real_cols[idx_ci] != sym) {
            issues <- c(issues, sprintf(
              "- [Regla 3 PUC - Respetar Case Original]: Usaste `%s` pero en `%s` la columna original es `%s`.",
              sym, df_name, real_cols[idx_ci]
            ))
          }
        }
      }
    }
  }

  if (length(issues) > 0L) {
    return(paste0(
      "STATUS: REJECTED_BY_PUC_LINTER\n",
      "Corrige las siguientes violaciones antes de mostrar o insertar el codigo:\n",
      paste(issues, collapse = "\n")
    ))
  }

  "STATUS: PASS_PUC_STYLE (Codigo lineal, limpio y sin AI slop)"
}
