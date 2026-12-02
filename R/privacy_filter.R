# ==============================================================================
# R/privacy_filter.R — Deterministic Healthcare Privacy Sanitizer (Ley 21.719)
# ==============================================================================

#' Redact PII, RUT/RUN (Formatted & Mod-11), Emails, and Secrets from Text
#' @param txt Character vector to sanitize
#' @keywords internal
sanitize_sensitive_text <- function(txt) {
  if (is.null(txt) || !length(txt)) return("")
  out <- paste(txt, collapse = "\n")

  is_mod11_rut <- function(token) {
    clean <- gsub("[^0-9kK]", "", toupper(token))
    nc <- nchar(clean)
    if (nc < 8L || nc > 9L) return(FALSE)
    body <- substr(clean, 1L, nc - 1L)
    dv <- substr(clean, nc, nc)
    if (!grepl("^[1-9][0-9]+$", body)) return(FALSE)
    digits <- as.integer(rev(strsplit(body, "", fixed = TRUE)[[1L]]))
    mults <- rep(2:7, length.out = length(digits))
    rem <- 11L - (sum(digits * mults) %% 11L)
    expected <- if (rem == 11L) "0" else if (rem == 10L) "K" else as.character(rem)
    identical(dv, expected)
  }

  normalize_dashes <- function(s) {
    res <- enc2utf8(s)
    for (cp in c(0x2010L, 0x2011L, 0x2012L, 0x2013L, 0x2014L, 0x2212L)) {
      res <- gsub(intToUtf8(cp), "-", res, fixed = TRUE)
    }
    res
  }

  # 1. RUT con guion ASCII o variantes Unicode normalizadas
  out <- normalize_dashes(out)
  rut_dash_pat <- "(?<![0-9A-Za-z])[0-9]{1,2}\\.?[0-9]{3}\\.?[0-9]{3}-[0-9kK](?![0-9A-Za-z])"
  out <- gsub(rut_dash_pat, "[RUT_MASKED_LEY21719]", out, perl = TRUE)

  # 2. RUT sin puntos ni guion (8-9 caracteres) verificado con Modulo-11
  m <- gregexpr("\\b[1-9][0-9]{6,7}[0-9kK]\\b", out, perl = TRUE)
  hits <- regmatches(out, m)[[1L]]
  if (length(hits) > 0L) {
    valid_hits <- unique(hits[vapply(hits, is_mod11_rut, logical(1L))])
    for (vh in valid_hits) {
      pat_vh <- paste0("(?<![0-9A-Za-z.-])", vh, "(?![0-9A-Za-z.-])")
      out <- gsub(pat_vh, "[RUT_MASKED_LEY21719]", out, perl = TRUE)
    }
  }

  # 3. URIs de bases de datos con credenciales (antes del filtro de emails)
  uri_pat <- "(postgres|postgresql|mysql|mariadb|mongodb|mongodb\\+srv|redis|rediss|mssql)://[^\\s\"'`]+"
  out <- gsub(uri_pat, "[SECRET_URI_MASKED]", out, ignore.case = TRUE, perl = TRUE)

  # 4. Emails
  out <- gsub("[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}", "[EMAIL_MASKED]", out, perl = TRUE)

  # 5. API keys, tokens OAuth/PAT, AWS keys, Slack tokens y Bearer JWTs
  key_pat <- paste0(
    "(AIza[0-9A-Za-z_-]{35}",
    "|sk-[0-9A-Za-z_-]{20,}",
    "|(ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{30,}",
    "|github_pat_[0-9A-Za-z_]{20,}",
    "|AKIA[0-9A-Z]{16}",
    "|xox[baprs]-[0-9A-Za-z-]{10,})"
  )
  out <- gsub(key_pat, "[SECRET_KEY_MASKED]", out, perl = TRUE)
  out <- gsub("Bearer\\s+[A-Za-z0-9._~+/-]{16,}=*", "Bearer [SECRET_TOKEN_MASKED]", out, perl = TRUE)
  out
}

#' Inspect .GlobalEnv with Deterministic Privacy Filtering (Ley 21.719)
#' @param df_name Optional name of data.frame in .GlobalEnv
#' @export
inspect_env_safe_ley21719 <- function(df_name = "") {
  is_mod11_rut <- function(token) {
    clean <- gsub("[^0-9kK]", "", toupper(token))
    nc <- nchar(clean)
    if (nc < 8L || nc > 9L) return(FALSE)
    body <- substr(clean, 1L, nc - 1L)
    dv <- substr(clean, nc, nc)
    if (!grepl("^[1-9][0-9]+$", body)) return(FALSE)
    digits <- as.integer(rev(strsplit(body, "", fixed = TRUE)[[1L]]))
    mults <- rep(2:7, length.out = length(digits))
    rem <- 11L - (sum(digits * mults) %% 11L)
    expected <- if (rem == 11L) "0" else if (rem == 10L) "K" else as.character(rem)
    identical(dv, expected)
  }

  has_rut_values <- function(chr_vals) {
    if (!length(chr_vals)) return(FALSE)
    u <- unique(trimws(chr_vals[nzchar(trimws(chr_vals))]))
    if (!length(u)) return(FALSE)
    if (length(u) > 100000L) {
      idx <- unique(c(1:25000, seq.int(25001L, length(u), by = 4L), (length(u) - 24999L):length(u)))
      u <- u[idx]
    }
    u <- enc2utf8(u)
    for (cp in c(0x2010L, 0x2011L, 0x2012L, 0x2013L, 0x2014L, 0x2212L)) {
      u <- gsub(intToUtf8(cp), "-", u, fixed = TRUE)
    }
    dash_pat <- "(?<![0-9A-Za-z])[0-9]{1,2}\\.?[0-9]{3}\\.?[0-9]{3}-[0-9kK](?![0-9A-Za-z])"
    if (any(grepl(dash_pat, u, perl = TRUE))) return(TRUE)
    cand <- u[grepl("^[1-9][0-9]{6,7}[0-9kK]$", u, perl = TRUE)]
    if (length(cand) > 0L && any(vapply(utils::head(cand, 500L), is_mod11_rut, logical(1L)))) {
      return(TRUE)
    }
    FALSE
  }

  extra_pii_raw <- Sys.getenv("MCP_RSTUDIO_PII_COLUMNS", "")
  extra_pii <- character()
  if (nzchar(trimws(extra_pii_raw))) {
    extra_pii <- tolower(trimws(unlist(strsplit(extra_pii_raw, "[,;]"))))
    extra_pii <- extra_pii[nzchar(extra_pii)]
  }

  objs <- ls(envir = .GlobalEnv)
  if (!is.null(df_name) && nzchar(df_name) && exists(df_name, envir = .GlobalEnv)) {
    objs <- df_name
  }

  out <- character()
  for (nm in objs) {
    val <- tryCatch(get(nm, envir = .GlobalEnv), error = function(e) NULL)
    if (!is.data.frame(val)) next

    n_rows <- nrow(val)
    n_cols <- ncol(val)
    if (n_rows == 0L) {
      col_empty <- vapply(names(val), function(cn) {
        sprintf("  - %s (%s): 0 filas (data.frame vacio)", cn, class(val[[cn]])[1L])
      }, character(1L))
      out <- c(out, sprintf(
        "DataFrame `%s` (0 filas x %d cols):\n%s",
        nm, n_cols, paste(col_empty, collapse = "\n")
      ))
      next
    }

    k_anon <- n_rows >= 10L
    col_desc <- vapply(names(val), function(cn) {
      col <- val[[cn]]
      cl <- class(col)[1L]

      # 1. Columnas complejas (list-columns, sfc geometries, matrices)
      if ((is.list(col) && !is.data.frame(col)) || is.matrix(col) || inherits(col, "sfc")) {
        return(sprintf("  - %s (%s): [COLUMNA_COMPLEJA_O_LISTA, largo=%d]", cn, cl, length(col)))
      }

      is_pii_name <- grepl(
        "(^|_)(rut|run|dv|dni|nhc|mrn|ssn|nombre|nombres|apellido|apellidos|name|paciente|ficha|historia|telefono|celular|email|correo|direccion|domicilio|folio|id_pac|id_paciente|id_persona|id_benef|id_sujeto|fecha_nac|f_nac|fec_nac|dob|birth)($|_)",
        cn, ignore.case = TRUE
      ) || (tolower(cn) %in% extra_pii)

      # 2. Soporte explicito para bit64::integer64 (evita reinterpretacion IEEE-754 double)
      if (inherits(col, "integer64")) {
        chr64 <- as.character(col)
        na_mask <- is.na(col) | chr64 == "NA"
        n_na <- sum(na_mask)
        valid64 <- chr64[!na_mask]
        num64 <- suppressWarnings(as.numeric(valid64))
        num64 <- num64[is.finite(num64)]
        is_run64 <- length(num64) >= 5L &&
          mean(num64 >= 1e6 & num64 <= 3.5e7) > 0.8 &&
          (length(unique(valid64)) / length(valid64)) > 0.8
        if (is_pii_name || is_run64 || has_rut_values(valid64)) {
          return(sprintf(
            "  - %s (%s): [ID_O_PII_MASKED_LEY_21719, unicos=%d, NAs=%d]",
            cn, cl, length(unique(valid64)), n_na
          ))
        }
        if (k_anon && length(num64) >= 10L) {
          rng64 <- sprintf(
            "mean=%.2f, sd=%.2f, p25=%.2f, median=%.2f, p75=%.2f",
            mean(num64), stats::sd(num64),
            stats::quantile(num64, 0.25), stats::median(num64), stats::quantile(num64, 0.75)
          )
        } else {
          rng64 <- "[k-anonimato n<10: estadisticos suprimidos para impedir re-identificacion]"
        }
        return(sprintf("  - %s (%s): NAs=%d, %s", cn, cl, n_na, rng64))
      }

      n_na <- sum(is.na(col))
      non_na <- col[!is.na(col)]

      # 3. Fechas y timestamps (Date / POSIXt)
      if (inherits(col, c("Date", "POSIXt"))) {
        if (is_pii_name) {
          return(sprintf(
            "  - %s (%s): [ID_O_PII_MASKED_LEY_21719, unicos=%d, NAs=%d]",
            cn, cl, length(unique(non_na)), n_na
          ))
        }
        if (k_anon && length(non_na) >= 10L) {
          qs <- stats::quantile(as.numeric(non_na), probs = c(0.25, 0.5, 0.75), names = FALSE)
          fmt_q <- if (inherits(col, "Date")) {
            format(as.Date(qs, origin = "1970-01-01"), "%Y-%m")
          } else {
            format(as.POSIXct(qs, origin = "1970-01-01", tz = "UTC"), "%Y-%m")
          }
          return(sprintf(
            "  - %s (%s): NAs=%d, cuantil_mes=[p25=%s, median=%s, p75=%s]",
            cn, cl, n_na, fmt_q[1L], fmt_q[2L], fmt_q[3L]
          ))
        }
        return(sprintf(
          "  - %s (%s): NAs=%d, [k-anonimato n<10: fechas suprimidas para impedir re-identificacion]",
          cn, cl, n_na
        ))
      }

      # 4. Deteccion de RUT en texto/factor (escaneo completo sin punto ciego head(30))
      is_rut_str <- (is.character(col) || is.factor(col)) &&
        length(non_na) > 0L && has_rut_values(as.character(non_na))

      # 5. Deteccion de RUN numerico (aislando Inf/-Inf/NaN)
      finite_vals <- if (is.numeric(col)) non_na[is.finite(non_na)] else numeric()
      is_run_num <- is.numeric(col) && length(finite_vals) >= 5L &&
        all(finite_vals == floor(finite_vals)) &&
        mean(finite_vals >= 1e6 & finite_vals <= 3.5e7) > 0.8 &&
        (length(unique(finite_vals)) / length(finite_vals)) > 0.8

      if (is_pii_name || is_rut_str || is_run_num) {
        return(sprintf(
          "  - %s (%s): [ID_O_PII_MASKED_LEY_21719, unicos=%d, NAs=%d]",
          cn, cl, length(unique(non_na)), n_na
        ))
      }

      # 6. Numericos continuos o discretos seguros
      if (is.numeric(col)) {
        n_inf <- sum(is.infinite(non_na))
        inf_note <- if (n_inf > 0L) sprintf(", Inf=%d", n_inf) else ""
        if (k_anon && length(finite_vals) >= 10L) {
          rng <- sprintf(
            "mean=%.2f, sd=%.2f, p25=%.2f, median=%.2f, p75=%.2f%s",
            mean(finite_vals), stats::sd(finite_vals),
            stats::quantile(finite_vals, 0.25), stats::median(finite_vals), stats::quantile(finite_vals, 0.75),
            inf_note
          )
        } else {
          rng <- sprintf(
            "[k-anonimato n<10: estadisticos suprimidos para impedir re-identificacion]%s",
            inf_note
          )
        }
        return(sprintf("  - %s (%s): NAs=%d, %s", cn, cl, n_na, rng))
      }

      # 7. Categoricos (factor / character) con k-anonimato ESTRICTO por celda (n_celda >= 10)
      if (is.factor(col) || is.character(col)) {
        chr_non_na <- as.character(non_na)
        tab <- table(chr_non_na)
        n_lvl <- length(tab)
        if (!k_anon || length(chr_non_na) < 10L || n_lvl > 25L) {
          return(sprintf(
            "  - %s (%s): %d niveles unicos [VALORES_SUPRIMIDOS_N<10_O_ALTA_CARDINALIDAD], NAs=%d",
            cn, cl, n_lvl, n_na
          ))
        }
        safe_names <- names(tab)[tab >= 10L]
        n_suppressed <- sum(tab < 10L)
        if (length(safe_names) == 0L) {
          return(sprintf(
            "  - %s (%s): %d niveles unicos [k-anonimato n<10 por celda: todos suprimidos], NAs=%d",
            cn, cl, n_lvl, n_na
          ))
        }
        shown <- paste(utils::head(safe_names, 12L), collapse = ", ")
        shown <- sanitize_sensitive_text(shown)
        sup_suffix <- if (n_suppressed > 0L) sprintf(" (+%d niveles con n<10 suprimidos)", n_suppressed) else ""
        return(sprintf("  - %s (%s): niveles=[%s]%s, NAs=%d", cn, cl, shown, sup_suffix, n_na))
      }

      sprintf("  - %s (%s): NAs=%d", cn, cl, n_na)
    }, character(1L))

    out <- c(out, sprintf(
      "DataFrame `%s` (%d filas x %d cols):\n%s",
      nm, n_rows, n_cols, paste(col_desc, collapse = "\n")
    ))
  }

  if (!length(out)) return("No se encontraron data.frames en .GlobalEnv.")
  paste(out, collapse = "\n\n")
}
