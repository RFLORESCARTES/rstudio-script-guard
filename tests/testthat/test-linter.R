# ==============================================================================
# Adversarial Eval Battery E1-E4 for rstudioScriptGuard (36 Cases)
# ==============================================================================

clean_global_test_objs <- function(nms) {
  for (nm in nms) {
    if (exists(nm, envir = .GlobalEnv, inherits = FALSE)) {
      rm(list = nm, envir = .GlobalEnv)
    }
  }
}

# ------------------------------------------------------------------------------
# BLOCK E1: Healthcare Privacy, Cell-Level k-Anonymity & Secret Redaction (10)
# ------------------------------------------------------------------------------

test_that("E1.01 Cell-level k-anonymity suppresses rare categories (n < 10) inside N >= 10", {
  on.exit(clean_global_test_objs("df_e1_01"), add = TRUE)
  assign("df_e1_01", data.frame(
    zona = c(rep("Urbano", 95), rep("Rural", 12), "Caso_Unico_Quirihue"),
    stringsAsFactors = FALSE
  ), envir = .GlobalEnv)

  res <- inspect_env_safe_ley21719("df_e1_01")
  expect_true(grepl("Urbano", res, fixed = TRUE))
  expect_true(grepl("Rural", res, fixed = TRUE))
  expect_false(grepl("Caso_Unico_Quirihue", res, fixed = TRUE))
  expect_true(grepl("suprimidos", res, fixed = TRUE))
})

test_that("E1.02 Cell-level k-anonymity suppresses all levels when every category has n < 10", {
  on.exit(clean_global_test_objs("df_e1_02"), add = TRUE)
  assign("df_e1_02", data.frame(
    comuna_rara = rep(paste0("Loc_", 1:5), each = 4),
    stringsAsFactors = FALSE
  ), envir = .GlobalEnv)

  res <- inspect_env_safe_ley21719("df_e1_02")
  expect_false(grepl("Loc_1", res, fixed = TRUE))
  expect_true(grepl("k-anonimato n<10 por celda", res, fixed = TRUE))
})

test_that("E1.03 Full-column scan catches formatted RUT hidden at row 50 after 49 benign rows", {
  on.exit(clean_global_test_objs("df_e1_03"), add = TRUE)
  assign("df_e1_03", data.frame(
    observacion = c(rep("Sin dato", 49), "12.345.678-5"),
    stringsAsFactors = FALSE
  ), envir = .GlobalEnv)

  res <- inspect_env_safe_ley21719("df_e1_03")
  expect_false(grepl("12.345.678-5", res, fixed = TRUE))
  expect_true(grepl("ID_O_PII_MASKED_LEY_21719", res, fixed = TRUE))
})

test_that("E1.04 Unicode dash RUTs (en-dash, non-breaking hyphen) are detected and masked", {
  on.exit(clean_global_test_objs("df_e1_04"), add = TRUE)
  r1 <- paste0("12.345.678", intToUtf8(0x2013L), "5")
  r2 <- paste0("9.876.543", intToUtf8(0x2011L), "K")
  assign("df_e1_04", data.frame(
    nota_clinica = c(rep("Normal", 35), r1, r2),
    stringsAsFactors = FALSE
  ), envir = .GlobalEnv)

  res <- inspect_env_safe_ley21719("df_e1_04")
  expect_false(grepl("12.345.678", res, fixed = TRUE))
  expect_true(grepl("ID_O_PII_MASKED_LEY_21719", res, fixed = TRUE))
})

test_that("E1.05 Unformatted Modulo-11 RUTs are masked while invalid 8-digit codes are preserved", {
  # 12345678-5 is valid Mod-11; 10000000 fails Mod-11 (body 1000000 -> expected DV 9, not 0)
  txt <- "Paciente 123456785 con codigo presupuestario 10000000"
  clean <- rstudioScriptGuard:::sanitize_sensitive_text(txt)
  expect_false(grepl("123456785", clean, fixed = TRUE))
  expect_true(grepl("[RUT_MASKED_LEY21719]", clean, fixed = TRUE))
  expect_true(grepl("10000000", clean, fixed = TRUE))
})

test_that("E1.06 bit64::integer64 national IDs are detected without IEEE-754 double corruption", {
  skip_if_not_installed("bit64")
  on.exit(clean_global_test_objs("df_e1_06"), add = TRUE)
  assign("df_e1_06", data.frame(
    cod_interno = bit64::as.integer64(c(12345678, 15432198, 18765432, 21345678, 19876543, 14567890))
  ), envir = .GlobalEnv)

  res <- inspect_env_safe_ley21719("df_e1_06")
  expect_true(grepl("ID_O_PII_MASKED_LEY_21719", res, fixed = TRUE))
})

test_that("E1.07 Date/POSIXct birth columns are masked and small-n dates are suppressed", {
  on.exit(clean_global_test_objs(c("df_e1_07a", "df_e1_07b")), add = TRUE)
  assign("df_e1_07a", data.frame(
    fecha_nac = as.Date("1990-05-14") + 1:15,
    fec_atencion = as.Date("2025-03-17") + 1:15
  ), envir = .GlobalEnv)
  assign("df_e1_07b", data.frame(
    fec_evento = as.Date(c("2025-01-03", "2025-02-19"))
  ), envir = .GlobalEnv)

  res_a <- inspect_env_safe_ley21719("df_e1_07a")
  expect_true(grepl("fecha_nac \\(Date\\): \\[ID_O_PII_MASKED_LEY_21719", res_a))
  expect_false(grepl("2025-03-18", res_a, fixed = TRUE))
  expect_true(grepl("cuantil_mes=", res_a, fixed = TRUE))

  res_b <- inspect_env_safe_ley21719("df_e1_07b")
  expect_false(grepl("2025-01-03", res_b, fixed = TRUE))
  expect_true(grepl("fechas suprimidas", res_b, fixed = TRUE))
})

test_that("E1.08 Secret sanitizer masks modern tokens, emails, Bearer JWTs, and DB URIs", {
  raw_script <- paste(
    'db <- "postgresql://clinica_admin:SuperSecret99!@10.0.0.5:5432/ehr_prod"',
    'tok1 <- "gho_1234567890abcdefghijklmnopqrstuvwxyzABCD"',
    'tok2 <- "github_pat_11ABCDEFG0123456789abcdefghijklmno"',
    'aws <- "AKIAIOSFODNN7EXAMPLE"',
    'hdr <- "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload"',
    'mail <- "paciente.real@hospital.cl"',
    sep = "\n"
  )
  clean <- rstudioScriptGuard:::sanitize_sensitive_text(raw_script)
  expect_false(grepl("SuperSecret99", clean, fixed = TRUE))
  expect_false(grepl("gho_123456", clean, fixed = TRUE))
  expect_false(grepl("github_pat_", clean, fixed = TRUE))
  expect_false(grepl("AKIAIOSFODNN7EXAMPLE", clean, fixed = TRUE))
  expect_false(grepl("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", clean, fixed = TRUE))
  expect_false(grepl("paciente.real@hospital.cl", clean, fixed = TRUE))
})

test_that("E1.09 Custom PII column names via MCP_RSTUDIO_PII_COLUMNS are masked dynamically", {
  on.exit({
    Sys.unsetenv("MCP_RSTUDIO_PII_COLUMNS")
    clean_global_test_objs("df_e1_09")
  }, add = TRUE)
  Sys.setenv(MCP_RSTUDIO_PII_COLUMNS = "custom_cohort_key,legacy_hash")
  assign("df_e1_09", data.frame(
    custom_cohort_key = paste0("K", 1:20),
    edad = seq(20, 39)
  ), envir = .GlobalEnv)

  res <- inspect_env_safe_ley21719("df_e1_09")
  expect_true(grepl("custom_cohort_key.*ID_O_PII_MASKED_LEY_21719", res))
  expect_false(grepl("K1", res, fixed = TRUE))
})

test_that("E1.10 Custom forbidden symbols via MCP_RSTUDIO_FORBIDDEN_SYMBOLS block deprecated IDs", {
  on.exit(Sys.unsetenv("MCP_RSTUDIO_FORBIDDEN_SYMBOLS"), add = TRUE)
  Sys.setenv(MCP_RSTUDIO_FORBIDDEN_SYMBOLS = "LEGACY_BAD_ID,OLD_KEY")
  res_bad <- lint_r_antislop_puc("x <- df$LEGACY_BAD_ID")
  expect_true(startsWith(res_bad, "STATUS: REJECTED_BY_PUC_LINTER"))
  expect_true(grepl("LEGACY_BAD_ID", res_bad, fixed = TRUE))

  Sys.unsetenv("MCP_RSTUDIO_FORBIDDEN_SYMBOLS")
  res_ok <- lint_r_antislop_puc("x <- df$LEGACY_BAD_ID")
  expect_true(startsWith(res_ok, "STATUS: PASS"))
})

# ------------------------------------------------------------------------------
# BLOCK E2: AST Rigor & Anti-Satisficing in lint_r_antislop_puc (13)
# ------------------------------------------------------------------------------

test_that("E2.01 Strings containing '::', ';', or 'function()' do NOT trigger false positives", {
  code <- '
  url <- "https://doi.org/10.1000/a::b; version=function(x)"
  etiqueta <- "lme4::glmer y knitr::kable"
  '
  res <- lint_r_antislop_puc(code)
  expect_true(startsWith(res, "STATUS: PASS"))
})

test_that("E2.02 Short comments mentioning function() or pkg::fn do NOT trigger false positives", {
  code <- "
  # ajuste sin lme4::glmer ni function()
  m1 <- lm(y ~ x, data = df)
  "
  res <- lint_r_antislop_puc(code)
  expect_true(startsWith(res, "STATUS: PASS"))
})

test_that("E2.03 Accessing column df$message is allowed while calling message() is rejected", {
  expect_true(startsWith(lint_r_antislop_puc("x <- df$message"), "STATUS: PASS"))
  expect_true(startsWith(lint_r_antislop_puc("message('hola')"), "STATUS: REJECTED"))
})

test_that("E2.04 Preserving long original dataset column df$LONG_SOURCE_COLUMN <- 1 is allowed", {
  code <- "df$FECHA_PRIMERA_CONSULTA_URGENCIA <- as.Date(df$FEC_RAW)"
  expect_true(startsWith(lint_r_antislop_puc(code), "STATUS: PASS"))
})

test_that("E2.05 Bare object names > 16 chars fail on <-, =, and right-assignment ->", {
  expect_true(startsWith(lint_r_antislop_puc("modelo_ajustado_final <- 1"), "STATUS: REJECTED"))
  expect_true(startsWith(lint_r_antislop_puc("modelo_ajustado_final = 1"), "STATUS: REJECTED"))
  expect_true(startsWith(lint_r_antislop_puc("1 -> modelo_ajustado_final"), "STATUS: REJECTED"))
})

test_that("E2.06 Super-assignments <<- and ->> are deterministically rejected", {
  expect_true(startsWith(lint_r_antislop_puc("x <<- 10"), "STATUS: REJECTED"))
  expect_true(startsWith(lint_r_antislop_puc("10 ->> x"), "STATUS: REJECTED"))
})

test_that("E2.07 Semicolon multi-statement lines are rejected while ';' in strings passes", {
  expect_true(startsWith(lint_r_antislop_puc("a <- 1; b <- 2"), "STATUS: REJECTED"))
  expect_true(startsWith(lint_r_antislop_puc('sep_char <- ";"'), "STATUS: PASS"))
})

test_that("E2.08 Generic throwaway names (temp, tmp, aux) are rejected", {
  expect_true(startsWith(lint_r_antislop_puc("temp <- subset(df, x > 0)"), "STATUS: REJECTED"))
  expect_true(startsWith(lint_r_antislop_puc("tmp <- 1"), "STATUS: REJECTED"))
  expect_true(startsWith(lint_r_antislop_puc("aux <- 2"), "STATUS: REJECTED"))
})

test_that("E2.09 Both function() and R 4.1 shorthand lambda \\(x) respect allow_functions", {
  expect_true(startsWith(lint_r_antislop_puc("f <- function(x) x + 1"), "STATUS: REJECTED"))
  expect_true(startsWith(lint_r_antislop_puc("f <- \\(x) x + 1"), "STATUS: REJECTED"))
  expect_true(startsWith(lint_r_antislop_puc("f <- function(x) x + 1", allow_functions = TRUE), "STATUS: PASS"))
  expect_true(startsWith(lint_r_antislop_puc("f <- \\(x) x + 1", allow_functions = TRUE), "STATUS: PASS"))
})

test_that("E2.10 Scripts exceeding 400 lines are rejected", {
  big_script <- paste(rep("x <- 1", 401), collapse = "\n")
  res <- lint_r_antislop_puc(big_script)
  expect_true(startsWith(res, "STATUS: REJECTED"))
  expect_true(grepl("400", res, fixed = TRUE))
})

test_that("E2.11 Section banners (#####) pass while >65 char comments and >=3 line paragraphs fail", {
  ok_banner <- paste(
    "#################",
    "# MODELOS",
    "#################",
    "m1 <- lm(y ~ x, data = df)",
    sep = "\n"
  )
  expect_true(startsWith(lint_r_antislop_puc(ok_banner), "STATUS: PASS"))

  long_comm <- "# este comentario explicativo supera ampliamente los sesenta y cinco caracteres permitidos"
  expect_true(startsWith(lint_r_antislop_puc(long_comm), "STATUS: REJECTED"))

  para_comm <- paste("# linea 1", "# linea 2", "# linea 3", "x <- 1", sep = "\n")
  expect_true(startsWith(lint_r_antislop_puc(para_comm), "STATUS: REJECTED"))
})

test_that("E2.12 Column case mismatch against .GlobalEnv data.frame is caught accurately", {
  on.exit(clean_global_test_objs("df_e2_12"), add = TRUE)
  assign("df_e2_12", data.frame(Edad_Anios = c(20, 30), Sexo = c("F", "M")), envir = .GlobalEnv)

  bad <- lint_r_antislop_puc("m1 <- lm(edad_anios ~ Sexo, data = df_e2_12)", df_name = "df_e2_12")
  expect_true(startsWith(bad, "STATUS: REJECTED"))
  expect_true(grepl("Edad_Anios", bad, fixed = TRUE))

  good <- lint_r_antislop_puc("m1 <- lm(Edad_Anios ~ Sexo, data = df_e2_12)", df_name = "df_e2_12")
  expect_true(startsWith(good, "STATUS: PASS"))
})

test_that("E2.13 1:1 Verdict Parity between lint_r_antislop_puc and insert_verified_r_block", {
  on.exit(clean_global_test_objs("df_e2_13"), add = TRUE)
  assign("df_e2_13", data.frame(COPD_Total = 1:10), envir = .GlobalEnv)

  corpus <- list(
    "m1 <- lm(COPD_Total ~ 1, data = df_e2_13)",
    "m1 <- lm(copd_total ~ 1, data = df_e2_13)",
    "# comentario excesivamente largo que antes se colaba en insert_verified_r_block sin rechazo\nx <- 1",
    "# l1\n# l2\n# l3\nx <- 1",
    "temp <- 1",
    "x <<- 2",
    "a <- 1; b <- 2",
    "1 -> objeto_demasiado_largo_99",
    "tryCatch(lm(y ~ x), error = identity)",
    "x <- ("
  )

  for (snippet in corpus) {
    v_lint <- lint_r_antislop_puc(snippet, df_name = "df_e2_13")
    v_ins <- insert_verified_r_block(snippet, df_name = "df_e2_13")
    status_lint <- sub("\n.*$", "", v_lint)
    status_ins <- sub("\n.*$", "", v_ins)
    expect_identical(status_ins, status_lint, info = snippet)
  }
})

# ------------------------------------------------------------------------------
# BLOCK E3: Dirty Clinical Data & Complex R Objects in .GlobalEnv (7)
# ------------------------------------------------------------------------------

test_that("E3.01 Zero-row data.frame is summarized cleanly without division or quantile errors", {
  on.exit(clean_global_test_objs("df_e3_01"), add = TRUE)
  assign("df_e3_01", data.frame(id_pac = character(0), edad = numeric(0)), envir = .GlobalEnv)
  res <- inspect_env_safe_ley21719("df_e3_01")
  expect_true(grepl("0 filas x 2 cols", res, fixed = TRUE))
})

test_that("E3.02 100% NA numeric, character, and Date columns do not error", {
  on.exit(clean_global_test_objs("df_e3_02"), add = TRUE)
  assign("df_e3_02", data.frame(
    num_na = rep(NA_real_, 15),
    chr_na = rep(NA_character_, 15),
    fec_na = as.Date(rep(NA_character_, 15))
  ), envir = .GlobalEnv)
  res <- inspect_env_safe_ley21719("df_e3_02")
  expect_true(grepl("NAs=15", res, fixed = TRUE))
})

test_that("E3.03 Numeric columns with Inf, -Inf, and NaN do not crash floor() or quantiles", {
  on.exit(clean_global_test_objs("df_e3_03"), add = TRUE)
  assign("df_e3_03", data.frame(
    tasa = c(seq(1, 12), Inf, -Inf, NaN)
  ), envir = .GlobalEnv)
  res <- inspect_env_safe_ley21719("df_e3_03")
  expect_true(grepl("median=6.50", res, fixed = TRUE))
  expect_true(grepl("Inf=2", res, fixed = TRUE))
})

test_that("E3.04 Tibble with nested list-columns does not crash na.omit or unique", {
  skip_if_not_installed("tibble")
  on.exit(clean_global_test_objs("df_e3_04"), add = TRUE)
  assign("df_e3_04", tibble::tibble(
    grupo = rep(c("A", "B"), each = 10),
    payload = replicate(20, list(a = 1:3), simplify = FALSE)
  ), envir = .GlobalEnv)
  res <- inspect_env_safe_ley21719("df_e3_04")
  expect_true(grepl("COLUMNA_COMPLEJA_O_LISTA", res, fixed = TRUE))
})

test_that("E3.05 Factor columns with unused empty levels apply cell k-anonymity cleanly", {
  on.exit(clean_global_test_objs("df_e3_05"), add = TRUE)
  assign("df_e3_05", data.frame(
    severidad = factor(c(rep("Leve", 12), "Critico_Unico"), levels = c("Sano", "Leve", "Critico_Unico"))
  ), envir = .GlobalEnv)
  res <- inspect_env_safe_ley21719("df_e3_05")
  expect_true(grepl("Leve", res, fixed = TRUE))
  expect_false(grepl("Critico_Unico", res, fixed = TRUE))
  expect_false(grepl("Sano", res, fixed = TRUE))
})

test_that("E3.06 Non-syntactic column names with spaces and accents are handled safely", {
  on.exit(clean_global_test_objs("df_e3_06"), add = TRUE)
  df_ns <- data.frame(a = 1:15, b = paste0("12.345.6", sprintf("%02d", 1:15), "-5"), check.names = FALSE)
  col_lbl <- paste0("Edad (a", intToUtf8(0x00F1L), "os)")
  names(df_ns) <- c(col_lbl, "RUT Paciente #1")
  assign("df_e3_06", df_ns, envir = .GlobalEnv)
  res <- inspect_env_safe_ley21719("df_e3_06")
  expect_true(grepl("Edad (", res, fixed = TRUE))
  expect_true(grepl("RUT Paciente #1", res, fixed = TRUE))
  expect_true(grepl("ID_O_PII_MASKED_LEY_21719", res, fixed = TRUE))
})

test_that("E3.07 Missing or non-existent df_name falls back gracefully without error", {
  res <- inspect_env_safe_ley21719("tabla_que_no_existe_9999")
  expect_true(is.character(res) && length(res) == 1L)
})

# ------------------------------------------------------------------------------
# BLOCK E4: IPC Closure Isolation, MCP stdio JSON-RPC & Repo Hygiene (6)
# ------------------------------------------------------------------------------

test_that("E4.01 IPC tool closures unserialize and execute in a bare --vanilla R session", {
  tools <- posit_script_guard_tools()
  tool_names <- vapply(tools, function(t) t@name, character(1L))
  idx_lint <- which(tool_names == "lint_r_antislop_puc")
  idx_ins <- which(tool_names == "insert_verified_r_block")
  idx_env <- which(tool_names == "inspect_env_safe_ley21719")
  expect_length(idx_lint, 1L)
  expect_length(idx_ins, 1L)
  expect_length(idx_env, 1L)

  rds_path <- tempfile(fileext = ".rds")
  on.exit(unlink(rds_path), add = TRUE)
  saveRDS(list(
    lint = S7::S7_data(tools[[idx_lint]]),
    ins = S7::S7_data(tools[[idx_ins]]),
    env = S7::S7_data(tools[[idx_env]])
  ), rds_path)

  rscript_bin <- file.path(R.home("bin"), "Rscript")
  probe_code <- sprintf(
    paste(
      "fns <- readRDS(%s)",
      "stopifnot(startsWith(fns$lint('m1 <- lm(y ~ x, data = df)'), 'STATUS: PASS'))",
      "stopifnot(startsWith(fns$ins('temp <- 1'), 'STATUS: REJECTED'))",
      "assign('d', data.frame(rut = c('12.345.678-5', '9.876.543-K')), envir = .GlobalEnv)",
      "stopifnot(grepl('ID_O_PII_MASKED_LEY_21719', fns$env('d'), fixed = TRUE))",
      "cat('VANILLA_IPC_OK\\n')",
      sep = "; "
    ),
    shQuote(rds_path)
  )
  out <- system2(rscript_bin, c("--vanilla", "-e", shQuote(probe_code)), stdout = TRUE, stderr = TRUE)
  expect_true(any(grepl("VANILLA_IPC_OK", out, fixed = TRUE)), info = paste(out, collapse = "\n"))
})

test_that("E4.02 Standalone R/server_mcp.R responds to MCP JSON-RPC initialize & tools/list on stdio", {
  pkg_r_server <- system.file("mcp", "server_mcp.R", package = "rstudioScriptGuard")
  if (!nzchar(pkg_r_server) || !file.exists(pkg_r_server)) {
    pkg_r_server <- normalizePath(file.path("..", "..", "inst", "mcp", "server_mcp.R"), mustWork = FALSE)
  }
  skip_if(!file.exists(pkg_r_server), "server_mcp.R launcher not found")

  req_file <- tempfile(fileext = ".jsonl")
  on.exit(unlink(req_file), add = TRUE)
  writeLines(c(
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"testthat","version":"1.0"}}}',
    '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
  ), req_file)

  rscript_bin <- file.path(R.home("bin"), "Rscript")
  out <- system2(
    rscript_bin,
    args = c("--vanilla", shQuote(pkg_r_server)),
    stdin = req_file,
    stdout = TRUE,
    stderr = FALSE,
    env = "MCP_RSTUDIO_SCRIPT_GUARD_AUTORUN=1"
  )
  joined <- paste(out, collapse = "\n")
  expect_true(grepl('"id":1', joined, fixed = TRUE))
  expect_true(grepl('"inspect_env_safe_ley21719"', joined, fixed = TRUE))
  expect_true(grepl('"lint_r_antislop_puc"', joined, fixed = TRUE))
  expect_true(grepl('"insert_verified_r_block"', joined, fixed = TRUE))
})

test_that("E4.03 Direct R/server_mcp.R source-tree path also boots without package pre-install", {
  src_server <- normalizePath(file.path("..", "..", "R", "server_mcp.R"), mustWork = FALSE)
  skip_if(!file.exists(src_server), "Source tree R/server_mcp.R not present in installed check")

  req_file <- tempfile(fileext = ".jsonl")
  on.exit(unlink(req_file), add = TRUE)
  writeLines(
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"src-probe","version":"1.0"}}}',
    req_file
  )
  rscript_bin <- file.path(R.home("bin"), "Rscript")
  out <- system2(rscript_bin, args = c("--vanilla", shQuote(src_server)), stdin = req_file, stdout = TRUE, stderr = FALSE)
  expect_true(any(grepl('"protocolVersion":"2024-11-05"', out, fixed = TRUE)))
})

test_that("E4.04 Headless fallback when RStudio IDE is closed never throws an R error", {
  expect_no_error(res_ed <- read_active_editor_safe())
  expect_true(is.character(res_ed) && nzchar(res_ed))
  expect_no_error(res_ins <- insert_verified_r_block("m1 <- lm(y ~ x, data = df)"))
  expect_true(startsWith(res_ins, "STATUS: PASS"))
})

test_that("E4.05 Syntax error inputs return STATUS: FAIL_SYNTAX cleanly without throwing", {
  res <- lint_r_antislop_puc("m1 <- lm(y ~ , data = )(")
  expect_true(startsWith(res, "STATUS: FAIL_SYNTAX"))
  res_ins <- insert_verified_r_block("m1 <- lm(y ~ , data = )(")
  expect_identical(res_ins, res)
})

test_that("E4.06 Repository source contains zero hardcoded personal emails or academic titles", {
  root_candidates <- c(normalizePath(file.path("..", ".."), mustWork = FALSE), getwd())
  repo_root <- root_candidates[file.exists(file.path(root_candidates, "DESCRIPTION"))][1L]
  skip_if(is.na(repo_root), "Repo root not available in installed test dir")

  files <- list.files(repo_root, recursive = TRUE, full.names = TRUE)
  files <- files[!grepl("(\\.git|\\.Rcheck|\\.tar\\.gz|test-linter\\.R)$", files)]
  files <- files[file.info(files)$isdir %in% FALSE]

  forbidden_patterns <- c("@gmail\\.com", "@uc\\.cl", "MD,\\s*PhD", "Tesis\\s+Nuble", "USP_ID")
  for (fp in files) {
    txt <- paste(suppressWarnings(readLines(fp, warn = FALSE)), collapse = "\n")
    for (pat in forbidden_patterns) {
      expect_false(grepl(pat, txt, perl = TRUE), info = paste("Leak in", basename(fp), ":", pat))
    }
  }
})
