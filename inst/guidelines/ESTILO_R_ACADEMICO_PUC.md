# ESTILO R ACADÉMICO (PUC / BIOESTADÍSTICA CLÁSICA)

> Canonical specification enforced deterministically via R's AST (`getParseData`) in `lint_r_antislop_puc()`.

## 1. PRINCIPIO CENTRAL
El código analítico o constructor debe ser:
- Lineal de principio a fin (`<= 400` líneas por script; dividir en scripts secuenciales si excede)
- Legible y defendible línea por línea en revisión bioestadística
- Libre de abstracciones innecesarias y de *AI slop*

## 2. ESTRUCTURA DEL SCRIPT
```r
#################
# TÍTULO
#################
```
Orden recomendado:
1. Librerías
2. Chequeos iniciales
3. Preparación de datos
4. Construcción de bases analíticas
5. Descriptivos
6. Modelos
7. Extracción de resultados

## 3. NOMENCLATURA
- **Objetos asignados (`<= 16` caracteres):** nombres cortos y descriptivos (`datos`, `df`, `base`, `base_ceo`, `cohorte_2a`, `m1`, `m2`, `beta`, `IC`, `tabla`).
- **Prohibidos nombres descartables:** `temp`, `tmp`, `aux`.
- **Variables del dataset:** conservar estrictamente nombres y mayúsculas/minúsculas originales de la fuente.

## 4. PROHIBICIONES DETERMINISTAS
- Cero `function(...)` o lambdas `\()` en scripts analíticos lineales (salvo solicitud explícita).
- Cero superasignación (`<<-`, `->>`).
- Cero sentencias encadenadas con `;` en una misma línea.
- Cero prefijos de namespace innecesarios (`paquete::funcion()`, `paquete:::funcion()`).
- Cero `message()`, `tryCatch()` o tablas cosméticas (`kable`, `gt`, `reactable`, `datatable`) en scripts analíticos.
- Cero comentarios de más de `65` caracteres y cero párrafos explicativos (`>= 3` líneas seguidas de comentarios).
