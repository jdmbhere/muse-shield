# Shield: defensa local fail-closed en profundidad

Paquete Python 3.12 solo-stdlib, determinista y sin acceso a red. Evalúa identidad criptográfica, flujo de información, egress y auditoría de integridad en un único veredicto fail-closed (`ALLOW < QUARANTINE < DENY`) con recibo de auditoría portable.

## Modelo de amenaza

Contexto: incidente de fusión de cuentas de Meta Muse Israel (diciembre 2026, Calcalist/Ynet). Escenarios cubiertos:

- Identidad secuestrada o fusionada: cambio de `owner_id`, cuentas vinculadas ajenas, hashes de correo no autorizados, canario alterado, scripts Unicode inesperados (homoglyphs/fuga de script).
- Inyección de prompts y órdenes de cuenta en SMS, correo, web, adjuntos u otras fuentes externas (CaMeL, arXiv:2503.18813).
- Flujo de información monotónico (FIDES): integridad mínima y confidencialidad máxima por composición; sin lavado de etiquetas ni escalada de privilegios.
- Envenenamiento de memoria (OWASP ASI06): escrituras permanentes, reglas y acciones de alto impacto desde fuentes no confiables.
- Exfiltración: secretos, tokens, tarjetas, claves privadas, honeytokens, ofuscación zero-width/bidi/control y destinos fuera de allowlist.
- Integridad local: manifiestos SHA-256 de archivos y ledger de auditoría encadenado por hash con firmas HMAC opcionales. Detectar truncamiento por la cola en un ledger append-only exige fijar `expected_len` / `expected_head_hash` fuera del propio archivo del ledger.

## Límite honesto

Shield **no puede impedir** fusiones de cuentas dentro del plano de control de Meta, fuera de la VM, ni revertir acciones ejecutadas por Meta. Lo que **sí** hace localmente es detectar anomalías de identidad, congelar escrituras de memoria (`freeze_memory=True`), bloquear acciones peligrosas (`block_action=True`), denegar o cuarentenar la petición y emitir alertas y recibos verificables. Es una capa de defensa en profundidad, no una garantía absoluta ni un sustituto de los controles del proveedor.

## Módulos

- `identity.py`: binding criptográfico de identidad, firma HMAC de manifiesto, canario, scripts Unicode y detección de posible fusión.
- `flow.py`: control de flujo CaMeL/FIDES, etiquetas monotónicas, anti-falsificación de claves reservadas y aislamiento de scope.
- `egress.py`: guardia de salida; secretos, tarjetas Luhn, ofuscación, inyección bilingüe, honeytokens y acciones de alto riesgo.
- `integrity.py`: manifiestos SHA-256 de archivos y ledger hash-chained con firmas opcionales.
- `engine.py`: composición fail-closed de todos los gates con latiz de dominancia y recibo de auditoría (`receipt_hash`). `demo()` devuelve una petición sintética multinivel que termina en `DENY`.
- `__main__.py`: CLI y códigos de salida deterministas.

El recibo de auditoría nunca incluye secretos en claro, canarios, tarjetas, claves ni payloads crudos no confiables. Cualquier error inesperado devuelve `DENY` (`shield_internal_error_fail_closed`), nunca abre el paso.

## Códigos de salida

| Código | Significado |
| --- | --- |
| `0` | `ALLOW` (o `--help` / `--example`) |
| `10` | `QUARANTINE` (requiere confirmación humana) |
| `20` | `DENY` (bloqueo y, si aplica, congelamiento de memoria) |
| `2` | Entrada inválida: JSON malformado o argumentos incorrectos (stdout vacío, error en stderr) |

`evaluate --demo` imprime el JSON del demo y devuelve `20`, porque el demo es honestamente un `DENY` multinivel.

## Uso y claves

Las claves nunca se pasan por argumento de línea de comandos ni se escriben en Git. Se leen solo desde una variable de entorno nombrada con `--key-env`:

```sh
export SHIELD_KEY="$(cat /ruta/fuera/de/git/shield.key)"
python -m shield evaluate --key-env SHIELD_KEY --root /ruta/datos < request.json
```

Ejemplos rápidos desde la raíz del repositorio:

```sh
python -m shield --help
python -m shield identity --example
python -m shield evaluate --demo
python -m shield flow --demo
python -m shield egress --demo
python -m shield integrity --demo
python -m shield evaluate --key-env SHIELD_KEY < request.json
```

`--example` imprime una entrada sintética editable y sale con `0`. Sin `--demo` ni `--example`, el comando lee un objeto JSON desde stdin (máximo 2.000.000 de caracteres, UTF-8 válido, sin claves duplicadas ni `NaN`/`Infinity`) e imprime el resultado JSON en stdout. `--root PATH` es obligatorio cuando se evalúa un `file_manifest` (si falta, el veredicto es `DENY` con `missing_manifest_root`).

`--key-env VAR` es fail-closed: si la variable no existe, está vacía o es demasiado débil (<16 caracteres tras `strip` o <4 caracteres distintos), el CLI imprime un recibo `DENY` con `missing_or_invalid_key_env` y sale con `20`; nunca continúa sin clave.

`--expected-len N` y `--expected-head-hash HEX64` fijan anclas externas del ledger (en `integrity` y `evaluate`) para detectar truncamiento por la cola; si no coinciden el veredicto es `DENY` con `ledger_length_mismatch_possible_truncation` o `ledger_head_hash_mismatch` (salida `20`).

El motor aplica además controles cruzados entre gates: `cross_gate_scope_mismatch` (scope de flujo vs identidad verificada), `cross_gate_confidentiality_leak` (confidencialidad del flujo vs acción de egress), `cross_gate_action_sink_mismatch` (sink de solo lectura vs acción de alto riesgo), `invalid_egress_input` (integridad explícita inválida) y bloqueo automático de exfiltración de canarios (`honeytoken_exfiltration`) sin reflejar el valor del canario.

## Verificación

```sh
python -m unittest shield.test_identity shield.test_flow shield.test_egress shield.test_integrity shield.test_engine
```
