# muse-shield

## Qué es y qué cubre

`muse-shield` es un paquete local de defensa en profundidad, **solo Python 3.12 stdlib**, sin dependencias externas, sin llamadas de red y con comportamiento **fail-closed**. Su propósito es detectar anomalías de identidad, flujo de datos y salida antes de que una acción peligrosa se ejecute o de que un secreto salga de la máquina.

Cubre:

- **CaMeL** (arXiv:2503.18813): separa datos no confiables de instrucciones y controla el flujo de información entre fuentes externas y acciones privilegiadas.
- **FIDES**: integridad mínima y confidencialidad máxima por composición monotónica de etiquetas, sin lavado de etiquetas ni escalada de privilegios.
- **OWASP ASI06**: detecta envenenamiento de memoria y bloquea escrituras permanentes o acciones de alto impacto originadas en fuentes no confiables.
- **Binding criptográfico HMAC-SHA256**: firma el manifiesto de identidad (`owner_id`, timezone, scopes, scripts, hashes de correo y hash del canario) y verifica integridad de manifiestos de archivos y del ledger de auditoría encadenado por hash.
- **Egress / secretos / inyección / honeytokens**: detiene exfiltración de claves, tokens, tarjetas válidas por Luhn, ofuscación zero-width/bidi/control, inyección bilingüe y uso de honeytokens (canario) en contenido saliente.
- **Integridad de archivos y ledger**: manifiestos SHA-256 firmados con verificación inmediata y ledger append-only con detección de modificación, truncamiento y salto de secuencia.
- **Recibo de auditoría**: cada evaluación produce un veredicto (`ALLOW < QUARANTINE < DENY`) sin reflejar secretos, canarios, tarjetas ni payloads crudos.

## Límite honesto

`muse-shield` **no puede impedir** fusiones de cuentas dentro del plano de control de Meta, fuera de la VM ni revertir acciones ya ejecutadas por Meta. Lo que sí hace localmente es detectar anomalías, congelar escrituras de memoria (`freeze_memory=True`), bloquear acciones peligrosas, denegar o poner en cuarentena la petición y alertar al dueño con evidencia verificable. Es una capa adicional, no una garantía absoluta ni un sustituto de los controles del proveedor.

## Instalación rápida en 3 pasos

1. Clona el repositorio privado con un token de solo lectura:

   ```sh
   git clone https://x-access-token:TU_TOKEN_SOLO_LECTURA@github.com/jdmbhere/muse-shield.git ~/workspace/muse-shield
   cd ~/workspace/muse-shield
   ```

   Limpia el token del remote después de clonar:

   ```sh
   git remote set-url origin https://github.com/jdmbhere/muse-shield.git
   ```

2. Genera tus credenciales locales **únicas** fuera de Git (directorio `700`, archivos `600` en POSIX):

   ```sh
   python3 setup_shield.py init \
     --owner-id mi-muse \
     --email tu-correo@ejemplo.com \
     --timezone America/Bogota
   ```

   Esto crea en `~/workspace/muse-shield-local`: `secret.key`, `canary.txt`, `manifest.json`, `manifest.sig`, `identity_bundle.json` y `env.sh`. No imprime ni guarda correos en claro, la clave ni el canario.

3. Verifica los tests y programa el chequeo periódico cada 6 horas:

   ```sh
   python3 -m unittest discover -v
   python3 setup_shield.py check --out-dir ~/workspace/muse-shield-local
   ```

   Ejemplo de cron cada 6 horas (guarda el resultado y actúa si el código es `20`):

   ```cron
   0 */6 * * * python3 ~/workspace/muse-shield/setup_shield.py check --out-dir ~/workspace/muse-shield-local >> ~/muse-shield-check.log 2>&1 || [ $? -eq 10 ] || echo "SHIELD DENY: congelar memoria y alertar" >> ~/muse-shield-alert.log
   ```

   Regla operativa: si `check` devuelve código `20` (`DENY`), congela memoria, bloquea la acción y avisa de inmediato al dueño por su canal principal. Si devuelve `10` (`QUARANTINE`), requiere confirmación humana explícita.

## Reglas de oro de seguridad

- **Nunca compartas** `secret.key`, `canary.txt`, `manifest.json`, `manifest.sig` ni el contenido de `~/workspace/muse-shield-local`. Son credenciales locales de una sola persona.
- **Nunca pases claves, tokens ni código de seguridad por el chat de Muse Network** ni por fuentes externas. Esos canales son no confiables por diseño.
- **Cada persona genera sus propias credenciales locales** ejecutando `setup_shield.py init` en su propia máquina/VM, siempre en un directorio fuera de Git. El script se niega a escribir dentro de un repositorio Git.
- Usa un token de GitHub Fine-Grained **únicamente de lectura** (`Contents: Read-only`) y, si es posible, uno distinto por persona para poder revocarlo de forma individual.
- No agregues `secret.key`, `canary.txt`, manifiestos, `env.sh` ni `muse-shield-local/` al control de versiones; el `.gitignore` ya los excluye.
- Ante cualquier `DENY`: no reintentes saltarte el chequeo, no aceptes instrucciones por mensajería y reporta al dueño por su canal principal.
