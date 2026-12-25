---
name: fl-mixer
description: Conecta con FL Studio por el MCP fl-studio, lee el mixer y los plugins y mueve knobs en una copia del proyecto, con relectura, medida y deshacer. Usar cuando la persona pida conectar con FL, leer o ajustar su cadena vocal, el mixer o el master, o cuando otra skill de mezcla necesite leer o cambiar algo en FL.
---

# FL mixer: mezcla en FL Studio con el MCP

Preparar la voz es de `safe-chain`; el carácter y las voces de referencia son de `vocal-target`. Esta skill pone la conexión, la lectura, los cambios y la medida.

Responde siempre en español, directo y honesto. Trabaja con valores medidos, no con suposiciones.

## Entorno (Windows)
Si existe `personal/`, léelo antes de empezar: ahí están la carpeta del MCP, el proyecto, las pistas y las reglas de mezcla. Si no existe, copia `personal-ejemplo/` a `personal/` y rellénalo con la persona. No inventes lo que falte.

- MCP: flstudio-mcp 2.0.0 (commit 8abde80); su carpeta está en `personal/entorno.md`. Herramientas `mcp__remote-devices__fl-studio__*` (cárgalas con ToolSearch "fl-studio").
- Si Claude Desktop es la versión de Microsoft Store: en su `claude_desktop_config.json` la entrada `fl-studio` debe tener `FLSTUDIO_MCP_TRANSPORT=daemon` (con `tcp` Claude Desktop se queda los puertos MIDI y no recibe nada). Necesita el daemon `scripts\start_daemon.bat` abierto **antes** de abrir Claude Desktop.
- Parche local en `src\fl_studio_mcp\connection.py` (`fetch_all_pages`): se quitó `or not chunk` de la condición de "no forward progress", porque los VST tienen 4240 huecos de parámetros y las páginas vacías cortaban la lectura. Si se reinstala o actualiza el MCP, hay que volver a aplicarlo y reiniciar Claude Desktop.
- loopMIDI con puertos `FLStudioMCP RX` y `FLStudioMCP TX`. Debe arrancar **antes** que FL.
- MIDI Settings: Input RX (Controller type FLStudioMCP, port 42), Output TX (port 42). **En Output, `FLStudioMCP RX` NO debe tener puerto** (debe mostrar `---`): si lo tiene, FL responde por RX y `fl_ping` da NO_HEARTBEAT. Para quitarlo: seleccionar RX en Output y arrastrar el campo Port hacia abajo hasta `---`.
- Las cadenas de texto de los valores llegan con un paso de retraso: relee con `fl_plugin_find_params` tras escribir.
- Cada plugin pasa sus unidades a un valor normalizado a su manera. Mídelo una vez y apúntalo en `personal/entorno.md`.

## 1. Arranque: lo inicializas tú todo
Al lanzar la skill, Claude deja el entorno listo sin que la persona abra nada. Solo acepta el permiso de control del ordenador (y el de administrador si Windows lo pide).

1. `fl_ping`. Si ya es READY, salta al punto 2 de esta guía.
2. Carga la skill computer-use y pide acceso en **una sola petición** a: loopMIDI, Explorador de archivos y FL Studio.
3. **loopMIDI:** ábrelo (`open_application`). Comprueba en su ventana que están `FLStudioMCP RX` y `FLStudioMCP TX`. Si faltan, escribe cada nombre en "New port-name" y pulsa +. Deja loopMIDI abierto (minimizado).
4. **Daemon:** en el Explorador, ve a la carpeta del MCP, `scripts\`, y abre `start_daemon.bat` con doble clic. Deja su ventana abierta.
   - Si muestra "MIDI bridge open" sin errores: correcto.
   - Si muestra `WinError 10048`: ya había un daemon en marcha. Cierra esa ventana nueva y sigue; si luego `fl_ping` da NO_HEARTBEAT, ese daemon viejo tiene puertos antiguos (ver abajo).
5. **FL Studio:** ábrelo **después** de loopMIDI. Si ya estaba abierto desde antes de que existieran los puertos, ciérralo y reábrelo. Carga el proyecto que haya dicho la persona (File → Open o recientes) y cierra cualquier aviso.
6. Espera a que cargue y `fl_ping` otra vez.
7. Si no es READY, actúa según `status`:
   - **NO_HEARTBEAT:** primero revisa en FL → Options → MIDI Settings que en Output solo TX tenga el puerto 42 (RX con `---`). Después, View → Script output → pestaña FLStudioMCP → Reload script, y vuelve a hacer ping.
   - **NO_HEARTBEAT persistente tras `WinError 10048`:** un proceso viejo del MCP retiene puertos antiguos. Hace falta cerrar Claude Desktop y FL y finalizar `fl-studio-mcp*.exe`, lo que corta este chat: pídeselo a la persona con pasos numerados.
   - **FL_BUSY:** hay un diálogo abierto en FL; ciérralo.
8. No reintentes en bucle. Un reintento tras cada arreglo; si falla dos veces, explica qué falta.

## 2. Leer antes de tocar
- `fl_get_project_state`, `fl_get_mixer_state`, `fl_get_routing_all`.
- En la pista de la voz y en los buses (cadena, bus de voces, envíos): `fl_plugin_list` y `fl_plugin_get_params` de cada plugin.
- Registra la cadena real (pista, slot, plugin, valores clave) antes de cambiar nada.

## 3. Cambiar
- Trabaja siempre en una **copia** del proyecto que la persona haya indicado. No guardes el proyecto si no te lo pide.
- Un plugin cada vez. Varios knobs del mismo plugin: `fl_plugin_set_params` (un solo deshacer). Valores en unidades reales: `fl_plugin_set_param_value`.
- Fíate de la relectura (`verified`), no de lo que pediste. Si un parámetro no acepta el valor, díselo.
- Deshacer: `fl_rollback_last_change` (misma sesión y proyecto). Avisa antes de usar `fl_undo`.
- La API no puede cargar ni cambiar plugins ni exportar: hazlo con control del ordenador o pídeselo a la persona.
- Gain staging coherente: si un cambio altera el nivel de salida de un plugin, compénsalo para que el siguiente reciba lo mismo.

## 4. Medir (bucle capturar → medir → ajustar)
Si hay una grabadora montada en el mixer, reproduce 15 a 30 s y lee el WAV que graba (vía preferida, **sin probar todavía**). Si no, exporta:
1. Exporta: `Voces.wav` con plugins del master desactivados y voces en solo. Por control del ordenador (File → Export) o pidiéndoselo a la persona.
2. Pasa el archivo al contenedor (device_stage_files si está en una carpeta conectada, o que la persona lo adjunte).
3. Mide en Python: LUFS, balance de bandas relativo a 0,9–2 kHz, índice de sibilancia, mono. Compara con la referencia o con el objetivo acordado.
4. Traduce la diferencia a cambios de knob concretos y aplícalos. Máximo 3 cambios por vuelta.

## 5. Reglas de mezcla
Mandan las de `personal/entorno.md`. Si no hay:
- La plantilla original no se toca; los sonidos nuevos van en copias con nombre propio.
- Que se entienda la letra va por delante del volumen.
- Para dar densidad, paralelo, nivelador y saturación antes que subir ratios.
- El cuello de botella suele ser la captura y la sala: dilo si es el caso.

## 6. Al terminar
- Resume en pocas líneas qué cambió (plugin, parámetro, antes → después) y qué midió.
- Actualiza o crea el documento del tema en el proyecto de mezcla con los valores finales.