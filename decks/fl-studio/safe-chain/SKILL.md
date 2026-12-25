---
name: safe-chain
description: Prepara una toma de voz para la cadena vocal desde un canal pre-chain editable en FL Studio, con el nivel y la dinámica que el preset espera y sin cambiar el timbre. Usar cuando la persona traiga una toma nueva, pida la pre-chain o limpiar retumbe, clics, bulto de sala o proximidad, o cuando la cadena reaccione mal al nivel de entrada.
---

# Safe chain: pre-chain vocal

Responde en español, directo. Separa siempre lo medido de lo que es hipótesis.

**Objetivo:** que la voz llegue a la cadena con el nivel y la dinámica con los que se ajustó el preset. No es embellecerla ni acercarla al timbre de nadie.

Es una **capa de seguridad**: la cadena ya arregla la mayoría de los problemas. Todo empieza en bypass y se activa solo lo que esa toma necesite. Si no necesita nada, se deja sin tocar y se dice. La ganancia del previo es para grabar con un nivel sano y con su color; el ajuste fino al perfil se hace aquí.

## Reglas que no se rompen
1. El perfil (`personal/perfil_cadena.json`) sirve para **nivel y dinámica**. Sale de tomas crudas, a veces con problemas de sala: nunca es un objetivo de tono.
2. Una voz de ejemplo ajena es solo orientativa. No se iguala su espectro. Tampoco se copian ajustes ni resultados de canciones anteriores: cada toma se analiza sola.
3. No se toca el grave, el color ni la forma de cantar. **Nunca se realzan agudos aquí.**
4. Lo que la persona diga que es a propósito (cerca, susurro, grito) se respeta y no se corrige.
5. Nada se imprime en la voz, salvo el arreglo de clics en una copia del clip.
6. Trabaja en una copia del proyecto. Máximo 3 cambios por vuelta.

## Antes de empezar
- Si existe `personal/`, léelo antes de empezar: ahí están el perfil, qué hace la cadena y qué plugins usa el canal PRE. Si no existe, copia `personal-ejemplo/` a `personal/` y rellénalo con la persona. No inventes lo que falte.
- Si el perfil ya tiene el papel medido, **no vuelvas a pedir ni a medir las referencias**. Si un papel nuevo no está en él, pregunta a la persona; no inventes valores.
- Lee la `FICHA.md` de la canción. Si no existe, créala con la skill `song-brief` antes de medir. De ella salen qué es intencionado y qué partes cambian de intensidad.
- Para conectar con FL y leer o mover knobs, sigue la skill `fl-mixer`.

## Flujo
```
- [ ] 1. Canal PRE montado y en bypass (reference/canal-prechain.md)
- [ ] 2. Capturar la toma sin tratar
- [ ] 3. Medir y comparar con el perfil
- [ ] 4. Avisar de lo encontrado y limpiar solo fallos de captura demostrados (reference/diagnostico.md)
- [ ] 5. Ajustar el nivel
- [ ] 6. Dinámica, solo si el informe lo pide
- [ ] 7. Capturar la salida del canal PRE y volver a comparar
- [ ] 8. A/B de oído a igual volumen
```

**Paso 2.** Con la grabadora en el slot 5 del canal PRE y ese canal en bypass. Si no está montado, pide un export de la voz sin plugins. Trabaja sobre 30 s o más con frases variadas.

**Paso 3.** Desde la carpeta de esta skill, ejecuta (no reescribas el análisis):
```
pip install -r scripts/requirements.txt
python scripts/voice_profile.py compare personal/perfil_cadena.json --role principal toma.wav
```
Papeles: `principal`, `doublers`, `adlibs`. El script da la ganancia y si hay un exceso de dinámica. **No decide la EQ.**

Si la ficha marca partes susurradas o gritadas, mide cada una aparte con `--start` y `--end` (segundos). Cada parte lleva su ganancia, y la diferencia buscada se recupera después de la cadena con el fader.

**Paso 4.** Primero avisa y después corrige. Di qué hay (retumbe, clics, bulto, proximidad), cuánto y si lo tocarías, aunque la respuesta sea "nada".

| Hallazgo | Qué hacer |
|---|---|
| Retumbe por debajo de la nota más grave | Filtro, y avisar |
| Clics | Avisar con el segundo exacto. Se quitan con un reparador de audio en una copia del clip, antes del canal PRE |
| Bulto de sala o proximidad no buscada, en exceso sobre la referencia | Proponer el recorte (máximo 3 dB) y **esperar el sí de la persona** |
| Bulto igual o menor que en la referencia | No tocar: la cadena ya lo recorta |
| Eses, falta de brillo, color | No tocar: es trabajo de la cadena |

**Paso 5.** Aplica `trim_gain_db` en la salida del EQ del canal PRE. Si la EQ del paso 4 cambió algo, mide otra vez antes.

**Paso 6.** En este orden, y parando en cuanto entre en el perfil:

| Informe | Qué hacer |
|---|---|
| `dynamics_reliable: false` | Solo la ganancia: hay menos de 8 frases y la dinámica no se puede juzgar |
| Ningún aviso | Nada. Rider y compresor en bypass. Es lo normal que hay que buscar |
| `try_rider` | Nivelar frases: ganancia del clip si son 1 o 2, nivelador automático si son muchas |
| `compressor_candidate` tras nivelar | Compresor suave: ratio 1,5 a 2, 1 a 3 dB de reducción en palabras fuertes (hipótesis de partida) |
| La toma ya es más densa que el perfil | No comprimir. Díselo a la persona |

**Paso 7.** Sigue solo si `trim_gain_db` queda entre −1 y +1 dB y no hay avisos nuevos. Si no, vuelve al paso que falla. A las 3 vueltas, para: probablemente es la toma.

## Cuándo decir que no
Si hace falta recortar más de 3 dB por un fallo de captura, o la sala se oye en las colas, di que lo rentable es recolocar el micro o regrabar.

## Entrega
Qué se midió, qué se cambió (plugin, knob, antes → después), qué se dejó sin tocar y por qué, y qué tiene que decidir la persona de oído.

## Referencias
- [canal-prechain.md](reference/canal-prechain.md): montaje del canal en FL.
- `personal/cadena.md`: qué procesadores de la cadena dependen del nivel (plantilla en `personal-ejemplo/`).
- [diagnostico.md](reference/diagnostico.md): cómo distinguir captura de voz.
- [perfil.md](reference/perfil.md): cómo se crea y se renueva el perfil.
