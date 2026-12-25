---
name: song-brief
description: Pregunta a la persona el contexto de una canción (carácter, cómo está cantada, cómo se grabó, beat y referencia) y lo guarda en una ficha que usan las demás skills de mezcla. Usar al empezar una canción nueva, cuando falte la ficha del tema o cuando la persona cambie la intención.
---

# Song brief: ficha de canción

Se pregunta **una vez por canción**, antes de medir o tocar nada. Responde en español.

## Flujo
1. Busca `FICHA.md` en la carpeta de la canción. Si existe, resúmela en una línea y pregunta solo si algo ha cambiado.
2. Recoge lo que la persona ya haya dicho en su mensaje. **No preguntes lo que ya está contestado.**
3. Haz juntas, en un solo mensaje, las preguntas que falten. Acepta respuestas sueltas o por voz.
4. Rellena `assets/FICHA.md`, enséñala en pocas líneas y guárdala en la carpeta de la canción.
5. Lo que no sepa se marca "sin definir". Nunca se deduce de otra canción ni del audio como si lo hubiera dicho la persona.

## Preguntas
1. **¿Hacia qué estilo va el tema y qué tiene que transmitir?** Triste, íntimo, drill, agresivo, fiestero... ¿Voz limpia o sucia? Si hay varias plantillas en `personal/captura.md`, ¿cuál?
2. **¿Cómo está cantado?** Susurrado, íntimo, normal o gritado. ¿Cambia por partes?
3. **¿Cómo se grabó?** Distancia y zona de la sala. ¿Algo es a propósito, como cantar muy cerca?
4. **¿Qué manda en el beat?** 808, melodía, violín... ¿La voz va delante o metida dentro?
5. **¿Hay una referencia?** Opcional: tema, minuto y qué te gusta de esa voz.

**Captura habitual:** si existe `personal/captura.md`, no la preguntes; confirma solo si cambia. Si no existe, pregúntala una vez y guárdala con la plantilla de `personal-ejemplo/`.

**El volumen del archivo no dice con qué intensidad se cantó**, porque la ganancia suele cambiar: por eso se pregunta.

Si cantan varias personas, las preguntas 2 y 3 van por cantante.

## Qué cambia con las respuestas
Ver `personal/contexto.md` si existe; si no, [contexto.md](reference/contexto.md).

- En la **pre-chain**, el contexto solo dice qué es intencionado y dónde partir la toma. No cambia el perfil.
- En la **cadena y los efectos**, orienta hacia dónde ir.
- La ficha da una dirección, no valores. Los valores salen de medir y del oído de la persona.
