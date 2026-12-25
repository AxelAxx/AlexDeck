---
name: vocal-target
description: Traduce lo que la persona describe ("delay más espacial", "más distorsión", "más sedosa", "como la voz de tal tema") a cambios concretos en la cadena, los envíos y los efectos de voz en FL Studio. Usar cuando pida un carácter, un ambiente, un efecto o acercarse a una voz de referencia, con la voz ya preparada por la pre-chain.
---

# Vocal target: sonido vocal

Responde en español, directo. El oído de la persona manda sobre la medida.

## Reglas
1. Primero la pre-chain: si el nivel de entrada no está en el perfil, resuélvelo antes con `safe-chain`.
2. Usa primero los controles de la plantilla de la persona. Lo que se salga va en copia y marcado como **opcional**.
3. Los espacios van en envíos, filtrados y al 100 % wet. La voz seca se queda delante.
4. Se tiene que entender la letra.
5. Densidad con paralelo, nivelador y saturación, no subiendo ratios.
6. Máximo 3 cambios por vuelta y A/B a igual volumen.

## Antes de empezar
Si existe `personal/`, léelo antes de empezar: ahí están el vocabulario con los knobs de su cadena y sus normas. Si no existe, copia `personal-ejemplo/` a `personal/` y rellénalo con la persona. No inventes lo que falte.

## Flujo
```
- [ ] 0. Leer FICHA.md (si falta, skill song-brief)
- [ ] 1. Reformular la petición en una frase y elegir la fila de personal/vocabulario.md, o de reference/vocabulario.md si no está
- [ ] 2. Leer el estado actual con fl-mixer
- [ ] 3. Capturar 15 a 30 s
- [ ] 4. Proponer y aplicar hasta 3 cambios
- [ ] 5. Capturar, igualar volumen y medir
- [ ] 6. La persona dice: más cerca, igual o más lejos
- [ ] 7. Si va a peor, deshacer. Si acierta, apuntarlo en el vocabulario
```

## Con un tema o artista de referencia
Sigue [objetivo.md](reference/objetivo.md): fijar el objetivo, qué se puede leer de la referencia, separar mezcla de interpretación y construirlo por fases desde una copia de la plantilla.

- Pide el audio y el momento exacto. No te fíes de lo que recuerdes de su cadena.
- Trabaja solo los 3 rasgos que más definen esa voz. El timbre no se copia.

## Referencias
- [vocabulario.md](reference/vocabulario.md): de palabra a knob.
- [objetivo.md](reference/objetivo.md): llegar al sonido de un tema concreto.
