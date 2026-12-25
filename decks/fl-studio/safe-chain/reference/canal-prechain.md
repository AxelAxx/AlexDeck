# Canal PRE en FL Studio

Estado: diseño. **Sin probar todavía en una sesión real.**

## Ruta
```
Clip de voz → [PRE Main] → pista de la voz principal → cadena vocal → bus de voces → Master
```
`PRE Main` sale **solo** hacia la pista de la voz principal ("Route selected to this track only"). Fader de PRE a 0 dB y envío al 100 %: el fader va después de los efectos, así que moverlo cambia lo que recibe la cadena.

Un canal PRE por cantante y por papel (Main, Doublers, Adlibs), porque cada uno lleva su ganancia. Empezar solo con `PRE Main`.

## Slots
Plugins y pistas concretos: `personal/canal.md`. Sirve cualquier marca que haga lo mismo.

| # | Función | Estado inicial | Para qué |
|---|---|---|---|
| 1 | Afinación | Bypass si el Tune ya va impreso | La afinación va antes de cualquier dinámica |
| 2 | EQ con filtro, "PRE Limpieza" | Todo a 0; HPF solo si queda retumbe | Retumbe, fallos de captura y nivel (Output) |
| 3 | Nivelador automático, "PRE Rider" | **Bypass** | Igualar frases sin compresor |
| 4 | Compresor, "PRE Comp" | **Bypass** | Último recurso, para palabras que se escapan |
| 5 | Grabadora, "PRE Tap" | Activo | WAV (32 bits float) de lo que entra en la cadena, en una carpeta conectada |

- El Tune no puede actuar dos veces: si está en PRE, bypass en la pista de la voz.
- El nivel se ajusta en el Output de la EQ, **antes** de Rider y compresor, para que sus umbrales signifiquen lo mismo en cada toma.
- Si el compresor o el Rider cambian el nivel medio, se compensa en su propia salida.
- Si la cadena ya lleva nivelador y compresor, los de PRE no los sustituyen.

## Montaje (una vez, a mano)
La API de FL no carga plugins. La persona monta los 5 slots en una copia de su plantilla, guarda el estado de la pista del mixer y desde ahí Claude solo mueve knobs.

## Qué no puede ir en directo
| Tarea | Dónde |
|---|---|
| Clics de boca sueltos | Reparador de audio en una copia del clip, solo en la sílaba afectada |
| Pops sueltos | HPF dinámico o corte en el momento exacto, no subir el HPF de toda la toma |
| 1 o 2 frases descolocadas | Ganancia del clip |
