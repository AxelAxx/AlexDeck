# Captura o voz: cómo distinguirlo

No se compara el espectro medio de dos tomas y se corrige la diferencia: el espectro cambia al cantar más fuerte y al cantar otras notas.

| Prueba | Si es captura | Si es voz |
|---|---|---|
| Mirar la zona en notas distintas | El bulto se queda en la misma frecuencia | Se mueve con la nota (es un armónico) |
| Mirar las colas al acabar la frase | La zona sigue sonando más que las demás | Se apaga a la vez |
| Comparar frases de igual intensidad | La diferencia es constante | Cambia con la intensidad |
| Preguntar la distancia | Graves crecientes hacia abajo con voz cercana: proximidad | — |

Hace falta que coincidan **al menos dos** pruebas. Son un método propio, por validar con tomas reales.

| Fallo | Tratamiento | Límite |
|---|---|---|
| Retumbe | Si ya se grabó con filtro de graves, puede no hacer falta más. Si queda, HPF por debajo de la nota más grave cantada, con margen. Medir la nota, no usar un valor fijo | No comerse la fundamental |
| Pop | Solo en ese instante | — |
| Clic | Reparador de audio en una copia del clip, solo en esa sílaba | Que no toque consonantes |
| Proximidad no buscada | Shelf o campana ancha en graves | −3 dB |
| Bulto de sala | Campana en la zona demostrada | −3 dB |
| Eco o cola de sala | La EQ no lo arregla: recolocar o regrabar | — |
| Agudos apagados o huecos | No se realzan aquí | — |

**Errores habituales:** limpiar tanto medio-grave que la voz pierde cuerpo, y subir agudos que la cadena ya sube.
