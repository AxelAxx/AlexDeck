# Perfil de la cadena

El perfil guarda el nivel y la dinámica de las tomas crudas con las que se ajustó la cadena. Vive en `personal/perfil_cadena.json` y no se sube a git.

## Crearlo (una vez)
1. Reúne las tomas **sin procesar** con las que se ajustó la cadena, una por papel: `principal`, `doublers`, `adlibs`.
2. Copia `personal-ejemplo/` a `personal/`.
3. Ejecuta, para cada papel:
```
python scripts/voice_profile.py build personal/perfil_cadena.json --role principal --mic "MICRO" toma.wav
```

Con menos de 8 frases, ese papel solo sirve para el nivel: su dinámica no es fiable.

**Zonas propias (opcional).** Antes de medir, añade `bands_hz` al perfil con las zonas donde actúan los procesadores de tu cadena: `"bands_hz": {"nombre": [desde, hasta]}`. Si las cambias, hay que volver a medir todos los papeles.

## Qué controla cada medida
| Medida | Qué controla |
|---|---|
| `phrase_median_lufs` | La ganancia. Es el valor principal |
| `phrase_spread_db` | Diferencia entre frases: nivelador |
| `inside_phrase_range_db` | Movimiento dentro de cada frase: compresor |
| `sample_peak_dbfs`, `crest_db` | Picos que recibe la saturación |
| `bands_dbfs` | Nivel por zonas. Solo informativo |

El margen es de 2 dB, porque una misma toma ya varía más o menos eso entre sus partes.

Convención: todo se mide como estéreo, duplicando el mono. Un mono medido tal cual daría 3 LU menos.

## Cuándo se renueva
Solo si se recalibra la cadena (por ejemplo, para una sala nueva), con `--replace`. Ni una canción ni un micro nuevo cambian el perfil.
