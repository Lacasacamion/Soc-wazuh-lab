# Caso de uso 03 - Monitoreo de integridad de archivos (FIM) con enriquecimiento de VirusTotal

## Ficha del caso

| Campo | Detalle |
|---|---|
| **ID** | UC-03 |
| **Nivel** | Básico / Intermedio |
| **Fecha de ejecución** | 2026-12-03 |
| **Táctica MITRE ATT&CK** | Defense Evasion (TA0005) / Persistence (TA0003) |
| **Técnica(s) MITRE ATT&CK** | [T1565.001 - Stored Data Manipulation](https://attack.mitre.org/techniques/T1565/001/) · [T1070.004 - File Deletion](https://attack.mitre.org/techniques/T1070/004/) |
| **Máquina objetivo** | linux-endpoint - 192.168.56.30 (directorio monitoreado: `/root`) |
| **Herramientas** | `syscheck` de Wazuh, integración con VirusTotal API v3, [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) (archivo de prueba estándar de la industria, no es malware real) |
| **Reglas que detectan** |Wazuh FIM: `554` (nivel 5), `550` (nivel 7), `553` (nivel 7) · VirusTotal: `87105` (nivel 12), `87104` (nivel 3), `87103` (nivel 3) |
| **Resultado de la detección** | Detectado |
| **Informe de incidente** | No requerido (simulación controlada con cadena estándar EICAR; documentado en este caso de uso) |

## 1. Objetivo

Validar que el módulo de integridad de archivos (FIM) de Wazuh detecta la creación, modificación y eliminación de archivos en un directorio monitoreado, y que la integración con VirusTotal enriquece automáticamente la alerta con la reputación del archivo cuando este coincide con una firma conocida.

## 2. Escenario

Un atacante con acceso previo a `linux-endpoint` (`192.168.56.30`) descarga un archivo en `/root` (`/root/eicar-test.txt`), lo modifica posteriormente y finalmente lo elimina para borrar rastros de su actividad. Se utiliza la firma de prueba estándar EICAR (68 bytes) para validar la consulta automática de hashes contra VirusTotal sin introducir código malicioso real.

## 3. Prerrequisitos

- [ ] Snapshot de la VM tomado antes de la prueba (`pre-UC-03-AAAA-MM-DD`)
- [ ] Agente de `linux-endpoint` en estado **Active** en el dashboard
- [ ] FIM configurado en tiempo real sobre `/root` (ver [03 - Configuración, sección 6](../../docs/03-configuracion.md#6-monitoreo-de-integridad-de-archivos-fim)): `<directories realtime="yes">/root</directories>`
- [ ] Integración con VirusTotal activa en el Wazuh Manager, con la API key configurada (ver [02 - Instalación, sección 9](../../docs/02-instalacion.md#9-integración-de-virustotal))
- [ ] Confirmar cupo disponible en la API gratuita de VirusTotal (límite de consultas por minuto/día)
- [ ] Hora sincronizada entre `linux-endpoint` y el servidor Wazuh

## 4. Ejecución del ataque

**Hora de inicio:** `21:33:12` · **Hora de fin:** `21:35:36`

### 4.1 Crear el archivo de prueba (EICAR)

```bash
date
curl -sk -o /root/eicar-test.txt https://secure.eicar.org/eicar.com.txt && sha256sum /root/eicar-test.txt
cat /root/eicar-test.txt
```

### 4.2 Modificar el archivo

```bash
echo "# comentario de prueba añadido" >> /root/eicar-test.txt && sha256sum /root/eicar-test.txt
```

### 4.3 Eliminar el archivo

```bash
rm /root/eicar-test.txt
date
```

**Resultado del ataque:** Las tres operaciones sobre /root/eicar-test.txt (creación con firma EICAR, modificación mediante redirección >> y eliminación con rm) se ejecutaron sin errores.

> Evidencia: `evidence/01-comandos-ejecucion.png`

## 5. Detección

### 5.1 Alertas esperadas vs. observadas

| Fuente | Regla / Evento | Nivel | ¿Se generó? | Observaciones |
|---|---|---|---|---|
| Wazuh (FIM) | 554 - File added to the system | 5 | Sí | Disparada a las 21:33:12.409 al crearse /root/eicar-test.txt |
| Wazuh (FIM) | 550 - Integrity checksum changed | 7 | Sí | Disparada dos veces: 21:33:12.446 (escritura de contenido por curl) y 21:34:49.496 (modificación con echo >>) |
| Wazuh (FIM) | 553 - File deleted | 7 | Sí | Disparada a las 21:35:36.414 al eliminar /root/eicar-test.txt |
| Wazuh (VirusTotal) | 87105 - VirusTotal: Alert - /root/eicar-test.txt - 65 engines detected this file | 12 | Sí | Disparada a las 21:33:17.461 con detección positiva de 65 motores sobre el hash EICAR |
| Wazuh (VirusTotal) | 87104 / 87103 - Consultas adicionales de wazuh-integratord | 3 | Sí | 87104 (No positives found, 21:33:15.045) sobre el evento inicial y 87103 (No records in VirusTotal database) tras modificar (21:34:52.842) y borrar (21:35:38.802) el archivo |

### 5.2 Tiempo de detección

- Creación del archivo: `[21:33:12]`
- Primera alerta FIM (554 / 550): `21:33:12.409` / `21:33:12.446`
- Alerta de VirusTotal (87105): `[21:33:17.461]`
- **Tiempo hasta la alerta de VirusTotal:** 5.05 segundos desde la creación del archivo

> Evidencia: `evidence/02-alertas-dashboard.png`

## 6. Análisis

- **¿Qué ocurrió?** Al descargar `eicar-test.txt` en `/root`, `syscheck` detectó inmediatamente la creación (`554`) y el cálculo del checksum (`550`), enviando el evento al Wazuh Manager. `wazuh-integratord` consultó la API de VirusTotal con el hash SHA-256 de EICAR y generó una alerta crítica (`87105`, nivel 12) reportando 65 motores positivos. Posteriormente, al añadir una línea de comentario (`echo >>`), el hash cambió a uno desconocido (`87103`) y al eliminarlo se registró el borrado (`553`).
- **¿Cómo se identificó?** Mediante monitoreo en tiempo real basado en `inotify` sobre `/root` y enriquecimiento automático de hashes en `wazuh-integratord`.
- **Consulta utilizada en el dashboard:**

```
agent.name: "linux-endpoint" and (rule.groups: "syscheck" or rule.groups: "virustotal")
```

- **Logs fuente revisados:** eventos de `syscheck` y `virustotal` en `/var/ossec/logs/alerts/alerts.json` e indice `wazuh-alerts-*` en Wazuh Dashboard.
- **Indicadores de compromiso (IOC):**

| Tipo | Valor |
|---|---|
| Archivo | `/root/eicar-test.txt` |
| Hash (SHA256) | 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f |
| Resultado VirusTotal | `65` motores antivirus detectaron el archivo como malicioso (regla `87105`, nivel 12) |

- **¿Hubo compromiso?** No. Se trató de una simulación controlada utilizando la cadena estándar inofensiva EICAR para verificar la cadena de detección FIM + inteligencia de amenazas.

## 7. Respuesta y mitigación

| Fase | Acción realizada |
|---|---|
| **Contención** | Validación de alerta de severidad alta (`nivel 12`) en SIEM; en operación real se habilita Active Response (`remove-threat` / script de cuarentena) ante coincidencias positivas de VirusTotal |
| **Erradicación** | Eliminación del archivo `/root/eicar-test.txt` ejecutada durante la prueba (`21:35:36`) y verificación de ausencia de copias |
| **Recuperación** | Confirmar que `/root` quedó en su estado original tras la prueba |
| **Prevención** | Extender `<directories realtime="yes">` a directorios críticos adicionales (`/etc, /usr/local/bin, /tmp, /var/www`) y combinar FIM con escaneo antimalware local |

## 8. Evaluación de la detección

- **Verdaderos positivos:** Detección en tiempo real (< 1 s) de creación, modificación y borrado en `/root`, más enriquecimiento positivo de VirusTotal (`87105`, nivel 12, 65 detecciones) en `5.05 s`.
- **Falsos positivos observados:** La descarga con `curl` generó dos eventos FIM consecutivos en 37 ms (`554` al crear el archivo vacío y `550` al escribir los 68 bytes), disparando primero una consulta a VirusTotal sobre el archivo vacío (`87104 - No positives found`) antes de la alerta real (`87105`).
La integración de VirusTotal también realizó consultas innecesarias ante la modificación a un hash desconocido (`87103`) y ante la regla `553` de eliminación (`87103`), consumiendo 4 peticiones de cuota API para un único ciclo de vida de archivo.
- **Brechas de detección:** Archivos creados fuera de rutas configuradas en `<directories>` no son monitoreados por `syscheck`; además, archivos maliciosos recién compilados o alterados (como ocurrió tras añadir el comentario en 4.2) cambian su hash y arrojan `No records in VirusTotal database (87103)`.
- **Mejoras propuestas:** Configurar `<rule_id>554,550</rule_id>` explícitamente en el bloque `<integration>` de VirusTotal (excluyendo `553`) para no desperdiciar cuota de API consultando archivos recién eliminados.
Habilitar respuesta activa automática ante alertas `87105` (nivel 12) para poner en cuarentena archivos confirmados como maliciosos sin intervención manual.

## 9. Evidencias

| Archivo | Descripción |
|---|---|
| `evidence/01-comandos-ejecucion.png` | Comandos de creación, modificación y eliminación del archivo de `/root/eicar-test.txt` con marcas de tiempo |
| `evidence/02-alertas-dashboard.png` | Alertas de FIM (`554, 550, 553`) y de VirusTotal (`87105, 87104, 87103`) en Wazuh Dashboard |
| `evidence/virustotal-respuesta.json` | Documento JSON de la alerta `87105` con el detalle de motores de VirusTotal (sin API key) |

## 10. Lecciones aprendidas

- La latencia de enriquecimiento externo con VirusTotal (`~5 segundos`) es lo suficientemente rápida para correlación en tiempo casi real, pero exige optimizar qué `rule_id` disparan la integración (`554 y 550`, omitiendo `553`) para proteger el límite de 4 peticiones/minuto del plan gratuito.
- Una mínima modificación sobre un binario o script altera por completo su hash SHA-256 y evade la detección por firma conocida en VirusTotal, lo que demuestra por qué FIM (`550` nivel 7) debe complementarse con análisis heurístico o de comportamiento.

## 11. Referencias

- [Wazuh - File Integrity Monitoring](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [Wazuh - VirusTotal integration](https://documentation.wazuh.com/current/user-manual/manager/manual-integration.html)
- [EICAR - Anti-Malware Testfile](https://www.eicar.org/download-anti-malware-testfile/)
- [MITRE ATT&CK - T1565.001: Stored Data Manipulation](https://attack.mitre.org/techniques/T1565/001/)