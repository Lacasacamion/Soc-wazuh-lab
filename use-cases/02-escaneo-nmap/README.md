# Caso de uso 02 - Escaneo de puertos con Nmap

## Ficha del caso

| Campo | Detalle |
|---|---|
| **ID** | UC-02 |
| **Nivel** | Básico |
| **Fecha de ejecución** | [AAAA-MM-DD] |
| **Táctica MITRE ATT&CK** | Reconnaissance (TA0043) / Discovery (TA0007) |
| **Técnica(s) MITRE ATT&CK** | [T1046 - Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| **Máquina atacante** | kali-attacker - 192.168.56.40 |
| **Máquina objetivo** | linux-endpoint - 192.168.56.30 |
| **Herramientas** | Nmap |
| **Reglas que detectan** | Suricata: reglas locales de escaneo interno (ver [05 - Troubleshooting, incidencia 5](../../docs/05-troubleshooting.md#5-supresión-de-alertas-internas-en-reglas-predeterminadas-de-suricata)) · Wazuh: alerta derivada de `eve.json` |
| **Resultado de la detección** | [Completar: Detectado / Detectado parcialmente / No detectado] |
| **Informe de incidente** | [IR-002](../../incident-reports/IR-002-escaneo-nmap.md) (crear solo si el hallazgo lo amerita; ver sección 7 de [06 - Guía de simulación](../../docs/06-guia-simulacion-validacion.md)) |

## 1. Objetivo

Validar que Suricata detecta un escaneo de puertos (TCP SYN y, opcionalmente, ICMP) ejecutado dentro de la misma subred del laboratorio, usando las reglas locales creadas específicamente para tráfico interno, y que esas alertas llegan correctamente a Wazuh a través de `eve.json`.

Este caso es, a la vez, la **prueba de validación** de la incidencia documentada en [05 - Troubleshooting](../../docs/05-troubleshooting.md): confirma que la solución aplicada (reglas locales para `HOME_NET → HOME_NET`) realmente funciona en la práctica.

## 2. Escenario

El atacante (`kali-attacker`), ya dentro de la red del laboratorio, realiza un reconocimiento activo de `linux-endpoint` para identificar qué puertos y servicios están disponibles antes de intentar explotarlos. Este es típicamente el paso previo a un ataque dirigido: en una intrusión real, el reconocimiento de red casi siempre precede a la explotación. Es un buen segundo caso porque pone a prueba la integración con Suricata y el ajuste específico que se hizo sobre las reglas comunitarias (que, por defecto, ignoran el tráfico interno).

## 3. Prerrequisitos

- [ ] Snapshot de las VMs tomado antes de la prueba (`pre-UC-02-AAAA-MM-DD`)
- [ ] Agente de `linux-endpoint` en estado **Active** en el dashboard
- [ ] Suricata activo en `linux-endpoint`: `sudo systemctl status suricata`
- [ ] Reglas locales cargadas y registradas en `rule-files` de `suricata.yaml` (ver [03 - Configuración, sección 8](../../docs/03-configuracion.md#8-suricata-reglas-locales))
- [ ] Confirmar que `suricata-update` no sobrescribió las reglas locales: `sudo suricata -T -c /etc/suricata/suricata.yaml -v` sin errores
- [ ] Modo promiscuo habilitado en el adaptador host-only de `linux-endpoint` en VirtualBox
- [ ] Hora sincronizada entre Kali y `linux-endpoint`

## 4. Ejecución del ataque

**Hora de inicio:** `[HH:MM:SS]` · **Hora de fin:** `[HH:MM:SS]`

### 4.1 Escaneo SYN de puertos comunes

```bash
sudo nmap -sS -p- --min-rate 1000 192.168.56.30
```

- `-sS`: escaneo SYN (semiabierto, el más común y el que suele activar las reglas de reconocimiento).
- `-p-`: escanea los 65535 puertos.
- `--min-rate 1000`: acelera el escaneo, generando un volumen de paquetes claramente anómalo en poco tiempo.

### 4.2 Detección de servicios y versión (opcional, amplía la superficie de evidencia)

```bash
sudo nmap -sV -sC -p 22,80 192.168.56.30
```

### 4.3 Barrido ICMP (opcional, para la regla de ICMP interno)

```bash
ping -c 10 192.168.56.30
```

**Resultado del ataque:** [Completar: lista de puertos abiertos encontrados, servicios identificados y si el escaneo se completó sin bloqueos]

> Evidencia: `evidence/01-nmap-ejecucion.png`

## 5. Detección

### 5.1 Alertas esperadas vs. observadas

| Fuente | Regla / Firma | ¿Se generó? | Observaciones |
|---|---|---|---|
| Suricata | Regla local - "Posible escaneo SYN interno" (SID propio, ver [03 - Configuración](../../docs/03-configuracion.md#8-suricata-reglas-locales)) | [Sí/No] | Verifica el SID real con `grep sid /var/lib/suricata/rules/local.rules` |
| Suricata | Regla local - "ICMP Echo interno" (si se ejecutó el paso 4.3) | [Sí/No] | |
| Wazuh | Regla derivada de `eve.json` que consume la alerta de Suricata | [Sí/No] | Verifica el ID real en el dashboard; puede variar según la versión del ruleset de Wazuh para Suricata |

> Como se documentó en el troubleshooting, las reglas **comunitarias** de Emerging Threats no deberían alertar aquí (tráfico `HOME_NET → HOME_NET`). Si llegara a aparecer alguna, es útil anotarlo como hallazgo adicional.

### 5.2 Tiempo de detección

- Inicio del escaneo: `[HH:MM:SS]`
- Primera alerta: `[HH:MM:SS]`
- **Tiempo hasta la detección:** [Completar]

> Evidencia: `evidence/02-alertas-dashboard.png`

## 6. Análisis

- **¿Qué ocurrió?** [Completar: resumen del volumen de paquetes, puertos objetivo, patrón temporal del escaneo]
- **¿Cómo se identificó?** [Completar: qué regla local disparó la alerta y por qué coincide con el patrón de un escaneo SYN]
- **Consulta utilizada en el dashboard:**

```
agent.name: "linux-endpoint" and data.srcip: "192.168.56.40"
```

- **Logs fuente revisados:** `/var/log/suricata/eve.json` en `linux-endpoint`.
- **Indicadores de compromiso (IOC):**

| Tipo | Valor |
|---|---|
| IP origen | 192.168.56.40 |
| Puertos objetivo | [Completar: rango o lista] |
| Patrón | Escaneo SYN de alta velocidad |

- **¿Hubo compromiso?** [Completar: normalmente no, un escaneo es reconocimiento, no explotación — pero confírmalo según lo observado]

## 7. Respuesta y mitigación

| Fase | Acción realizada |
|---|---|
| **Contención** | [Completar: por ejemplo, bloqueo de la IP origen a nivel de firewall tras el umbral de la regla] |
| **Erradicación** | No aplica (el reconocimiento por sí solo no deja artefactos que remover) |
| **Recuperación** | No aplica |
| **Prevención** | Limitar servicios expuestos al mínimo necesario; considerar un IDS/IPS en modo bloqueo para escaneos agresivos; segmentar la red para reducir la superficie visible desde un host comprometido |

## 8. Evaluación de la detección

- **Verdaderos positivos:** [Completar]
- **Falsos positivos observados:** [Completar: un escaneo ligero de un solo puerto podría no generar alerta si el `threshold` de la regla es alto — anota si fue el caso]
- **Brechas de detección:** [Completar: por ejemplo, un escaneo lento tipo `-T1`/`-T0` de Nmap probablemente evada el `threshold` configurado en la regla local; vale la pena probarlo como variante de este mismo caso]
- **Mejoras propuestas:** [Completar]

## 9. Evidencias

| Archivo | Descripción |
|---|---|
| `evidence/01-nmap-ejecucion.png` | Salida del escaneo de Nmap mostrando los puertos encontrados |
| `evidence/02-alertas-dashboard.png` | Alertas de Suricata/Wazuh generadas por el escaneo |
| `evidence/eve-json-extracto.json` | Extracto del evento de Suricata en `eve.json` correspondiente a la alerta |

## 10. Lecciones aprendidas

- [Completar tras ejecutar: por ejemplo, si el `threshold` definido en la regla local resultó adecuado, o si hubo que ajustarlo]
- [Completar: diferencia observada, si la hay, entre el escaneo `-sS` y el `-sV -sC` en cuanto a volumen de alertas]

## 11. Referencias

- [MITRE ATT&CK - T1046: Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- [Documentación de Nmap](https://nmap.org/book/man.html)
- [Suricata - Reglas y rule-files](https://docs.suricata.io/en/latest/rules/)