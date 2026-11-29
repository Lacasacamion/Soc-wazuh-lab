# Caso de uso 02 - Escaneo de puertos con Nmap

## Ficha del caso

| Campo | Detalle |
|---|---|
| **ID** | UC-02 |
| **Nivel** | Básico |
| **Fecha de ejecución** | 2026-11-28 |
| **Táctica MITRE ATT&CK** | Discovery (TA0007) |
| **Técnica(s) MITRE ATT&CK** | [T1046 - Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| **Máquina atacante** | kali-attacker - 192.168.56.40 |
| **Máquina objetivo** | linux-endpoint - 192.168.56.30 |
| **Herramientas** | Nmap |
| **Reglas que detectan** | Suricata: SIDs locales `9000001`, `9000002`, `9999991`, `9999992` · Wazuh: ingesta de `eve.json` (grupo `suricata`) |
| **Resultado de la detección** | Detectado |
| **Informe de incidente** | No requerido |

## 1. Objetivo

Validar que Suricata detecta un escaneo de puertos TCP SYN y un barrido ICMP ejecutados dentro de la misma subred interna del laboratorio (`HOME_NET → HOME_NET`), usando las reglas locales creadas específicamente para tráfico interno, y que esas alertas llegan e indexan correctamente en Wazuh a través de `/var/log/suricata/eve.json`.

Este caso valida en la práctica la solución aplicada a la supresión de alertas internas documentada en [05 - Troubleshooting](../../docs/05-troubleshooting.md).

## 2. Escenario

El atacante (`kali-attacker`, `192.168.56.40`), ubicado dentro de la red interna del laboratorio (`192.168.56.0/24`), ejecuta un reconocimiento activo contra `linux-endpoint` (`192.168.56.30`) para descubrir puertos abiertos, versiones de servicios y disponibilidad del host antes de intentar una fase de explotación.
## 3. Prerrequisitos

- [ ] Snapshot de las VMs tomado antes de la prueba (`pre-UC-02-AAAA-MM-DD`)
- [ ] Agente de `linux-endpoint` en estado **Active** en el dashboard
- [ ] Suricata activo en `linux-endpoint`: `sudo systemctl status suricata`
- [ ] Reglas locales cargadas y registradas en `rule-files` de `suricata.yaml` (ver [03 - Configuración, sección 8](../../docs/03-configuracion.md#8-suricata-reglas-locales))
- [ ] Confirmar que `suricata-update` no sobrescribió las reglas locales: `sudo suricata -T -c /etc/suricata/suricata.yaml -v` sin errores
- [ ] Modo promiscuo habilitado en el adaptador host-only de `linux-endpoint` en VirtualBox
- [ ] Hora sincronizada entre Kali y `linux-endpoint`

## 4. Ejecución del ataque

**Ventana de ejecuciones:**
- **Corrida 1 (escaneo SYN completo):** inicio `16:46:27` · fin `16:46:45` (`17.75 s`)
- **Corrida 2 (enumeración de versiones + ICMP):** inicio `16:52:49` · fin `16:53:00`
- **Corrida 3 (verificación de captura en `eve.json`):** inicio `16:54:19`

### 4.1 Corrida 1 — Escaneo SYN de puertos comunes

```bash
date; sudo nmap -sS -p- --min-rate 1000 192.168.56.30; date
```

- `-sS`: escaneo TCP SYN semiabierto.
- `-p-`: escanea los 65535 puertos.
- `--min-rate 1000`: tasa mínima de 1,000 paquetes por segundo.

### 4.2 Corrida 2 — Detección de servicios, versiones y barrido ICMP

```bash
date; sudo nmap -sV -sC -p 22,80 192.168.56.30; ping -c 10 192.168.56.30; date
```

### 4.2 Corrida 2 — Detección de servicios, versiones y barrido ICMP

```bash
date; sudo nmap -sS -p- --min-rate 1000 192.168.56.30; date
```
Re-ejecución inmediata del barrido SYN tras confirmar la interfaz enp0s8 en suricata.yaml, generando los registros capturados a partir de las 16:54:19.676845-0500 en /var/log/suricata/eve.json.

**Resultado del ataque:** Nmap completó el escaneo de 65,535 puertos en 17.75 segundos identificando únicamente el puerto 22/tcp abierto (OpenSSH 8.9p1 Ubuntu 3ubuntu0.18) y 65534 puertos cerrados (reset). El barrido ICMP completó 10 de 10 paquetes sin pérdida (0% packet loss).

> Evidencia: `evidence/01-nmap-ejecucion.png`

## 5. Detección

### 5.1 Alertas esperadas vs. observadas

| Fuente | Regla / Firma | ¿Se generó? | Observaciones |
|---|---|---|---|
| Suricata | sid:9000001 - LAB - Posible escaneo SYN interno | Sí |4,367 alertas (threshold: type threshold, track by_src, count 15, seconds 5) |
| Suricata | sid:9999991 - ET SCAN Possible Nmap SYN Scan Detected | Sí | 3 alertas consolidadas durante el escaneo SYN |
| Suricata | sid:9000002 - LAB - Ping ICMP interno detectado | Sí | 10 alertas (1 por cada paquete ICMP Echo Request de ping -c 10) |
| Suricata | sid:9999992 - SURICATA IDS - Ping ICMP detectado en laboratorio | Sí | 10 alertas (firma duplicada de laboratorio activa en reglas) |
| Wazuh | Ingesta de eve.json (grupo suricata) | Sí | 4,390 eventos indexados en Wazuh Threat Hunting para data.src_ip: "192.168.56.40" |

### 5.2 Tiempo de detección

- **Inicio de la corrida verificada (nmap -sS):** 16:54:19
- **Primera alerta registrada en Suricata (eve.json)**: `16:54:19.676845-0500` (sid:9999991) y `16:54:19.677948-0500` (sid:9000001)
- **Tiempo hasta la detección**: Detección en tiempo real (< 1 segundo en Suricata e indexación inmediata en Wazuh Dashboard)

> Evidencia: `evidence/02-alertas-dashboard.png`

## 6. Análisis

- **¿Qué ocurrió?** Desde 192.168.56.40 se lanzó un escaneo TCP SYN de alta velocidad (--min-rate 1000) contra todos los puertos de 192.168.56.30, seguido de enumeración de versiones (-sV -sC) sobre los puertos 22 y 80 y un barrido ICMP de 10 paquetes.
- **¿Cómo se identificó?** Suricata inspeccionó el tráfico en la interfaz enp0s8, activando la regla local sid:9000001 al superarse el umbral de 15 paquetes SYN en 5 segundos desde el mismo origen, y envió las alertas en formato JSON (eve.json) hacia el Wazuh Manager.
- **Consulta utilizada en el dashboard:**

```
agent.name: "linux-endpoint" and data.src_ip: "192.168.56.40"
```

- **Logs fuente revisados:** `/var/log/suricata/eve.json` en `linux-endpoint`.
- **Indicadores de compromiso (IOC):**

| Tipo | Valor |
|---|---|
| IP origen | 192.168.56.40 |
| Puertos objetivo | 1-65535/tcp (servicio expuesto identificado: 22/tcp) |
| Patrón | Ráfaga de paquetes TCP SYN (flags:S) desde puerto origen 42503 a múltiples puertos destino y 10 sondas ICMP Echo Request |

- **¿Hubo compromiso?** No. La actividad corresponde exclusivamente a reconocimiento activo (T1046) sin intentos de autenticación ni explotación.

## 7. Respuesta y mitigación

| Fase | Acción realizada |
|---|---|
| **Contención** | Monitoreo y correlación en SIEM; en un entorno productivo puede enlazarse la alerta de Suricata con Active Response (firewall-drop) para bloquear escaneos agresivos |
| **Erradicación** | No aplica (el reconocimiento por sí solo no deja artefactos que remover) |
| **Recuperación** | No aplica |
| **Prevención** | Reducir superficie de exposición dejando solo 22/tcp accesible desde subredes administrativas mediante firewall (ufw/iptables) y ajustar el umbral de alertas de Suricata para evitar saturación del SIEM |

## 8. Evaluación de la detección

- **Verdaderos positivos:** Suricata y Wazuh detectaron con precisión el escaneo SYN interno (sid:9000001 y 9999991) y el barrido ICMP (sid:9000002 y 9999992) en menos de 1 segundo.
- **Falsos positivos observados:** generó 4,367 alertas en un solo barrido -p- debido a que threshold: type threshold en Suricata emite una alerta por cada paquete coincidente una vez superado el umbral de 15 dentro de 5 segundos.

Existen reglas ICMP redundantes (sid:9000002 y sid:9999992) que duplicaron las 10 alertas de ping (20 eventos en total).
- **Brechas de detección:** Un escaneo sigiloso y lento (nmap -T0 o -T1, menos de 15 paquetes cada 5 segundos) evadiría el umbral actual de sid:9000001.
- **Mejoras propuestas:** * Cambiar type threshold por type limit (o type both) en sid:9000001 para emitir una única alerta consolidada cada 60 segundos por IP origen y evitar fatiga de alertas.
Eliminar las reglas duplicadas sid:9999991 y sid:9999992 dejando únicamente las firmas canónicas 9000001 y 9000002 en local.rules.



## 9. Evidencias

| Archivo | Descripción |
|---|---|
| `evidence/01-nmap-ejecucion.png` | Salida del escaneo de Nmap mostrando los puertos encontrados |
| `evidence/02-alertas-dashboard.png` | Alertas de Suricata/Wazuh generadas por el escaneo |
| `evidence/eve-json-extracto.json` | Extracto del evento de Suricata en `eve.json` correspondiente a la alerta |

## 10. Lecciones aprendidas

- En Suricata, type threshold alerta por cada paquete posterior al umbral dentro de la ventana temporal, mientras que type both o type limit consolidan la detección; elegir el modificador correcto evita inundar el índice de Wazuh con miles de eventos redundantes.
- Mantener el servicio NTP activo en todas las VMs (timedatectl set-ntp true) garantiza que las mediciones de latencia entre atacante, sensor IDS y SIEM sean auditables al segundo.

## 11. Referencias

- [MITRE ATT&CK - T1046: Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- [Documentación de Nmap](https://nmap.org/book/man.html)
- [Suricata - Reglas y rule-files](https://docs.suricata.io/en/latest/rules/)