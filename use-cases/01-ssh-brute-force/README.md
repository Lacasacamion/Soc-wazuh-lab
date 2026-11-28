# Caso de uso 01 - Fuerza bruta SSH

## Ficha del caso

| Campo | Detalle |
|---|---|
| **ID** | UC-01 |
| **Nivel** | Básico |
| **Fecha de ejecución** | 2026-11-26 |
| **Táctica MITRE ATT&CK** | Credential Access (TA0006) |
| **Técnica(s) MITRE ATT&CK** | [T1110 - Brute Force](https://attack.mitre.org/techniques/T1110/) · [T1110.001 - Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| **Máquina atacante** | kali-attacker - 192.168.56.40 |
| **Máquina objetivo** | linux-endpoint - 192.168.56.30 (servicio SSH) |
| **Herramientas** | THC-Hydra v9.7 |
| **Reglas que detectan** | Wazuh: 5710, 5503, 5712 · Suricata: N/A (tráfico cifrado SSH) · Personalizadas: N/A |
| **Resultado de la detección** | Detectado |
| **Informe de incidente** | [IR-001](../../incident-reports/IR-001-ssh-brute-force.md) |

## 1. Objetivo

Validar que Wazuh detecta un ataque de fuerza bruta contra el servicio SSH del `linux-endpoint`, usando únicamente las reglas por defecto (sin reglas personalizadas), y medir el tiempo de detección.

## 2. Escenario

Un atacante en la misma red (`kali-attacker`) ha identificado que `linux-endpoint` expone el puerto 22. Sin conocer ninguna cuenta válida del sistema, intenta adivinar tanto el usuario como la contraseña probando un nombre de usuario que **no existe** (`usuario_inexistente`) contra una lista de 12 contraseñas comunes. Este escenario es representativo de un escaneo masivo automatizado (el tipo más común contra servidores SSH expuestos a internet), donde el atacante no tiene información previa sobre las cuentas reales del sistema. Sirve como primer caso porque usa reglas de Wazuh que ya vienen activas por defecto, sin necesitar configuración adicional.

## 3. Prerrequisitos

- [ ] Snapshot de las VMs tomado antes de la prueba (`pre-UC-01-AAAA-MM-DD`)
- [ ] Agente de `linux-endpoint` en estado **Active** en el dashboard
- [ ] Servicio SSH activo en `linux-endpoint`: `sudo systemctl status ssh`
- [ ] Confirmar que el usuario `usuario_inexistente` **no existe** en `linux-endpoint` (`id usuario_inexistente` debe devolver "no such user"), para que el ataque represente fielmente un intento contra una cuenta desconocida
- [ ] Hydra instalado en Kali (`sudo apt install hydra -y`, normalmente ya viene instalado)
- [ ] Hora sincronizada entre Kali y `linux-endpoint`

## 4. Ejecución del ataque

**Hora de inicio:** `23:46:46` · **Hora de fin:** `23:46:54`

### 4.1 Reconocimiento rápido (opcional, para justificar el objetivo)

```bash
nmap -p 22 -sV 192.168.56.30
```

### 4.2 Preparar la lista de contraseñas

```bash
printf "123456\npassword\nadmin123\nroot\nqwerty\n12345678\nletmein\nwelcome\nmonkey\ndragon\nmaster\npass1234\n" > /tmp/passwords-uc01.txt
```

12 contraseñas comunes, sin incluir ninguna válida en el sistema (el usuario tampoco existe), para forzar el agotamiento completo de la lista y observar el patrón de fuerza bruta de principio a fin.

### 4.3 Lanzar el ataque con Hydra

```bash
hydra -l usuario_inexistente -P /tmp/passwords-uc01.txt ssh://192.168.56.30 -t 4 -V
```

- `-l usuario_inexistente`: usuario objetivo (inexistente en el sistema).
- `-P passwords-uc01.txt`: lista de 12 contraseñas.
- `-t 4`: 4 intentos en paralelo (un valor bajo evita saturar la VM del laboratorio).
- `-V`: muestra cada intento en pantalla (útil para la evidencia).

**Resultado del ataque:** los 12 intentos fueron rechazados por `sshd`. Hydra finalizó sin encontrar ninguna credencial válida (`0 valid passwords found`), resultado esperado al tratarse de un usuario inexistente.

> Evidencia: `evidence/01-hydra-ejecucion.png`

## 5. Detección

### 5.1 Alertas esperadas vs. observadas

| Fuente | Regla / Firma | Nivel | ¿Se generó? | Observaciones |
|---|---|---|---|---|
| Wazuh | 5710 - sshd: Attempt to login using a non-existent user | 5 | Sí | Una alerta por cada uno de los 12 intentos fallidos |
| Wazuh | 5503 - PAM: User login failed | 5 | Sí | Registrado en paralelo por el módulo PAM de Linux ante cada fallo de autenticación |
| Wazuh | 5712 - sshd: brute force trying to get access to the system. Non existent user. | 10 | Sí | Regla de correlación; confirma el patrón de ataque |
| Wazuh | 5715 - sshd: autenticación exitosa | 3 | No | No se generó: ningún intento tuvo éxito (usuario inexistente) |

### 5.2 Tiempo de detección

- Inicio del ataque: `23:46:46`
- Primera alerta (intento fallido): `23:46:52.127`
- Alerta de correlación (fuerza bruta): `23:46:54.095`
- **Tiempo hasta la detección:** ~6 segundos (primera alerta individual) / ~8 segundos (alerta de correlación de fuerza bruta)

> Evidencia: `evidence/02-alertas-dashboard.png`

## 6. Análisis

- **¿Qué ocurrió?** Desde la dirección IP 192.168.56.40 se realizaron 12 intentos consecutivos de inicio de sesión SSH, en un lapso de 8 segundos, contra el usuario `usuario_inexistente` en `linux-endpoint` (192.168.56.30). Al no existir esa cuenta en el sistema, los 12 intentos fueron rechazados.
- **¿Cómo se identificó?** Mediante los eventos de autenticación fallida de sshd (5710) y PAM (5503), consolidados en la alerta de correlación 5712 (nivel 10) en el módulo Threat Hunting de Wazuh.
- **Consulta utilizada en el dashboard:**

```
agent.name: "linux-endpoint" and data.srcip: "192.168.56.40"
rule.id: 5712
```

- **Logs fuente revisados:** `/var/log/auth.log` en `linux-endpoint`.
- **Indicadores de compromiso (IOC):**

| Tipo | Valor |
|---|---|
| IP origen | 192.168.56.40 |
| Usuario objetivo | usuario_inexistente |
| Servicio | 22/tcp (sshd) |

- **¿Hubo compromiso?** No. Todos los intentos fueron rechazados por el demonio SSH y PAM; no existió inicio de sesión exitoso ni ejecución posterior de comandos.

## 7. Respuesta y mitigación

| Fase | Acción realizada |
|---|---|
| **Contención** | Recomendada: bloqueo de la IP de origen mediante Active Response (firewall-drop / iptables, ~180 s) ante la regla 5712. **No ejecutada en esta corrida**; queda pendiente como siguiente iteración del caso. |
| **Erradicación** | No requerida: no hubo cuenta comprometida ni persistencia, al tratarse de un usuario inexistente. |
| **Recuperación** | No aplica, al no haberse alterado el estado del sistema. |
| **Prevención** | Deshabilitar acceso remoto de root, restringir autenticación por contraseña en favor de llaves SSH y limitar el acceso al puerto 22 por segmento administrativo. |

## 8. Evaluación de la detección

- **Verdaderos positivos:** tanto los intentos individuales (5710, 5503) como la correlación de fuerza bruta (5712) se detectaron con precisión y baja latencia (~8 s).
- **Falsos positivos observados:** ninguno durante la ventana de ejecución.
- **Brechas de detección:** si el ataque se ejecuta contra un usuario **válido** del sistema en lugar de uno inexistente, no se dispara la regla 5712, sino la pareja 5760 (fallo individual) y 5763 (fuerza bruta) — queda pendiente como UC-01b para comparar ambos comportamientos. Asimismo, un ataque lento (con pausas entre intentos) evadiría la ventana temporal por defecto de la regla 5712.
- **Mejoras propuestas:** configurar y probar Active Response (firewall-drop) cubriendo tanto 5712 como 5763, y evaluar una regla personalizada con mayor ventana temporal para detectar intentos distribuidos o lentos.

## 9. Evidencias

| Archivo | Descripción |
|---|---|
| `evidence/01-hydra-ejecucion.png` | Ejecución de Hydra desde Kali mostrando el agotamiento de la lista sin credenciales válidas |
| `evidence/02-alertas-dashboard.png` | Alertas de fuerza bruta SSH en el dashboard de Wazuh |
| `evidence/alerta-5712-uc01.json` | Documento JSON exportado de la alerta de correlación 5712 |

## 10. Lecciones aprendidas

- Wazuh diferencia explícitamente los ataques de fuerza bruta contra usuarios inexistentes (5710 → 5712) de aquellos dirigidos a cuentas existentes (5760 → 5763), detalle clave al diseñar reglas de respuesta automática.
- Sincronizar el reloj entre atacante, endpoint y SIEM (UTC-5) permite medir latencias de detección al segundo y reconstruir la línea temporal sin ambigüedades.

## 11. Referencias

- [MITRE ATT&CK - T1110: Brute Force](https://attack.mitre.org/techniques/T1110/)
- [Documentación de Hydra](https://github.com/vanhauser-thc/thc-hydra)
- [Wazuh - Reglas SSH por defecto](https://documentation.wazuh.com/current/user-manual/ruleset/rules/sshd_rules.html)