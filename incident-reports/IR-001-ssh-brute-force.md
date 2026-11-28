# IR-001 - Intento de fuerza bruta SSH contra linux-endpoint

## 1. Datos generales

| Campo | Detalle |
|---|---|
| **ID del incidente** | IR-001 |
| **Caso de uso relacionado** | [UC-01](../use-cases/01-ssh-brute-force/README.md) |
| **Fecha y hora de detección** | 2026-11-26 23:46:52 (UTC-5) |
| **Fecha y hora de cierre** | 2026-11-26 23:50:00 (UTC-5, estimado) |
| **Analista** | Jose Luis Chavez Gave |
| **Severidad** | Baja |
| **Estado** | Cerrado |
| **Categoría** | Acceso no autorizado (intento) — Credential Access |
| **Técnicas MITRE ATT&CK** | [T1110 - Brute Force](https://attack.mitre.org/techniques/T1110/) · [T1110.001 - Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| **Activos afectados** | linux-endpoint (192.168.56.30) — servicio SSH (puerto 22) |

## 2. Resumen ejecutivo

El 26 de noviembre de 2026 se detectó un ataque de fuerza bruta contra el servicio SSH de `linux-endpoint`, originado desde la IP 192.168.56.40. El atacante realizó 12 intentos de autenticación consecutivos contra un nombre de usuario inexistente en el sistema, usando una lista de contraseñas comunes. Todos los intentos fueron rechazados por el servicio SSH; no se logró acceso no autorizado ni se comprometió ninguna cuenta. Wazuh detectó el patrón en aproximadamente 8 segundos mediante sus reglas por defecto, sin necesitar reglas personalizadas. No se requieren acciones de erradicación ni recuperación. Se recomienda implementar una respuesta automática (bloqueo de IP) para incidentes similares en el futuro.

## 3. Línea de tiempo

| Hora (UTC-5) | Evento | Fuente |
|---|---|---|
| 23:46:46 | Inicio del ataque de fuerza bruta (primer intento de Hydra) | Terminal del atacante (kali-attacker) |
| 23:46:52.127 | Primera alerta individual de autenticación fallida (regla 5710) | Wazuh |
| 23:46:54 | Fin del ataque (último de los 12 intentos) | Terminal del atacante |
| 23:46:54.095 | Alerta de correlación de fuerza bruta (regla 5712) | Wazuh |
| 23:47:00 (aprox.) | Inicio del análisis por parte del analista | - |
| 23:50:00 (aprox.) | Cierre del incidente: sin compromiso confirmado, sin acciones de erradicación pendientes | - |

## 4. Detección

- **Cómo se detectó:** alertas automáticas generadas por Wazuh a partir de los logs de `sshd` y del módulo PAM del endpoint Linux, consolidadas en una regla de correlación de fuerza bruta.
- **Reglas disparadas:**

| Fuente | ID | Descripción | Nivel |
|---|---|---|---|
| Wazuh | 5710 | sshd: Attempt to login using a non-existent user | 5 |
| Wazuh | 5503 | PAM: User login failed | 5 |
| Wazuh | 5712 | sshd: brute force trying to get access to the system. Non existent user. | 10 |

## 5. Análisis técnico

### 5.1 Descripción de la actividad

Desde la IP 192.168.56.40 (máquina atacante del laboratorio, Kali Linux) se ejecutó la herramienta THC-Hydra v9.7 contra el servicio SSH (puerto 22) de `linux-endpoint` (192.168.56.30). El ataque probó el nombre de usuario `usuario_inexistente` — que no existe en el sistema objetivo — contra una lista de 12 contraseñas comunes (`123456`, `password`, `admin123`, `root`, `qwerty`, `12345678`, `letmein`, `welcome`, `monkey`, `dragon`, `master`, `pass1234`). Los 12 intentos se ejecutaron en una ventana de 8 segundos y fueron rechazados uno a uno por `sshd`, ya que el nombre de usuario no corresponde a ninguna cuenta del sistema.

### 5.2 Evidencia

```
# Extracto representativo de /var/log/auth.log en linux-endpoint
linux-endpoint@linux-endpoint:~$ sudo grep "usuario_inexistente" /var/log/auth.log | grep "Nov 26 23:46"
Nov 26 23:46:50 linux-endpoint sshd[1925]: Invalid user usuario_inexistente from 192.168.56.40 port 50548
Nov 26 23:46:50 linux-endpoint sshd[1925]: Disconnected from invalid user usuario_inexistente 192.168.56.40 port 50548 [preauth]
Nov 26 23:46:50 linux-endpoint sshd[1930]: Invalid user usuario_inexistente from 192.168.56.40 port 50582
Nov 26 23:46:50 linux-endpoint sshd[1929]: Invalid user usuario_inexistente from 192.168.56.40 port 50574
Nov 26 23:46:50 linux-endpoint sshd[1927]: Invalid user usuario_inexistente from 192.168.56.40 port 50550
Nov 26 23:46:50 linux-endpoint sshd[1928]: Invalid user usuario_inexistente from 192.168.56.40 port 50560
Nov 26 23:46:52 linux-endpoint sshd[1929]: Failed password for invalid user usuario_inexistente from 192.168.56.40 port 50574 ssh2
Nov 26 23:46:52 linux-endpoint sshd[1930]: Failed password for invalid user usuario_inexistente from 192.168.56.40 port 50582 ssh2
Nov 26 23:46:52 linux-endpoint sshd[1928]: Failed password for invalid user usuario_inexistente from 192.168.56.40 port 50560 ssh2
Nov 26 23:46:52 linux-endpoint sshd[1927]: Failed password for invalid user usuario_inexistente from 192.168.56.40 port 50550 ssh2
Nov 26 23:46:56 linux-endpoint sshd[1930]: Failed password for invalid user usuario_inexistente from 192.168.56.40 port 50582 ssh2
Nov 26 23:46:56 linux-endpoint sshd[1929]: Failed password for invalid user usuario_inexistente from 192.168.56.40 port 50574 ssh2
Nov 26 23:46:56 linux-endpoint sshd[1928]: Failed password for invalid user usuario_inexistente from 192.168.56.40 port 50560 ssh2
Nov 26 23:46:56 linux-endpoint sshd[1927]: Failed password for invalid user usuario_inexistente from 192.168.56.40 port 50550 ssh2
Nov 26 23:46:58 linux-endpoint sshd[1930]: Failed password for invalid user usuario_inexistente from 192.168.56.40 port 50582 ssh2
Nov 26 23:46:58 linux-endpoint sshd[1929]: Failed password for invalid user usuario_inexistente from 192.168.56.40 port 50574 ssh2
Nov 26 23:46:58 linux-endpoint sshd[1928]: Failed password for invalid user usuario_inexistente from 192.168.56.40 port 50560 ssh2
Nov 26 23:46:58 linux-endpoint sshd[1927]: Failed password for invalid user usuario_inexistente from 192.168.56.40 port 50550 ssh2
Nov 26 23:46:58 linux-endpoint sshd[1930]: Connection closed by invalid user usuario_inexistente 192.168.56.40 port 50582 [preauth]
Nov 26 23:46:58 linux-endpoint sshd[1929]: Connection closed by invalid user usuario_inexistente 192.168.56.40 port 50574 [preauth]
Nov 26 23:46:58 linux-endpoint sshd[1928]: Connection closed by invalid user usuario_inexistente 192.168.56.40 port 50560 [preauth]
Nov 26 23:46:58 linux-endpoint sshd[1927]: Connection closed by invalid user usuario_inexistente 192.168.56.40 port 50550 [preauth]
```

> Ver evidencia completa en [UC-01, sección 9](../use-cases/01-ssh-brute-force/README.md#9-evidencias): `evidence/01-hydra-ejecucion.png`, `evidence/02-alertas-dashboard.png`, `evidence/alerta-5712-uc01.json`.

### 5.3 Indicadores de compromiso (IOC)

| Tipo | Valor | Contexto |
|---|---|---|
| IP origen | 192.168.56.40 | Máquina atacante del laboratorio (Kali Linux) |
| Usuario objetivo | usuario_inexistente | No existe en `linux-endpoint`; descarta ataque dirigido con información previa |
| Servicio | 22/tcp (sshd) | Único servicio afectado |
| Herramienta identificada | THC-Hydra v9.7 | Inferido por el patrón de intentos (velocidad y repetición uniforme) |

### 5.4 Alcance e impacto

- **Sistemas afectados:** únicamente `linux-endpoint`, servicio SSH. No se observó actividad posterior en otros activos del laboratorio.
- **Datos o cuentas comprometidas:** no. Ningún intento de autenticación tuvo éxito (la regla 5715 de login exitoso no se generó).
- **Impacto en confidencialidad, integridad y disponibilidad:** nulo. No hubo acceso, modificación de datos ni afectación al servicio; `sshd` continuó operativo con normalidad durante y después del ataque.

### 5.5 Causa raíz

El servicio SSH de `linux-endpoint` está expuesto en la red del laboratorio sin restricciones de origen ni control de intentos fallidos (no hay `fail2ban`, `iptables` con límite de tasa, ni Active Response configurado), lo que permite a cualquier host de la red intentar autenticarse sin restricción de velocidad ni bloqueo tras fallos repetidos.

## 6. Contención, erradicación y recuperación

| Fase | Acción | Hora | Resultado |
|---|---|---|---|
| **Contención** | No se aplicó bloqueo activo durante esta corrida; se identificó la IP de origen para una eventual regla de firewall | 23:47:00 (aprox.) | IP 192.168.56.40 identificada; sin bloqueo aplicado |
| **Erradicación** | No aplica: no hubo compromiso de ninguna cuenta ni artefacto malicioso que remover | - | No requerida |
| **Recuperación** | No aplica: el servicio no se vio afectado en ningún momento | - | No requerida |

## 7. Recomendaciones

| Prioridad | Recomendación | Responsable | Estado |
|---|---|---|---|
| Alta | Configurar Active Response en Wazuh (`firewall-drop`) para bloquear automáticamente la IP de origen ante la regla 5712 (y su equivalente 5763 para usuarios válidos) | Analista / Administrador del laboratorio | Pendiente |
| Media | Restringir el acceso SSH a `linux-endpoint` solo desde IPs administrativas conocidas, mediante reglas de firewall | Administrador del laboratorio | Pendiente |
| Media | Migrar la autenticación SSH de contraseña a llaves públicas, deshabilitando `PasswordAuthentication` | Administrador del laboratorio | Pendiente |
| Baja | Ejecutar una segunda corrida del caso (UC-01b) contra un usuario válido del sistema, para comparar el comportamiento de las reglas 5760/5763 frente a 5710/5712 | Analista | Pendiente |

## 8. Mejoras de detección

- **Brechas encontradas:** las reglas por defecto detectaron correctamente el patrón contra un usuario inexistente, pero no se ha validado aún su comportamiento equivalente contra una cuenta válida (reglas 5760/5763), ni su resistencia ante un ataque de fuerza bruta lento (intentos espaciados en el tiempo, que podrían no acumular dentro de la ventana de correlación por defecto).
- **Reglas nuevas o ajustes:** no fue necesario crear reglas personalizadas para este caso. Se recomienda evaluar una regla con ventana temporal ampliada para detectar fuerza bruta distribuida o de baja frecuencia (ver `detections/custom-rules/` del repositorio, pendiente de implementar).

## 9. Lecciones aprendidas

- Las reglas por defecto de Wazuh ya cubren el escenario más común de fuerza bruta SSH sin necesitar configuración adicional, lo que confirma el valor de un SIEM bien desplegado incluso antes de personalizar reglas.
- La distinción entre usuario inexistente (5710/5712) y usuario válido (5760/5763) en el ruleset de Wazuh es un detalle operativo importante: una regla de respuesta automática que solo cubra una de las dos rutas dejaría una brecha de contención.
- Mantener los relojes sincronizados entre todas las máquinas del laboratorio fue clave para poder calcular el tiempo de detección con precisión de milisegundos.

## 10. Anexos

- Caso de uso completo con evidencia: [UC-01 - Fuerza bruta SSH](../use-cases/01-ssh-brute-force/README.md)
- [MITRE ATT&CK - T1110: Brute Force](https://attack.mitre.org/techniques/T1110/)
- [Wazuh - Reglas SSH por defecto](https://documentation.wazuh.com/current/user-manual/ruleset/rules/sshd_rules.html)

---
