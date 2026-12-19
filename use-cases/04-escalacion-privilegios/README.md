# Caso de uso 06 - Escalación de privilegios mediante abuso de sudo (NOPASSWD)

## Ficha del caso

| Campo | Detalle |
|---|---|
| **ID** | UC-06 |
| **Nivel** | Intermedio |
| **Fecha de ejecución** | 2026-12-07 |
| **Táctica MITRE ATT&CK** | Privilege Escalation (TA0004) |
| **Técnica(s) MITRE ATT&CK** | [T1548.003 - Abuse Elevation Control Mechanism: Sudo and Sudo Caching](https://attack.mitre.org/techniques/T1548/003/) |
| **Máquina objetivo** | linux-endpoint - 192.168.56.30 |
| **Herramientas** | `sudo`, `/etc/sudoers.d/`, `/usr/bin/find` con `NOPASSWD`, `/var/log/auth.log` |
| **Reglas que detectan** | Wazuh: `5402` (Successful sudo to ROOT executed, nivel 3), `5501` (PAM: Login session opened, nivel 3), `5502` (PAM: Login session closed, nivel 3) |
| **Resultado de la detección** | Detectado |
| **Informe de incidente** | IR-002 |

## 1. Objetivo

Validar que Wazuh detecta en tiempo real la enumeración de permisos `sudo` y la escalación de privilegios local desde una cuenta de usuario estándar (`linux-endpoint`) hacia `root` mediante el abuso de una entrada `NOPASSWD` mal configurada en `/etc/sudoers.d/`, correlacionando los registros de `/var/log/auth.log` con las alertas del SIEM.

## 2. Escenario

Un atacante que ha obtenido acceso inicial a `linux-endpoint` (`192.168.56.30`) bajo el contexto de un usuario sin privilegios (`linux-endpoint`) enumera sus permisos `sudo` (`sudo -l`). Al descubrir que el administrador habilitó la ejecución sin contraseña (`NOPASSWD`) sobre `/usr/bin/find`, explota su capacidad de ejecutar subprocesos (`-exec /bin/bash -p`) para obtener una shell interactiva como `root` (`uid=0`), leer `/etc/shadow` y dejar evidencia en los registros de autenticación del sistema.

## 3. Prerrequisitos

- [ ] Snapshot de las VMs tomado antes de la prueba (`pre-UC-06-AAAA-MM-DD`)
- [ ] Agente de `linux-endpoint` en estado **Active** en el Wazuh Dashboard
- [ ] Recolección de `/var/log/auth.log` activa en el agente de `linux-endpoint` (validada previamente en UC-01)
- [ ] Mala configuración controlada aplicada en `/etc/sudoers.d/lab-privesc` (con sintaxis validada vía `visudo -cf`) y plan de reversión listo para eliminarla al finalizar
- [ ] Relojes sincronizados entre `linux-endpoint` y `wazuh-server` (`America/Lima`, `UTC-5`)

## 4. Ejecución del ataque

**Hora de inicio (explotación):** `13:41:03` · **Hora de fin (cierre de shell elevada):** `13:41:40`

### 4.1 Preparación controlada de la mala configuración (fase de laboratorio)

Como administrador (`13:33:53` – `13:34:13`), se crea una regla temporal en `/etc/sudoers.d/lab-privesc` que permite al usuario `linux-endpoint` ejecutar `/usr/bin/find` como `root` sin contraseña:

```bash
echo "linux-endpoint ALL=(root) NOPASSWD: /usr/bin/find" | sudo tee /etc/sudoers.d/lab-privesc
sudo chmod 440 /etc/sudoers.d/lab-privesc
sudo visudo -cf /etc/sudoers.d/lab-privesc
```

### 4.2 Enumeración de permisos y explotación (perspectiva del atacante)

Desde la sesión del usuario estándar `linux-endpoint`:

```bash
date
id
sudo -l
sudo /usr/bin/find . -exec /bin/bash -p \; -quit
```

Dentro de la shell elevada obtenida:

```bash
id
whoami
head -n 3 /etc/shadow
exit
date
```

**Resultado del ataque:** El usuario `linux-endpoint (uid=1000)` escaló a `uid=0(root)` sin que el sistema solicitara contraseña, accedió a los hashes de `/etc/shadow` y mantuvo la sesión elevada durante `37 segundos (13:41:03 a 13:41:40)`. Posteriormente `(13:42:25)`, se eliminó `/etc/sudoers.d/lab-privesc` para restaurar el estado seguro del equipo.

> Evidencia: `evidence/01-privesc-ejecucion.png`

## 5. Detección

### 5.1 Alertas esperadas vs. observadas

| Fuente | Regla / Evento | Nivel | ¿Se generó? | Observaciones |
|---|---|---|---|---|
| Wazuh | `5402` - Successful sudo to ROOT executed | 3 | Sí | Disparada a las `13:41:05.240` al ejecutar `/usr/bin/find . -exec /bin/bash -p ; -quit` como `root` (también registrada en las tareas de preparación y limpieza) |
| Wazuh | `5501` - PAM: Login session opened | 3 | Sí | Apertura de sesión PAM para `root(uid=0)` por `linux-endpoint(uid=1000)` a las `13:41:05.240` |
| Wazuh | `5502` - PAM: Login session closed | 3 | Sí | Cierre de sesión PAM para `root` a las `13:41:41.250` tras ejecutar `exit` (`36.01 s` entre apertura y cierre en SIEM) |
| Wazuh (FIM) | `554` / `550` - Creación/modificación en `/etc/sudoers.d/lab-privesc` | 5 / 7 | No | `/etc/sudoers.d` no está incluido en `<directories realtime="yes">` (alcance FIM limitado a `/root` en UC-03) |

### 5.2 Tiempo de detección

- Ejecución del comando de escalación (`sudo /usr/bin/find ...`): `13:41:03`
- Primera alerta registrada en Wazuh (`5402 y 5501`): `13:41:05.240`
- **Tiempo hasta la detección:** 2.24 segundos desde el registro en `/var/log/auth.log `hasta la indexación en Wazuh Dashboard
- **Tiempo hasta la detección:** 2.24 segundos desde el registro en `/var/log/auth.log hasta la indexación en Wazuh Dashboard

> Evidencia: `evidence/02-alertas-dashboard.png`

## 6. Análisis

- **¿Qué ocurrió?** El usuario `linux-endpoint` ejecutó `/usr/bin/find` mediante `sudo` aprovechando la directiva `NOPASSWD` configurada en `/etc/sudoers.d/lab-privesc`, invocando `/bin/bash -p` para obtener una shell interactiva como `root` y consultar `/etc/shadow`.
- **¿Cómo se identificó?** Los decodificadores `sudo` y `pam` de Wazuh procesaron las líneas de `/var/log/auth.log`, disparando de forma simultánea la regla `5402` (que captura `TTY=pts/0`, `PWD=/home/linux-endpoint`, `USER=root` y el argumento exacto `-exec /bin/bash -p ; -quit`) y la regla `5501` de apertura de sesión PAM.
- **Consulta utilizada en el dashboard:**

```text
agent.name: "linux-endpoint" and (rule.id: "5402" or rule.groups: "sudo" or rule.groups: "pam")
```

- **Logs fuente revisados:** `/var/log/auth.log` en `linux-endpoint` e índice `wazuh-alerts-*` en Wazuh Dashboard.
- **Indicadores de compromiso (IOC) / Artefactos:**

| Tipo | Valor |
|---|---|
| Usuario origen | `linux-endpoint` (`uid=1000`) |
| Usuario destino | `root` (`uid=0`) |
| Archivo de configuración abusado | `/etc/sudoers.d/lab-privesc` (`NOPASSWD: /usr/bin/find`) |
| Comando ejecutado | `/usr/bin/find . -exec /bin/bash -p ; -quit` |

- **¿Hubo compromiso?** Simulación controlada en entorno de laboratorio; en un sistema en producción, alcanzar `uid=0` equivale a compromiso total del host.

## 7. Respuesta y mitigación

| Fase | Acción realizada |
|---|---|
| **Contención** | Eliminación inmediata de `/etc/sudoers.d/lab-privesc` (`13:42:25`) e invalidación de credenciales cacheadas (`sudo -k`) |
| **Erradicación** | Revisión de `/etc/sudoers` y `/etc/sudoers.d/` para confirmar ausencia de reglas `NOPASSWD` residuales y verificación de binarios SUID no estándar |
| **Recuperación** | Confirmación de cierre de la sesión `root` (`5502` a las `13:41:41.250`) y retorno del usuario `linux-endpoint` a privilegios estándar |
| **Prevención** | Aplicar principio de mínimo privilegio en `sudoers`, prohibir `NOPASSWD` en binarios capaces de invocar shells (GTFOBins), incorporar `/etc/sudoers.d` al monitoreo FIM en tiempo real y elevar la severidad de `sudo` hacia `root` mediante reglas personalizadas |

## 8. Evaluación de la detección

- **Verdaderos positivos:** Wazuh detectó en `2.24` s la ejecución privilegiada (`5402`) y el ciclo completo de sesión PAM (`5501 y 5502`), exponiendo en el campo `command` el vector exacto de escape (`find ... -exec /bin/bash -p`).
- **Falsos positivos / Ruido observado:** La regla nativa `5402` tiene nivel 3 (informativo) y se dispara indistintamente tanto para administración legítima (`tee, chmod, visudo, tail, rm`, generando 18 eventos en la ventana de prueba) como para el abuso malicioso (`find -exec /bin/bash`), lo que diluye la prioridad de la alerta en una cola SOC.
- **Brechas de detección:** 
  1. Los comandos ejecutados dentro de la subshell `/bin/bash -p` (como `head -n 3 /etc/shadow`) no quedaron registrados en `/var/log/auth.log` porque `sudo` solo audita el proceso padre lanzado directamente.
  2. La creación previa de `/etc/sudoers.d/lab-privesc` no generó alerta FIM porque `/etc/sudoers.d` no estaba incluido en syscheck. 
- **Mejoras propuestas:**
  1. Crear una regla hija en `local_rules.xml` (`sid:100200`, nivel 12) que herede de `5402` y dispare alerta crítica cuando el campo `command` invoque binarios de escape conocidos (`find, vim, less, awk, python, perl, bash, sh`) o cuando el usuario no pertenezca al grupo administrativo autorizado.
  2. Habilitar `auditd` con registro de llamadas `execve` para `euid=0` (`-a always,exit -F arch=b64 -F euid=0 -S execve`) para mantener trazabilidad de los comandos ejecutados tras obtener una shell `root`.
  3. Añadir <directories realtime="yes">/etc/sudoers,/etc/sudoers.d</directories> en la configuración de FIM de `linux-endpoint`.

## 9. Evidencias

| Archivo | Descripción |
|---|---|
| `evidence/01-privesc-ejecucion.png` | Salida de terminal mostrando `id`, escape con `sudo /usr/bin/find`, lectura de `/etc/shadow` y extracción de `auth.log` |
| `evidence/02-alertas-dashboard.png` | Alertas `5402` y `5501` en Wazuh Threat Hunting con el detalle del comando ejecutado |
| `evidence/auth-log-extracto.txt` | Extracto de `/var/log/auth.log` con las líneas de `sudo` y apertura de sesión PAM |

## 10. Lecciones aprendidas

- En Wazuh, el evento `5402` por sí solo tiene nivel 3 y puede pasar desapercibido entre tareas administrativas rutinarias; enriquecerlo con reglas personalizadas que inspeccionen el argumento `command` (patrones GTFOBins) es indispensable para detectar escalaciones reales en un SOC.
- `sudo` audita el binario invocado inicialmente (`/usr/bin/find`), pero una vez abierta una shell interactiva (`/bin/bash -p`) se pierde visibilidad de los comandos posteriores a menos que se complemente `auth.log` con `auditd` (`execve`) o `use_pty` + `log_output` en `sudoers`.

## 11. Referencias

- [MITRE ATT&CK - T1548.003: Sudo and Sudo Caching](https://attack.mitre.org/techniques/T1548/003/)
- [GTFOBins - find](https://gtfobins.github.io/gtfobins/find/)
- [Wazuh - Monitoring sudo commands](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/index.html)