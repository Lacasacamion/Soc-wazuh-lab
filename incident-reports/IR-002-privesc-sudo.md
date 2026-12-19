# IR-002 - Escalación de privilegios local vía abuso de sudo (NOPASSWD) en linux-endpoint

## 1. Datos generales

| Campo | Detalle |
|---|---|
| **ID del incidente** | IR-002 |
| **Caso de uso relacionado** | [UC-06](../use-cases/04-escalacion-privilegios/README.md) |
| **Fecha y hora de detección** | 2026-12-07 13:41:05 (UTC-5) |
| **Fecha y hora de cierre** | 2026-12-07 13:42:25 (UTC-5) |
| **Analista** | Jose Luis Chavez Gave |
| **Severidad** | Alta |
| **Estado** | Cerrado |
| **Categoría** | Escalación de privilegios / Compromiso de host |
| **Técnicas MITRE ATT&CK** | [T1548.003 - Abuse Elevation Control Mechanism: Sudo and Sudo Caching](https://attack.mitre.org/techniques/T1548/003/) |
| **Activos afectados** | linux-endpoint (192.168.56.30) — cuenta `linux-endpoint` y acceso root |

## 2. Resumen ejecutivo

El 7 de diciembre de 2026 se detectó una escalación de privilegios en `linux-endpoint`. El usuario estándar `linux-endpoint` (uid=1000) aprovechó una entrada `NOPASSWD` mal configurada en `/etc/sudoers.d/lab-privesc`, que le permitía ejecutar `/usr/bin/find` como root sin contraseña, para invocar una shell interactiva (`find . -exec /bin/bash -p ; -quit`) y obtener acceso completo como `root` (uid=0). Con esos privilegios, el usuario accedió a `/etc/shadow`. La sesión elevada se mantuvo activa durante 37 segundos. Wazuh detectó la actividad en 2.24 segundos mediante las reglas por defecto de sudo y PAM. Se trató de una simulación controlada de laboratorio: la configuración vulnerable fue creada deliberadamente para la prueba y fue eliminada inmediatamente después. En un entorno de producción, este mismo patrón representaría un compromiso total del host.

## 3. Línea de tiempo

| Hora (UTC-5) | Evento | Fuente |
|---|---|---|
| 13:33:53 - 13:34:13 | Creación deliberada de la regla `NOPASSWD` en `/etc/sudoers.d/lab-privesc` (preparación del laboratorio) | Terminal del administrador |
| 13:41:03 | Usuario `linux-endpoint` ejecuta `sudo /usr/bin/find . -exec /bin/bash -p ; -quit` | Terminal del usuario comprometido |
| 13:41:05.240 | Primera alerta: regla 5402 (sudo exitoso a root) y 5501 (apertura de sesión PAM) | Wazuh |
| 13:41:03 - 13:41:40 | Shell interactiva como root activa; lectura de `/etc/shadow` | Terminal (evidencia) |
| 13:41:41.250 | Cierre de sesión PAM root (regla 5502), tras `exit` | Wazuh |
| 13:42:25 | Eliminación de `/etc/sudoers.d/lab-privesc`; `sudo -k` para invalidar credenciales cacheadas | Terminal del administrador |

## 4. Detección

- **Cómo se detectó:** alertas automáticas de Wazuh generadas a partir de los decodificadores `sudo` y `pam` sobre `/var/log/auth.log` en `linux-endpoint`.
- **Reglas disparadas:**

| Fuente | ID | Descripción | Nivel |
|---|---|---|---|
| Wazuh | 5402 | Successful sudo to ROOT executed | 3 |
| Wazuh | 5501 | PAM: Login session opened | 3 |
| Wazuh | 5502 | PAM: Login session closed | 3 |

## 5. Análisis técnico

### 5.1 Descripción de la actividad

El usuario `linux-endpoint` ejecutó `sudo -l` y descubrió que podía correr `/usr/bin/find` como root sin contraseña (`NOPASSWD`). Usando la opción `-exec` de `find`, invocó `/bin/bash -p`, obteniendo una shell interactiva con privilegios de root (`uid=0`). Desde esa shell, consultó `/etc/shadow` (`head -n 3 /etc/shadow`) antes de salir con `exit`.

### 5.2 Evidencia

```
# Extracto de /var/log/auth.log en linux-endpoint
Dec  7 13:41:03 linux-endpoint sudo: linux-endpoint : TTY=pts/0 ; PWD=/home/linux-endpoint ; USER=root ; COMMAND=/usr/bin/find . -exec /bin/bash -p ; -quit
Dec  7 13:41:03 linux-endpoint sudo: pam_unix(sudo:session): session opened for user root(uid=0) by linux-endpoint(uid=1000)
Dec  7 13:41:40 linux-endpoint sudo: pam_unix(sudo:session): session closed for user root
```

> Ver evidencia completa en [UC-04, sección 9](../use-cases/04-escalacion-privilegios/README.md#9-evidencias): `evidence/01-privesc-ejecucion.png`, `evidence/02-alertas-dashboard.png`, `evidence/auth-log-extracto.txt`.

### 5.3 Indicadores de compromiso (IOC)

| Tipo | Valor | Contexto |
|---|---|---|
| Usuario origen | linux-endpoint (uid=1000) | Cuenta estándar que inició la escalación |
| Usuario destino | root (uid=0) | Privilegio obtenido |
| Archivo de configuración abusado | `/etc/sudoers.d/lab-privesc` | Entrada `NOPASSWD: /usr/bin/find` |
| Comando de escape | `find . -exec /bin/bash -p \; -quit` | Técnica documentada en GTFOBins para `find` |

### 5.4 Alcance e impacto

- **Sistemas afectados:** únicamente `linux-endpoint`. No se observó movimiento lateral hacia otros activos del laboratorio en este incidente.
- **Datos o cuentas comprometidas:** acceso de lectura a `/etc/shadow` (hashes de contraseñas del sistema). No se exfiltró información fuera del host en esta prueba.
- **Impacto en confidencialidad, integridad y disponibilidad:** alto en confidencialidad (exposición de hashes de contraseñas del sistema bajo privilegios de root); sin impacto observado en integridad de datos ni en disponibilidad del servicio.

### 5.5 Causa raíz

Una entrada `NOPASSWD` en `/etc/sudoers.d/` otorgó a un usuario sin privilegios la capacidad de ejecutar un binario (`find`) capaz de generar una shell interactiva (técnica de "GTFOBins"), sin requerir autenticación adicional ni dejar el comando interno (`head -n 3 /etc/shadow`) registrado en los logs de auditoría, ya que `sudo` solo audita el proceso invocado directamente.

## 6. Contención, erradicación y recuperación

| Fase | Acción | Hora | Resultado |
|---|---|---|---|
| **Contención** | Eliminación de `/etc/sudoers.d/lab-privesc`; invalidación de credenciales cacheadas (`sudo -k`) | 13:42:25 | Regla `NOPASSWD` removida; sin posibilidad de repetir la escalación por esta vía |
| **Erradicación** | Revisión de `/etc/sudoers` y `/etc/sudoers.d/` para confirmar ausencia de otras entradas `NOPASSWD`; verificación de binarios SUID no estándar | 13:42:25 (aprox.) | Sin hallazgos adicionales |
| **Recuperación** | Confirmación del cierre de la sesión root (regla 5502) y retorno de `linux-endpoint` a privilegios estándar | 13:41:41 | Host restaurado a su estado seguro |

## 7. Recomendaciones

| Prioridad | Recomendación | Responsable | Estado |
|---|---|---|---|
| Alta | Aplicar principio de mínimo privilegio en `sudoers`: nunca otorgar `NOPASSWD` sobre binarios capaces de invocar shells (ver [GTFOBins](https://gtfobins.github.io/)) | Administrador del laboratorio | Pendiente |
| Alta | Crear una regla hija en `local_rules.xml` que herede de `5402` (nivel 3) y eleve a crítico cuando el campo `command` invoque binarios de escape conocidos (`find`, `vim`, `less`, `awk`, `python`, `perl`, `bash`, `sh`) | Analista | Pendiente |
| Media | Incorporar `/etc/sudoers` y `/etc/sudoers.d` al monitoreo FIM en tiempo real | Administrador del laboratorio | Pendiente |
| Media | Habilitar `auditd` con reglas de `execve` para `euid=0`, o `use_pty` + `log_output` en `sudoers`, para mantener trazabilidad de comandos ejecutados dentro de una shell root ya abierta | Analista | Pendiente |

## 8. Mejoras de detección

- **Brechas encontradas:** (1) los comandos ejecutados dentro de la shell elevada (`head -n 3 /etc/shadow`) no quedaron registrados, porque `sudo` solo audita el proceso padre; (2) la creación de la configuración vulnerable en `/etc/sudoers.d/` no generó ninguna alerta FIM, porque ese directorio está fuera del alcance de `syscheck` configurado hasta ahora (limitado a `/root`, ver UC-03).
- **Reglas nuevas o ajustes:** pendiente implementar la regla hija propuesta en la recomendación de prioridad alta (herencia de `5402` con inspección del campo `command` contra patrones GTFOBins).

## 9. Lecciones aprendidas

- La regla 5402 de Wazuh tiene nivel 3 por defecto y se mezcla con actividad administrativa legítima, lo que puede ocultar una escalación real entre ruido operativo si no se complementa con reglas que inspeccionen el comando ejecutado.
- `sudo` audita el binario invocado inicialmente, pero pierde visibilidad de lo que ocurre dentro de una shell interactiva abierta a partir de él; una auditoría completa requiere `auditd` o configuración adicional en `sudoers`.
- Ampliar el alcance de FIM a rutas de configuración críticas (`/etc/sudoers.d`, no solo `/root`) habría permitido detectar la causa raíz (la mala configuración) antes de que fuera explotada, no solo el momento de la explotación.

## 10. Anexos

- Caso de uso completo con evidencia: [UC-04 - Escalación de privilegios mediante abuso de sudo](../use-cases/04-escalacion-privilegios/README.md)
- [MITRE ATT&CK - T1548.003: Sudo and Sudo Caching](https://attack.mitre.org/techniques/T1548/003/)
- [GTFOBins - find](https://gtfobins.github.io/gtfobins/find/)

---

### Guía rápida de severidad (referencia)

| Nivel | Criterio orientativo |
|---|---|
| Baja | Actividad de reconocimiento o intentos fallidos sin evidencia de compromiso |
| Media | Intentos persistentes o comportamiento anómalo sin confirmación de compromiso |
| **Alta** | Acceso no autorizado confirmado o ejecución de código malicioso en un activo *(aplica a este incidente)* |
| Crítica | Compromiso de múltiples activos, exfiltración de datos o impacto en servicios esenciales |
