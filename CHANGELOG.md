# Changelog

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).

## [3.2] - 2026-12-25

### Añadido
- Se avisa también al montar `/var`, `/var/lib` o `/home` enteros, y carpetas con credenciales: `.ssh`, `.gnupg`, `.aws`, `.kube` y `.docker`.
- Pruebas en `tests/`, con contenedores inseguros creados a propósito.

### Corregido
- Una variable como `API_KEY=`, sin valor, ya no se notifica como posible secreto.

## [3.1] - 2026-10-04

Este archivo empieza en la versión 3.1. Qué incluye:

- Herramienta Bash `DockerAuditor.sh` de auditoría forense y de seguridad para entornos Docker (solo lectura).
- Recopilación de evidencias de daemon, host, contenedores, imágenes, redes, volúmenes y plugins.
- Comprobaciones de seguridad clasificadas por severidad (CRÍTICO a INFO).
- Análisis estático de Dockerfile y compose e integración opcional con Checkov, Hadolint y Trivy.
- Informe legible, resumen JSON y hashes SHA-256 de las evidencias.

## Versiones anteriores

Sus cambios están en el [historial de commits](https://github.com/Mayky23/DockerAuditor/commits/main).

| Versión | Fecha |
| --- | --- |
| 3.0 | 2026-10-04 |
| 1.2 | 2025-03-15 |
| 1.1 | 2025-03-09 |
| 1.0 | 2025-03-09 |

[3.2]: https://github.com/Mayky23/DockerAuditor/releases/tag/v3.2.0
[3.1]: https://github.com/Mayky23/DockerAuditor/releases/tag/v3.1.0
