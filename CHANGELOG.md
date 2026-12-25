# Changelog

Todos los cambios notables de este proyecto se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/)
y el proyecto adopta [Versionado Semántico](https://semver.org/lang/es/).

## [1.0.0] - 2026-10-04

### Añadido
- Herramienta Bash `DockerAuditor.sh` de auditoría forense y de seguridad para entornos Docker (solo lectura).
- Recopilación de evidencias de daemon, host, contenedores, imágenes, redes, volúmenes y plugins.
- Comprobaciones de seguridad clasificadas por severidad (CRÍTICO a INFO).
- Análisis estático de Dockerfile y compose e integración opcional con Checkov, Hadolint y Trivy.
- Informe legible, resumen JSON y hashes SHA-256 de las evidencias.
- Documentación completa y licencia MIT.

[1.0.0]: https://github.com/Mayky23/DockerAuditor/releases/tag/v1.0.0
