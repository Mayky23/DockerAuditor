#!/usr/bin/env bats
#
# Pruebas de DockerAuditor:  bats tests/
#
# Necesitan un daemon de Docker. Crean una imagen vacía y tres contenedores que nunca
# se arrancan, los auditan y lo borran todo al terminar.

setup_file() {
    docker info >/dev/null 2>&1 || skip "necesita un daemon de Docker"
    export ID="dockerauditor-prueba-$$"
    export SALIDA="$BATS_FILE_TMPDIR/salida" PROYECTO="$BATS_FILE_TMPDIR/proyecto"
    mkdir "$SALIDA" "$PROYECTO"

    tar -cf - -T /dev/null | docker import - "$ID:1.0" >/dev/null
    docker create --name "$ID-inseguro" --privileged --pid=host --network=host -v /:/host \
        -v /var/run/docker.sock:/var/run/docker.sock -e DB_PASSWORD=no-debe-salir "$ID:1.0" /x >/dev/null
    docker create --name "$ID-montajes" --network=none -v /var/lib:/a -v /tmp/x/.ssh:/b:ro -v /etc/localtime:/c:ro \
        -e API_KEY= --user 1000 "$ID:1.0" /x >/dev/null
    docker create --name "$ID-seguro" --network=none --read-only --user 1000 --cap-drop ALL \
        --security-opt no-new-privileges --memory 64m --cpus 0.5 --pids-limit 50 "$ID:1.0" /x >/dev/null

    printf 'FROM ubuntu\nENV PASSWORD=abc\n' > "$PROYECTO/Dockerfile"
    printf 'services:\n  web:\n    image: nginx:1.27\n    privileged: true\n' > "$PROYECTO/compose.yml"

    printf '%s\n' "$SALIDA" "$PROYECTO" |
        bash "$BATS_TEST_DIRNAME/../DockerAuditor.sh" > "$BATS_FILE_TMPDIR/consola.txt" 2>&1
    AUDITORIA="$(find "$SALIDA" -mindepth 1 -maxdepth 1 -type d)"
    export AUDITORIA
}

teardown_file() {
    [ -n "${ID:-}" ] || return 0
    docker rm "$ID-inseguro" "$ID-montajes" "$ID-seguro" >/dev/null 2>&1 || true
    docker rmi "$ID:1.0" >/dev/null 2>&1 || true
}

# hallazgo SEVERIDAD OBJETO TEXTO: comprueba que está en el JSON.
hallazgo() {
    python3 - "$AUDITORIA/hallazgos.json" "$@" <<'PY'
import json, sys
ruta, severidad, objeto, texto = sys.argv[1:]
hallazgos = json.load(open(ruta, encoding="utf-8"))["hallazgos"]
sys.exit(not any(h["severidad"] == severidad and objeto in h["objeto"] and texto in h["descripcion"] for h in hallazgos))
PY
}

@test "detecta lo crítico de un contenedor inseguro" {
    hallazgo CRITICO "$ID-inseguro" "modo privilegiado"
    hallazgo CRITICO "$ID-inseguro" "sistema de ficheros raíz del host"
    hallazgo CRITICO "$ID-inseguro" "socket del daemon"
    hallazgo ALTO "$ID-inseguro" "--pid=host"
    hallazgo ALTO "$ID-inseguro" "--network=host"
}

@test "avisa de las carpetas sensibles y no de las inofensivas" {
    hallazgo ALTO "$ID-montajes" "/var/lib"
    hallazgo MEDIO "$ID-montajes" ".ssh"
    run hallazgo MEDIO "$ID-montajes" "/etc/localtime"
    [ "$status" -ne 0 ]
}

@test "nombra las variables con secretos, sin su valor, y omite las vacías" {
    hallazgo MEDIO "$ID-inseguro" "DB_PASSWORD"
    run hallazgo MEDIO "$ID-montajes" "API_KEY"
    [ "$status" -ne 0 ]
    run grep -r "no-debe-salir" "$AUDITORIA/informe.txt" "$AUDITORIA/hallazgos.json"
    [ "$status" -ne 0 ]
}

@test "un contenedor bien configurado no genera hallazgos" {
    run grep -c "$ID-seguro" "$AUDITORIA/hallazgos.json"
    [ "$output" -eq 0 ]
}

@test "analiza el Dockerfile y el compose del proyecto" {
    hallazgo MEDIO "Dockerfile" "PASSWORD"
    hallazgo CRITICO "compose.yml" "privilegiado"
}

@test "los hashes de las evidencias coinciden" {
    cd "$AUDITORIA"
    sha256sum -c --quiet SHA256SUMS
    cd "$SALIDA"
    sha256sum -c --quiet ./*.tar.gz.sha256
}
