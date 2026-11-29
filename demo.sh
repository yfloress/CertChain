#!/usr/bin/env bash
# CertChain demo: the normal flow and every attack from the plan.
# Runs in a temporary folder; in a terminal it pauses between steps.
# Exit 0 when every command ends as expected, 1 otherwise.
set -u

ROOT=$(cd "$(dirname "$0")" && pwd)
cargo build --quiet --manifest-path "$ROOT/Cargo.toml" || exit 2
TARGET=$(cargo metadata --quiet --format-version 1 --no-deps --manifest-path "$ROOT/Cargo.toml" |
    python3 -I -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])') || exit 2
BIN="$TARGET/debug/certchain"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK" || exit 2

FALLOS=0

pausa() {
    if [ -t 0 ]; then read -r -p "(Enter para continuar) " _; fi
}

paso() {
    printf '\n========== %s\n' "$1"
    pausa
}

mostrar() {
    printf '$ certchain'
    local arg
    for arg in "$@"; do
        case $arg in
        *" "*) printf ' "%s"' "$arg" ;;
        *) printf ' %s' "$arg" ;;
        esac
    done
    printf '\n'
}

# esperar CODIGO comando...: runs certchain and checks its exit code.
esperar() {
    local want=$1
    shift
    mostrar "$@"
    "$BIN" "$@"
    local got=$?
    if [ "$got" -eq "$want" ]; then
        echo "   ✔ salida $got, como se esperaba"
    else
        echo "   ✘ salida $got, se esperaba $want"
        FALLOS=$((FALLOS + 1))
    fi
}

respaldar() { cp datos/chain.json respaldo.json; }
restaurar() { cp respaldo.json datos/chain.json; }

borrador() {
    cat > "$1" <<EOF
{
  "id": "$2",
  "estudiante": "$3",
  "carrera": "Ingeniería Civil Telemática",
  "fecha": 1764000000,
  "detalle": [{ "ramo": "Criptografía", "nota": 65 }]
}
EOF
}

paso "Preparación: clave de la universidad y cadena nueva"
mostrar keygen --nombre universidad
SALIDA=$("$BIN" keygen --nombre universidad) || exit 2
echo "$SALIDA"
PUBLICA=$(echo "$SALIDA" | sed -n 's/^Clave pública: //p')
mostrar init --emisor "Universidad=$PUBLICA" --validador "Universidad=$PUBLICA"
SALIDA=$("$BIN" init --emisor "Universidad=$PUBLICA" --validador "Universidad=$PUBLICA") || exit 2
echo "$SALIDA"
GENESIS=$(echo "$SALIDA" | sed -n 's/^Hash de génesis: //p')

paso "Emisión: el borrador no trae salt y emitir lo agrega"
borrador ana.json CERT-001 Ana
cat ana.json
esperar 0 emitir --cert ana.json --clave universidad.key
esperar 0 sellar-bloque --clave universidad.key

paso "Un segundo certificado, en el bloque 2"
borrador beto.json CERT-002 Beto
esperar 0 emitir --cert beto.json --clave universidad.key
esperar 0 sellar-bloque --clave universidad.key

paso "Verificación normal, con prueba de inclusión y génesis"
esperar 0 exportar-prueba --cert ana.json --salida prueba.json
esperar 0 verificar --cert ana.json --prueba prueba.json --genesis "$GENESIS"
esperar 0 validar-cadena

paso "Ataque 1 (P2): subir la nota de 6,5 a 7,0 en el certificado"
sed 's/"nota": 65/"nota": 70/' ana.json > alterado.json
esperar 1 verificar --cert alterado.json --genesis "$GENESIS"

paso "Ataque 2 (P1): emitir con una clave que no está en el génesis"
"$BIN" keygen --nombre intruso > /dev/null || exit 2
borrador falso.json CERT-999 Intruso
esperar 1 emitir --cert falso.json --clave intruso.key

paso "Ataque 3 (P1): revocar con otra clave"
esperar 1 revocar --cert ana.json --clave intruso.key --motivo "falso"

paso "Ataque 4 (P1): copiar la firma de una emisión en una revocación"
respaldar
python3 -I - <<'PY'
import json
chain = json.load(open("datos/chain.json"))
txs = chain["blocks"][0]["transactions"]
e = txs[0]
txs.append({"type": "revocation", "cert_hash": e["cert_hash"], "issuer": e["issuer"],
            "timestamp": e["timestamp"], "reason": "", "signature": e["signature"]})
json.dump(chain, open("datos/chain.json", "w"), indent=2)
PY
esperar 1 validar-cadena
restaurar

paso "Ataque 5 (P3): editar una transacción antigua"
respaldar
python3 -I - <<'PY'
import json
chain = json.load(open("datos/chain.json"))
chain["blocks"][0]["transactions"][0]["timestamp"] += 1
json.dump(chain, open("datos/chain.json", "w"), indent=2)
PY
esperar 1 validar-cadena
restaurar

paso "Ataque 6 (P3): editar la transacción y recalcular la raíz de Merkle"
respaldar
python3 -I - <<'PY'
import hashlib, json, struct

def encode_tx(tx):
    tag = b"CertChain/v1/TRANSACCION"
    out = struct.pack(">I", len(tag)) + tag
    out += bytes([0 if tx["type"] == "emission" else 1])
    out += bytes.fromhex(tx["cert_hash"]) + bytes.fromhex(tx["issuer"])
    out += struct.pack(">Q", tx["timestamp"])
    if tx["type"] == "revocation":
        reason = tx["reason"].encode()
        out += struct.pack(">I", len(reason)) + reason
    return out + bytes.fromhex(tx["signature"])

def root(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return hashlib.sha256(b"\x01" + root(leaves[:k]) + root(leaves[k:])).digest()

chain = json.load(open("datos/chain.json"))
block = chain["blocks"][0]
block["transactions"][0]["timestamp"] += 1
leaves = [hashlib.sha256(b"\x00" + encode_tx(tx)).digest() for tx in block["transactions"]]
block["header"]["merkle_root"] = root(leaves).hex()
json.dump(chain, open("datos/chain.json", "w"), indent=2)
PY
esperar 1 validar-cadena
restaurar

paso "Ataque 7 (P3): emitir dos veces el mismo certificado"
esperar 1 emitir --cert ana.json --clave universidad.key

paso "Ataque 8 (P2): verificar un certificado revocado"
esperar 0 revocar --cert ana.json --clave universidad.key --motivo "error en notas"
esperar 0 sellar-bloque --clave universidad.key
esperar 1 verificar --cert ana.json --genesis "$GENESIS"

paso "Cierre: la cadena sigue íntegra"
esperar 0 validar-cadena

echo
if [ "$FALLOS" -eq 0 ]; then
    echo "Demo completa: todo terminó como se esperaba."
    exit 0
fi
echo "Demo completa con $FALLOS resultado(s) inesperado(s)."
exit 1
