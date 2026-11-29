<p align="center">
  <img src="assets/logo.svg" alt="CertChain" width="420">
</p>

<p align="center">
  Certificados académicos que cualquiera puede verificar, sin preguntarle a la universidad.
</p>

<p align="center">
  <img alt="Rust 1.88+" src="https://img.shields.io/badge/Rust-1.88%2B-orange?logo=rust">
  <img alt="Licencia AGPL-3.0" src="https://img.shields.io/badge/licencia-AGPL--3.0-blue">
  <img alt="SHA-256, Ed25519 y Merkle" src="https://img.shields.io/badge/cripto-SHA--256%20%C2%B7%20Ed25519%20%C2%B7%20Merkle-6366f1">
</p>

Un título en PDF se puede editar en minutos, y comprobar si es real suele obligar a escribirle a la universidad y esperar su respuesta.

Con CertChain, la universidad firma cada certificado y guarda su huella digital (un hash) en una cadena de bloques. Quien reciba el certificado puede comprobar con un solo comando que es auténtico, que nadie le cambió una nota y que no fue revocado. La cadena nunca guarda los datos del estudiante: solo esa huella.

Es una herramienta de terminal escrita en Rust, y la cadena se guarda en tu computador.

## Uso

```sh
cargo install --path .
certchain --help
```

```sh
certchain keygen --nombre universidad
certchain init --emisor U=<clave_publica> --validador U=<clave_publica>
certchain emitir --cert ana.json --clave universidad.key
certchain sellar-bloque --clave universidad.key
certchain verificar --cert ana.json --genesis <hash_genesis>
```

`keygen` muestra la clave pública e `init` el hash del génesis. Si el certificado no trae `salt`, `emitir` lo agrega.

## Demo

```sh
./demo.sh
```

Recorre el flujo completo y 8 ataques (nota alterada, emisor falso, historia editada…). Termina con 0 si todos se detectan.

## Desarrollo

Requiere Rust 1.88 o superior ([rustup](https://rustup.rs)).

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

También hay un `flake.nix` opcional para quien use Nix.

---

<sub>Proyecto de Criptografía (TEL252) · Grupo Spada: <a href="https://github.com/craulii">@craulii</a>, <a href="https://github.com/juanm0nt">@juanm0nt</a>, <a href="https://github.com/yfloress">@yfloress</a></sub>
