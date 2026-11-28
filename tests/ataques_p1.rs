//! P1 attacks from section 8 of the plan, run against the real binary.

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

const CERT: &str = r#"{
  "id": "CERT-001",
  "estudiante": "Ana",
  "carrera": "Ingeniería Civil Telemática",
  "fecha": 1700000000,
  "detalle": [{ "ramo": "Criptografía", "nota": 65 }],
  "salt": "0707070707070707070707070707070707070707070707070707070707070707"
}"#;

struct Output {
    code: i32,
    stdout: String,
    stderr: String,
}

fn certchain(dir: &Path, args: &[&str]) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_certchain"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("certchain should run");
    Output {
        code: output.status.code().expect("exit code"),
        stdout: String::from_utf8(output.stdout).expect("UTF-8 output"),
        stderr: String::from_utf8(output.stderr).expect("UTF-8 output"),
    }
}

fn keygen(dir: &Path, name: &str) -> String {
    let out = certchain(dir, &["keygen", "--nombre", name]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    out.stdout
        .lines()
        .find_map(|line| line.strip_prefix("Clave pública: "))
        .expect("keygen prints the public key")
        .to_owned()
}

fn emit(dir: &Path, data: &str, key: &str) -> Output {
    certchain(
        dir,
        &[
            "--datos",
            data,
            "emitir",
            "--cert",
            "cert.json",
            "--clave",
            key,
        ],
    )
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// keygen, init with the given issuers, emitir and sellar-bloque by the university.
fn sealed_emission(dir: &Path, extra_issuers: &[&str]) {
    let university = format!("Universidad={}", keygen(dir, "universidad"));
    let mut init = vec!["init", "--emisor", &university, "--validador", &university];
    for issuer in extra_issuers {
        init.extend(["--emisor", issuer]);
    }
    assert_eq!(certchain(dir, &init).code, 0);
    fs::write(dir.join("cert.json"), CERT).unwrap();
    assert_eq!(emit(dir, "datos", "universidad.key").code, 0);
    let seal = certchain(dir, &["sellar-bloque", "--clave", "universidad.key"]);
    assert_eq!(seal.code, 0, "{}", seal.stderr);
}

/// Appends `tx` to block 1 of `datos/chain.json`, as an attacker editing the file would.
fn inject_into_block(dir: &Path, tx: Value) {
    let path = dir.join("datos/chain.json");
    let mut chain = read_json(&path);
    chain["blocks"][0]["transactions"]
        .as_array_mut()
        .unwrap()
        .push(tx);
    fs::write(&path, serde_json::to_vec_pretty(&chain).unwrap()).unwrap();
}

fn validate_chain(dir: &Path) -> Output {
    certchain(dir, &["validar-cadena"])
}

#[test]
fn fake_issuer_is_rejected_by_emitir() {
    let dir = TempDir::new().unwrap();
    sealed_emission(dir.path(), &[]);
    keygen(dir.path(), "intruso");

    let attack = emit(dir.path(), "datos", "intruso.key");
    assert_eq!(attack.code, 1);
    assert!(
        attack.stderr.contains("no está autorizada"),
        "{}",
        attack.stderr
    );
    assert!(
        !dir.path().join("datos/pending.json").exists() || {
            read_json(&dir.path().join("datos/pending.json")) == Value::Array(vec![])
        }
    );
}

#[test]
fn fake_issuer_added_by_hand_is_detected() {
    let dir = TempDir::new().unwrap();
    sealed_emission(dir.path(), &[]);

    // The intruder signs a valid emission on a chain of their own...
    let intruder = format!("Intruso={}", keygen(dir.path(), "intruso"));
    let own = [
        "--datos",
        "propia",
        "init",
        "--emisor",
        &intruder,
        "--validador",
        &intruder,
    ];
    assert_eq!(certchain(dir.path(), &own).code, 0);
    fs::write(
        dir.path().join("cert.json"),
        CERT.replace("CERT-001", "CERT-FALSO"),
    )
    .unwrap();
    assert_eq!(emit(dir.path(), "propia", "intruso.key").code, 0);
    let forged = read_json(&dir.path().join("propia/pending.json"))[0].clone();

    // ...and pastes it into the university's chain.
    inject_into_block(dir.path(), forged);
    let report = validate_chain(dir.path());
    assert_eq!(report.code, 1);
    assert!(
        report
            .stdout
            .contains("transacción 2: emisor no autorizado"),
        "{}",
        report.stdout
    );
    assert!(
        report.stdout.contains("Cadena inválida"),
        "{}",
        report.stdout
    );
}

#[test]
fn revocation_by_another_issuer_is_rejected() {
    let dir = TempDir::new().unwrap();
    let institute = format!("Instituto={}", keygen(dir.path(), "instituto"));
    sealed_emission(dir.path(), &[&institute]);

    let attack = certchain(
        dir.path(),
        &[
            "revocar",
            "--cert",
            "cert.json",
            "--clave",
            "instituto.key",
            "--motivo",
            "falso",
        ],
    );
    assert_eq!(attack.code, 1);
    assert!(
        attack.stderr.contains("solo el emisor original"),
        "{}",
        attack.stderr
    );
}

#[test]
fn emission_signature_copied_into_revocation_is_invalid() {
    let dir = TempDir::new().unwrap();
    sealed_emission(dir.path(), &[]);

    let chain = read_json(&dir.path().join("datos/chain.json"));
    let emission = &chain["blocks"][0]["transactions"][0];
    let forged = serde_json::json!({
        "type": "revocation",
        "cert_hash": emission["cert_hash"],
        "issuer": emission["issuer"],
        "timestamp": emission["timestamp"],
        "reason": "",
        "signature": emission["signature"],
    });

    inject_into_block(dir.path(), forged);
    let report = validate_chain(dir.path());
    assert_eq!(report.code, 1);
    assert!(
        report.stdout.contains("transacción 2: firma inválida"),
        "{}",
        report.stdout
    );
}
