//! P2 attacks from section 8 of the plan, run against the real binary.

use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

const CERT: &str = r#"{
  "id": "CERT-001",
  "estudiante": "Ana",
  "carrera": "Ingeniería Civil Telemática",
  "fecha": 1700000000,
  "detalle": [{ "ramo": "Criptografía", "nota": 65 }],
  "salt": "0707070707070707070707070707070707070707070707070707070707070707"
}"#;

const SEAL: [&str; 3] = ["sellar-bloque", "--clave", "universidad.key"];

struct Output {
    code: i32,
    stdout: String,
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
    }
}

/// Runs keygen, init, emitir and sellar-bloque; returns the genesis hash.
fn issued_certificate(dir: &Path) -> String {
    let keygen = certchain(dir, &["keygen", "--nombre", "universidad"]);
    let public_key = keygen
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("Clave pública: "))
        .expect("keygen prints the public key")
        .to_owned();
    let authority = format!("Universidad={public_key}");
    let init = certchain(
        dir,
        &["init", "--emisor", &authority, "--validador", &authority],
    );
    assert_eq!(init.code, 0);
    let genesis = init
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("Hash de génesis: "))
        .expect("init prints the genesis hash")
        .to_owned();
    fs::write(dir.join("cert.json"), CERT).unwrap();
    let emit = [
        "emitir",
        "--cert",
        "cert.json",
        "--clave",
        "universidad.key",
    ];
    assert_eq!(certchain(dir, &emit).code, 0);
    assert_eq!(certchain(dir, &SEAL).code, 0);
    genesis
}

#[test]
fn altered_grade_is_not_found() {
    let dir = TempDir::new().unwrap();
    let genesis = issued_certificate(dir.path());
    let verify = |cert: &str| {
        certchain(
            dir.path(),
            &["verificar", "--cert", cert, "--genesis", &genesis],
        )
    };

    let original = verify("cert.json");
    assert_eq!(original.code, 0);
    assert!(original.stdout.starts_with("Auténtico"));

    // The attack: raise the grade from 6.5 to 7.0.
    fs::write(
        dir.path().join("alterado.json"),
        CERT.replace("\"nota\": 65", "\"nota\": 70"),
    )
    .unwrap();
    let attack = verify("alterado.json");
    assert_eq!(attack.code, 1);
    assert!(
        attack.stdout.starts_with("No encontrado"),
        "{}",
        attack.stdout
    );
}

#[test]
fn revoked_certificate_shows_the_reason() {
    let dir = TempDir::new().unwrap();
    let genesis = issued_certificate(dir.path());
    let revoke = [
        "revocar",
        "--cert",
        "cert.json",
        "--clave",
        "universidad.key",
        "--motivo",
        "error en notas",
    ];
    assert_eq!(certchain(dir.path(), &revoke).code, 0);
    assert_eq!(certchain(dir.path(), &SEAL).code, 0);

    let attack = certchain(
        dir.path(),
        &["verificar", "--cert", "cert.json", "--genesis", &genesis],
    );
    assert_eq!(attack.code, 1);
    assert!(attack.stdout.starts_with("Revocado"), "{}", attack.stdout);
    assert!(
        attack.stdout.contains("Motivo: error en notas"),
        "{}",
        attack.stdout
    );
}
