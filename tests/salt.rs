//! Emitting a draft without salt, run against the real binary.

use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

const DRAFT: &str = r#"{
  "id": "CERT-001",
  "estudiante": "Ana",
  "carrera": "Ingeniería Civil Telemática",
  "fecha": 1700000000,
  "detalle": [{ "ramo": "Criptografía", "nota": 65 }]
}"#;

fn certchain(dir: &Path, args: &[&str]) -> (i32, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_certchain"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("certchain should run");
    let code = output.status.code().expect("exit code");
    (
        code,
        String::from_utf8(output.stdout).expect("UTF-8 output"),
    )
}

/// Creates a key and a chain where it is issuer and validator.
fn setup(dir: &Path) {
    let (_, keygen) = certchain(dir, &["keygen", "--nombre", "u"]);
    let key = keygen
        .lines()
        .find_map(|line| line.strip_prefix("Clave pública: "))
        .expect("keygen prints the public key");
    let authority = format!("U={key}");
    let (code, _) = certchain(
        dir,
        &["init", "--emisor", &authority, "--validador", &authority],
    );
    assert_eq!(code, 0);
}

fn salt_of(path: &Path) -> Option<String> {
    let json: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    json.get("salt")
        .map(|salt| salt.as_str().unwrap().to_owned())
}

#[test]
fn draft_gets_salt_and_verifies() {
    let dir = TempDir::new().unwrap();
    setup(dir.path());
    fs::write(dir.path().join("cert.json"), DRAFT).unwrap();
    let emit = ["emitir", "--cert", "cert.json", "--clave", "u.key"];
    let (code, out) = certchain(dir.path(), &emit);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Salt aleatorio agregado"), "{out}");
    let salt = salt_of(&dir.path().join("cert.json")).expect("salt was saved");
    assert_eq!(salt.len(), 64);

    let (code, _) = certchain(dir.path(), &["sellar-bloque", "--clave", "u.key"]);
    assert_eq!(code, 0);
    let (code, out) = certchain(dir.path(), &["verificar", "--cert", "cert.json"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("Auténtico"), "{out}");

    // The saved file keeps its salt, so emitting it again is a duplicate.
    let (code, _) = certchain(dir.path(), &emit);
    assert_eq!(code, 1);
    assert_eq!(salt_of(&dir.path().join("cert.json")), Some(salt));
}

#[test]
fn output_leaves_the_draft_untouched() {
    let dir = TempDir::new().unwrap();
    setup(dir.path());
    fs::write(dir.path().join("borrador.json"), DRAFT).unwrap();
    let emit = [
        "emitir",
        "--cert",
        "borrador.json",
        "--clave",
        "u.key",
        "--salida",
        "final.json",
    ];
    assert_eq!(certchain(dir.path(), &emit).0, 0);
    assert_eq!(
        fs::read_to_string(dir.path().join("borrador.json")).unwrap(),
        DRAFT
    );
    assert!(salt_of(&dir.path().join("final.json")).is_some());
}
