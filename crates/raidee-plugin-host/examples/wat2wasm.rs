//! Convertit un module texte (WAT) en binaire : `cargo run -p raidee-plugin-host --example wat2wasm -- in.wat out.wasm`.
//! Sert à construire les modules d'attaque de `tests/plugins/` pour `tests/redteam/plugins.sh`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [input, output] = args.as_slice() else {
        eprintln!("usage : wat2wasm <entrée.wat> <sortie.wasm>");
        return ExitCode::from(2);
    };
    match wat::parse_file(input).map_err(|e| e.to_string()).and_then(|b| std::fs::write(output, b).map_err(|e| e.to_string())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{input} : {e}");
            ExitCode::from(1)
        }
    }
}
