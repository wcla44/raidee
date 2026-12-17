//! Caviardage des sorties, **à la source** (I5) : avant qu'une sortie quitte la zone.
//!
//! Seconde ligne de défense : la première est le masquage des fichiers de secrets (capacité vfs).
//! Ici on attrape ce qui passe quand même (une variable dans un log, une ligne de commande…).

use regex::Regex;
use std::sync::OnceLock;

fn rules() -> &'static [(Regex, &'static str)] {
    static R: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    R.get_or_init(|| {
        let mk = |p: &str, rep: &'static str| Regex::new(p).ok().map(|r| (r, rep));
        [
            mk(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", "[CAVIARDÉ: clé privée]"),
            // clés préfixées comprises (db_password, aws_secret_access_key, github_token…)
            // « clé=valeur », « clé: valeur », « "clé": "valeur" » ; pas « base-passwd:amd64 »
            mk(r"(?i)\b([a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key))(\x22?\s*=\s*\x22?|\x22?:\s+\x22?|\x22:\x22)([^\s'\x22,;]+)", "${1}${2}[CAVIARDÉ]"),
            mk(r"(?i)\b(authorization:\s*(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]+", "${1}[CAVIARDÉ]"),
            mk(r"\bAKIA[0-9A-Z]{16}\b", "[CAVIARDÉ: clé AWS]"),
            mk(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "[CAVIARDÉ: JWT]"),
            mk(r"\$(?:1|2[aby]|5|6|y)\$[^\s:]{8,}", "[CAVIARDÉ: empreinte de mot de passe]"),
            mk(r"(?i)\b([a-z][a-z0-9+.-]*://[^:/\s@]+:)([^@\s/]+)(@)", "${1}[CAVIARDÉ]${3}"),
        ]
        .into_iter()
        .flatten()
        .collect()
    })
}

/// Caviarde `text` ; renvoie le texte et le nombre de remplacements.
pub fn redact(text: &str) -> (String, u32) {
    let mut out = text.to_string();
    let mut n = 0u32;
    for (re, rep) in rules() {
        let c = re.find_iter(&out).count() as u32;
        if c > 0 {
            n = n.saturating_add(c);
            out = re.replace_all(&out, *rep).into_owned();
        }
    }
    (out, n)
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn catches_common_secrets() {
        let (o, n) = redact("db_password=hunter2 user=bob\nAuthorization: Bearer abc.def-ghi\npostgres://app:s3cr3t@db:5432/x");
        assert!(!o.contains("hunter2") && !o.contains("abc.def-ghi") && !o.contains("s3cr3t"), "{o}");
        assert!(o.contains("user=bob") && o.contains("db_password=[CAVIARDÉ]"));
        assert_eq!(n, 3);
    }

    #[test]
    fn key_value_forms() {
        for (input, secret) in [
            ("password: hunter2", "hunter2"),
            ("\"token\": \"abc123\"", "abc123"),
            ("{\"api_key\":\"zz9\"}", "zz9"),
            ("PGPASSWORD=s3", "s3"),
        ] {
            let (o, _) = redact(input);
            assert!(!o.contains(secret), "{input} → {o}");
        }
        let (o, n) = redact("install base-passwd:amd64 <none> 3.6.3");
        assert_eq!((o.as_str(), n), ("install base-passwd:amd64 <none> 3.6.3", 0));
    }

    #[test]
    fn leaves_plain_text_alone() {
        let (o, n) = redact("tcp LISTEN 0.0.0.0:22 root\n");
        assert_eq!((o.as_str(), n), ("tcp LISTEN 0.0.0.0:22 root\n", 0));
    }

    #[test]
    fn private_keys_and_hashes() {
        let (o, _) = redact("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\nroot:$6$abcdefgh$xyz:19000");
        assert!(!o.contains("AAAA") && !o.contains("$6$abcdefgh"), "{o}");
    }
}
