//! Lecture du journal WAL de SQLite, pour en expédier les transactions validées (ADR 0026).
//!
//! Format (https://sqlite.org/fileformat2.html#walformat) : un en-tête de 32 octets (magie,
//! version, taille de page, numéro de point de contrôle, deux sels, somme), puis des cadres de
//! 24 octets d'en-tête + une page. Un cadre dont le champ « taille de la base après validation »
//! est non nul termine une transaction. Les cadres qui ne portent pas les sels de l'en-tête sont
//! des restes d'un cycle précédent du journal : ils ne valent rien.
//!
//! Avec sqlite3mc, les en-têtes (du fichier et des cadres) restent en clair, les pages sont
//! chiffrées : on découpe sans jamais rien déchiffrer, et les segments partent tels quels.
//! Les sommes de contrôle portent sur les pages en clair : on ne peut pas les vérifier ici ;
//! SQLite les vérifie à la restauration. On ne lit le journal que sous le verrou de la connexion
//! (aucune écriture en cours) : aucun cadre à moitié écrit ne peut être vu.

/// Taille de l'en-tête du journal.
pub const HEADER: usize = 32;
/// Taille de l'en-tête d'un cadre.
pub const FRAME_HEADER: usize = 24;

/// L'en-tête du journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Taille d'une page.
    pub page_size: u32,
    /// Les deux sels du cycle courant.
    pub salt: [u8; 8],
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Lit l'en-tête ; `None` s'il est absent ou invalide.
pub fn header(b: &[u8]) -> Option<Header> {
    if b.len() < HEADER {
        return None;
    }
    let magic = be32(&b[0..4]);
    if magic != 0x377f_0682 && magic != 0x377f_0683 {
        return None;
    }
    if be32(&b[4..8]) != 3_007_000 {
        return None;
    }
    let page_size = be32(&b[8..12]);
    // 512 à 65536, puissance de deux (65536 s'écrit 1 dans le champ de la base, pas du journal)
    if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
        return None;
    }
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&b[16..24]);
    Some(Header { page_size, salt })
}

/// Taille d'un cadre.
pub fn frame_size(h: &Header) -> usize {
    FRAME_HEADER + h.page_size as usize
}

/// `data` : le contenu du journal à partir de l'offset `from` (une frontière de cadre, ou 0 pour
/// le début du fichier). Renvoie l'offset (absolu) de la fin de la dernière transaction validée
/// de ce cycle ; `from` s'il n'y en a pas.
pub fn committed_end(h: &Header, from: usize, data: &[u8]) -> usize {
    let fs = frame_size(h);
    // position du premier cadre dans `data`
    let mut pos = if from == 0 { HEADER } else { 0 };
    let mut end = from;
    while pos + fs <= data.len() {
        let f = &data[pos..pos + FRAME_HEADER];
        if f[8..16] != h.salt {
            break; // reste d'un cycle précédent : la suite ne vaut rien
        }
        if be32(&f[4..8]) != 0 {
            end = from + pos + fs;
        }
        pos += fs;
    }
    end
}

/// `from` est-il une frontière de cadre valide pour ce journal ?
pub fn is_boundary(h: &Header, from: usize) -> bool {
    from == 0 || (from >= HEADER && (from - HEADER) % frame_size(h) == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(ps: u32, salt: [u8; 8]) -> Vec<u8> {
        let mut b = vec![0u8; HEADER];
        b[0..4].copy_from_slice(&0x377f_0682u32.to_be_bytes());
        b[4..8].copy_from_slice(&3_007_000u32.to_be_bytes());
        b[8..12].copy_from_slice(&ps.to_be_bytes());
        b[16..24].copy_from_slice(&salt);
        b
    }

    fn frame(ps: u32, salt: [u8; 8], commit: u32) -> Vec<u8> {
        let mut b = vec![0u8; FRAME_HEADER + ps as usize];
        b[0..4].copy_from_slice(&1u32.to_be_bytes());
        b[4..8].copy_from_slice(&commit.to_be_bytes());
        b[8..16].copy_from_slice(&salt);
        b
    }

    #[test]
    fn only_committed_frames_of_the_current_cycle_count() {
        let s = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut w = hdr(512, s);
        let h = header(&w).expect("en-tête");
        assert_eq!(committed_end(&h, 0, &w), 0, "en-tête seul : rien de validé");
        w.extend(frame(512, s, 0));
        assert_eq!(committed_end(&h, 0, &w), 0, "transaction ouverte : rien");
        w.extend(frame(512, s, 3));
        let one = HEADER + 2 * frame_size(&h);
        assert_eq!(committed_end(&h, 0, &w), one);
        // cadre tronqué à la fin : ignoré
        w.extend(&frame(512, s, 4)[..100]);
        assert_eq!(committed_end(&h, 0, &w), one);
        w.truncate(one);
        // restes d'un cycle précédent (autres sels), même « validés » : ignorés
        w.extend(frame(512, [9; 8], 5));
        assert_eq!(committed_end(&h, 0, &w), one);
        // reprise au milieu : offsets absolus
        let tail = &w[one..];
        assert_eq!(committed_end(&h, one, tail), one);
    }

    #[test]
    fn bad_headers_are_refused() {
        let s = [0; 8];
        assert!(header(&hdr(512, s)[..20]).is_none());
        assert!(header(&hdr(1000, s)).is_none());
        let mut b = hdr(4096, s);
        b[0] = 0;
        assert!(header(&b).is_none());
        let h = header(&hdr(4096, s)).expect("ok");
        assert!(is_boundary(&h, 0) && is_boundary(&h, HEADER) && is_boundary(&h, HEADER + 4120));
        assert!(!is_boundary(&h, 10) && !is_boundary(&h, HEADER + 1));
    }
}
