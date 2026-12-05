//! Tour guidé Rust — à lire dans l’ordre.
#![allow(dead_code)]
//!
//! Si tu viens de C / C++ / Java / Go : ce n’est pas « encore un langage compilé ».
//! Le compilateur refuse les programmes que ces langages laisseraient passer
//! (use-after-free, data race, `null` oublié).
//!
//! Lance les exemples : `cargo test tour`

/// # 1. Ownership
///
/// En C tu `malloc` / `free`. En Java le GC ramasse. En Rust **une valeur a un seul
/// propriétaire**. Quand le propriétaire sort du scope, la valeur est droppée
/// (comme un unique_ptr C++ obligatoire).
///
/// `s2 = s1` **déplace** `s1` : tu ne peux plus utiliser `s1` ensuite.
pub fn ownership_move() -> String {
    let s1 = String::from("hello");
    let s2 = s1;
    // `s1` n’est plus utilisable ici (erreur de compile si tu décommentes) :
    // println!("{s1}");
    s2
}

/// # 2. Emprunts (`&` / `&mut`)
///
/// Au lieu de copier ou de déplacer, tu **prêtes** :
/// - `&T` : autant de lecteurs que tu veux, **pas** d’écriture en même temps
/// - `&mut T` : un seul écrivain, **aucun** autre emprunt en même temps
///
/// C’est le borrow checker. En C ce serait un pointeur ; ici la durée de vie
/// de l’emprunt est vérifiée à la compilation (pas de dangling pointer).
pub fn borrow_len(s: &str) -> usize {
    s.len()
}

pub fn borrow_push(s: &mut String) {
    s.push_str("!");
}

/// # 3. `String` vs `&str`
///
/// - `&str` : vue (slice) sur du texte UTF-8 — souvent un littéral `"..."` ou
///   un morceau d’un `String`. Léger, ne possède pas le buffer.
/// - `String` : buffer possédé, grandit, alloué sur le tas.
///
/// En C : `char*` vs buffer `malloc`. En Java : un peu `String` (immuable) vs
/// `StringBuilder`, mais ici la distinction possession / vue est dans le type.
pub fn string_vs_str(owned: String) -> usize {
    let view: &str = &owned;
    view.chars().count()
}

/// # 4. `Option` — plus de `null`
///
/// `Option<T>` = `Some(valeur)` ou `None`. Pas de NPE Java / segfault C :
/// tu dois gérer les deux cas (`match`, `if let`, `unwrap` seulement si tu
/// es sûr — à éviter dans du vrai code).
pub fn first_word(text: &str) -> Option<&str> {
    text.split_whitespace().next()
}

/// # 5. `Result` et l’opérateur `?`
///
/// Les I/O (et beaucoup d’API) retournent `Result<T, E>` : `Ok(t)` ou `Err(e)`.
/// Le `?` propage l’erreur au caller — plus honnête que les exceptions Java
/// (visibles dans le type) et que les `errno` C (faciles à oublier).
pub fn parse_positive(n: &str) -> Result<u32, String> {
    let value: u32 = n.parse().map_err(|_| format!("pas un entier: {n}"))?;
    if value == 0 {
        return Err("attendu un entier > 0".into());
    }
    Ok(value)
}

/// # 6. Itérateurs
///
/// Chaînes lazy (`split`, `filter`, `map`) évaluées au `count` / `collect`.
/// Pas de boucle indexée, donc pas de débordement de tableau.
pub fn count_long_words(text: &str, min_len: usize) -> usize {
    text.split_whitespace()
        .filter(|w| w.chars().count() >= min_len)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn move_gives_new_owner() {
        assert_eq!(ownership_move(), "hello");
    }

    #[test]
    fn borrows_read_and_write() {
        let mut s = String::from("rust");
        assert_eq!(borrow_len(&s), 4);
        borrow_push(&mut s);
        assert_eq!(s, "rust!");
    }

    #[test]
    fn utf8_char_count_not_bytes() {
        assert_eq!(string_vs_str("été".into()), 3);
    }

    #[test]
    fn option_some_and_none() {
        assert_eq!(first_word("bonjour rust"), Some("bonjour"));
        assert_eq!(first_word("   "), None);
    }

    #[test]
    fn result_ok_and_err() {
        assert_eq!(parse_positive("10"), Ok(10));
        assert!(parse_positive("0").is_err());
        assert!(parse_positive("nope").is_err());
    }

    #[test]
    fn iterators_filter() {
        assert_eq!(count_long_words("un deux trois quatre", 4), 3);
    }
}
