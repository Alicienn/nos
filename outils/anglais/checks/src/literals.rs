use proc_macro2::{Literal, TokenTree};

/// Décode un littéral chaîne Rust, y compris les chaînes brutes.
pub fn decode(literal: &Literal) -> Option<String> {
    let text = literal.to_string();
    if text.starts_with('"') || text.starts_with('r') {
        if text.contains("\\\n") {
            let continued = text.replace("\\\n", "\\n");
            syn::parse_str::<syn::LitStr>(&continued)
                .ok()
                .map(|value| value.value())
        } else {
            syn::parse_str::<syn::LitStr>(&text)
                .ok()
                .map(|value| value.value())
        }
    } else {
        None
    }
}

/// Produit un littéral chaîne Rust échappé pour une traduction.
pub fn encode(value: &str) -> String {
    format!("{:?}", value)
}

/// Parcourt récursivement les jetons de littéraux chaîne.
pub fn visit_literals(stream: proc_macro2::TokenStream, f: &mut impl FnMut(Literal)) {
    for token in stream {
        match token {
            TokenTree::Literal(literal) => {
                if decode(&literal).is_some() {
                    f(literal);
                }
            }
            TokenTree::Group(group) => visit_literals(group.stream(), f),
            _ => {}
        }
    }
}
