//! Expand `define_subsystems!` into a fieldless subsystem enum.
//!
//! The generated tokens are plain Rust items: the enum, routing helpers,
//! conversion impls, a shared-state completion dispatcher, and a const-range check.

mod render;

use proc_macro2::{Literal, TokenStream};
use quote::quote;
use syn::{Attribute, Expr, Fields, ItemEnum, Lit, LitInt, Variant, ext::IdentExt};

use crate::runtime::runtime_path;

/// One accepted unit variant, in source order.
struct DeclaredVariant {
    ident: syn::Ident,
    id: u8,
    id_literal: Literal,
    tokens: TokenStream,
}

/// Expands `define_subsystems!` into a `repr(u8)` subsystem enum.
///
/// The input is one enum item. Success yields that enum (with macro-supplied
/// derives and representation), `id` / `from_id` / `dispatcher`, `From` and
/// `TryFrom` impls, and a const assertion that every id is in `1..=255`.
/// Failure yields an error and no enum.
///
/// # Errors
///
/// Returns a spanned error when:
///
/// - `input` is not an enum item;
/// - the enum is generic or has a where clause;
/// - the enum has no variants;
/// - the enum or a variant already has a `derive` or `repr` attribute;
/// - the enum or a variant has a `cfg` or `cfg_attr` attribute;
/// - a variant name conflicts with a generated routing helper or conversion;
/// - a variant has fields;
/// - a variant has no discriminant, or the discriminant is not an integer literal (parentheses and
///   invisible groups around a single literal are accepted; arithmetic is not);
/// - an id is `0`, which is reserved for the proactor-internal control operations;
/// - an id is outside `1..=255`;
/// - two variants share an id (the error spans the later variant).
///
/// # Panics
///
/// This function does not panic.
pub(crate) fn expand(input: TokenStream) -> syn::Result<TokenStream> {
    let item = syn::parse2::<ItemEnum>(input)?;
    expand_enum(&item)
}

/// Validate `item` and render it, or return the first spanned error.
///
/// # Errors
///
/// Returns the same failures as [`expand`], except that a token stream which
/// is not an enum is rejected before this function is called.
///
/// # Panics
///
/// This function does not panic.
fn expand_enum(item: &ItemEnum) -> syn::Result<TokenStream> {
    reject_generics(item)?;
    reject_input_attributes(&item.attrs)?;
    let declared = collect_variants(item)?;
    Ok(render::render(item, &declared, &runtime_path()?))
}

/// Reject type, lifetime, const, and where-clause generics.
///
/// # Errors
///
/// Returns an error spanning the generic parameter list when the enum is not
/// a plain item. Generated impls name the enum with no generic arguments.
///
/// # Panics
///
/// This function does not panic.
fn reject_generics(item: &ItemEnum) -> syn::Result<()> {
    let has_params = !item.generics.params.is_empty();
    let has_where = item.generics.where_clause.is_some();
    if !has_params && !has_where {
        return Ok(());
    }
    Err(syn::Error::new_spanned(
        &item.generics,
        "define_subsystems! does not support generic enums",
    ))
}

/// Reject macro-supplied and conditional attributes.
///
/// Conditional attributes cannot be retained on the enum alone: routing
/// helpers must reference exactly the variants present in the enum. Callers
/// can conditionally declare the entire macro invocation instead.
///
/// # Errors
///
/// Returns one error per `derive`, `repr`, `cfg`, or `cfg_attr` attribute.
/// The errors are combined so every offending attribute is reported together.
///
/// # Panics
///
/// This function does not panic.
fn reject_input_attributes(attrs: &[Attribute]) -> syn::Result<()> {
    let mut found: Option<syn::Error> = None;
    for attr in attrs {
        let Some(name) = forbidden_attribute_name(attr) else {
            continue;
        };
        let message = if matches!(name, "cfg" | "cfg_attr") {
            format!(
                "`#[{name}]` is not supported by define_subsystems!; conditionally declare the \
                 entire macro invocation instead"
            )
        } else {
            format!("`#[{name}]` is supplied by the macro and must not be written in the input")
        };
        let err = syn::Error::new_spanned(attr, message);
        found = Some(fold_error(found, err));
    }
    match found {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Combine `err` into an existing spanned error, or start a new one.
///
/// # Panics
///
/// This function does not panic.
fn fold_error(found: Option<syn::Error>, err: syn::Error) -> syn::Error {
    match found {
        Some(mut existing) => {
            existing.combine(err);
            existing
        }
        None => err,
    }
}

/// Return the name of an attribute unsupported in the macro input.
///
/// # Panics
///
/// This function does not panic.
fn forbidden_attribute_name(attr: &Attribute) -> Option<&'static str> {
    if attr.path().is_ident("derive") {
        Some("derive")
    } else if attr.path().is_ident("repr") {
        Some("repr")
    } else if attr.path().is_ident("cfg") {
        Some("cfg")
    } else if attr.path().is_ident("cfg_attr") {
        Some("cfg_attr")
    } else {
        None
    }
}

/// Parse every variant into a declared subsystem id.
///
/// # Errors
///
/// Returns an error when the enum is empty, or when the first invalid variant
/// has fields, a forbidden attribute, a missing or non-literal discriminant,
/// an id of `0`, an id outside `1..=255`, or an id already used by an earlier
/// variant.
///
/// # Panics
///
/// This function does not panic.
fn collect_variants(item: &ItemEnum) -> syn::Result<Vec<DeclaredVariant>> {
    if item.variants.is_empty() {
        return Err(syn::Error::new_spanned(
            &item.ident,
            "define_subsystems! rejects an empty enum",
        ));
    }
    let mut declared = Vec::new();
    for variant in &item.variants {
        let next = declare_variant(variant, &declared)?;
        declared.push(next);
    }
    Ok(declared)
}

/// Validate one variant and own the tokens that will be emitted for it.
///
/// # Errors
///
/// Returns a spanned error for a reserved name, fields, an unsupported attribute, a missing
/// or non-literal discriminant, id `0`, an id outside `1..=255`, or a
/// duplicate id. Duplicate errors span this later variant.
///
/// # Panics
///
/// This function does not panic.
fn declare_variant(
    variant: &Variant,
    declared: &[DeclaredVariant],
) -> syn::Result<DeclaredVariant> {
    reject_input_attributes(&variant.attrs)?;
    let name = variant.ident.unraw().to_string();
    if matches!(
        name.as_str(),
        "ALL" | "id" | "from_id" | "dispatcher" | "try_from"
    ) {
        return Err(syn::Error::new_spanned(
            &variant.ident,
            format!("subsystem variant `{name}` conflicts with a generated routing item"),
        ));
    }
    if !matches!(variant.fields, Fields::Unit) {
        return Err(syn::Error::new_spanned(
            variant,
            "subsystem variants must be unit variants",
        ));
    }
    let Some((_, expr)) = &variant.discriminant else {
        return Err(syn::Error::new_spanned(
            variant,
            "every subsystem variant needs an explicit integer-literal discriminant",
        ));
    };
    let int_lit = integer_literal(expr)?;
    let value = int_lit.base10_parse::<u64>()?;
    let id = match u8::try_from(value) {
        Ok(0) => {
            return Err(syn::Error::new_spanned(
                expr,
                "subsystem id 0 is reserved for the proactor-internal control operations",
            ));
        }
        Ok(id) => id,
        Err(_) => {
            return Err(syn::Error::new_spanned(
                expr,
                format!("subsystem id {value} is outside 1..=255"),
            ));
        }
    };
    if let Some(previous) = declared.iter().find(|earlier| earlier.id == id) {
        return Err(syn::Error::new_spanned(
            variant,
            format!(
                "duplicate subsystem id {id}, already used by `{}`",
                previous.ident
            ),
        ));
    }
    let id_literal = u8_literal(id, int_lit.span());
    let ident = variant.ident.clone();
    let attrs = &variant.attrs;
    let tokens = quote! {
        #(#attrs)*
        #ident = #id_literal,
    };
    Ok(DeclaredVariant {
        ident,
        id,
        id_literal,
        tokens,
    })
}

/// Peel parentheses and invisible groups until an integer literal remains.
///
/// # Errors
///
/// Returns an error spanning the discriminant expression when it is not an
/// integer literal. Implicit discriminants never reach this function.
/// Arithmetic and other operators are rejected here.
///
/// # Panics
///
/// This function does not panic.
fn integer_literal(expr: &Expr) -> syn::Result<&LitInt> {
    let mut current = expr;
    loop {
        match current {
            Expr::Group(group) => current = &group.expr,
            Expr::Paren(paren) => current = &paren.expr,
            Expr::Lit(lit) => match &lit.lit {
                Lit::Int(int_lit) => return Ok(int_lit),
                _ => break,
            },
            _ => break,
        }
    }
    Err(syn::Error::new_spanned(
        current,
        "subsystem discriminants must be integer literals; implicit discriminants and arithmetic \
         are not allowed",
    ))
}

/// Build a suffixed `u8` literal that keeps the source discriminant span.
///
/// # Panics
///
/// This function does not panic.
fn u8_literal(id: u8, span: proc_macro2::Span) -> Literal {
    let mut literal = Literal::u8_suffixed(id);
    literal.set_span(span);
    literal
}
