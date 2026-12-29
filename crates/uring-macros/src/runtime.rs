//! Resolution of the path through which generated code reaches the runtime crate.

use proc_macro_crate::{FoundCrate, crate_name};
use syn::{Path, Result, parse_quote};

/// Return the absolute path of the `liburing` crate as named by the calling package.
///
/// Integration tests, examples, benches, and doctests of the runtime package
/// see it as an external crate, so an expansion inside that package still
/// uses its published name. A caller whose manifest does not list the runtime,
/// or that is built without a Cargo manifest, also gets the published name:
/// the crate can then be supplied by `extern crate` or `--extern`.
///
/// # Errors
///
/// Returns an error at the macro call when the dependency alias is not a
/// usable crate identifier.
pub(crate) fn runtime_path() -> Result<Path> {
    match crate_name("liburing") {
        Ok(FoundCrate::Name(alias)) => {
            let alias = syn::parse_str::<syn::Ident>(&alias)?;
            Ok(parse_quote!(::#alias))
        }
        Ok(FoundCrate::Itself) | Err(_) => Ok(parse_quote!(::liburing)),
    }
}
