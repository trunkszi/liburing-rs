//! Token rendering for a validated payload layout.

use proc_macro2::{Literal, Span, TokenStream};
use quote::quote;
use syn::{Ident, Path};

use super::{FieldKind, Layout, PackedField, TaggedArm, VariantStyle, internal};

/// Emit the inherent codec and its runtime trait implementation.
///
/// `runtime` is the path under which the caller reaches the `liburing` crate.
pub(super) fn render(name: &Ident, bits: u32, layout: &Layout, runtime: &Path) -> TokenStream {
    let encode = encode_body(layout);
    let decode = decode_body(bits, layout);
    let raw = internal("raw");
    let type_checks = layout_fields(layout).into_iter().map(|field| {
        let ty = &field.ty;
        let primitive = Ident::new(&format!("u{}", field.bits), Span::mixed_site());
        quote! {
            let _: fn(#ty) -> ::core::primitive::#primitive = ::core::convert::identity::<#ty>;
        }
    });
    quote! {
        impl #name {
            /// Number of low bits occupied by a packed payload.
            ///
            /// Every value returned by [`Self::encode_payload`] fits in this
            /// width and is at most `0x00FF_FFFF_FFFF_FFFF`.
            ///
            /// # Panics
            ///
            /// This constant cannot panic.
            pub const PAYLOAD_BITS: ::core::primitive::u32 = #bits;

            /// Pack `self` into the low [`Self::PAYLOAD_BITS`] bits of a `u64`.
            ///
            /// The upper 8 bits of the returned value are clear.
            ///
            /// # Errors
            ///
            /// This function does not return an error.
            ///
            /// # Panics
            ///
            /// This function does not panic.
            #[inline(always)]
            #[must_use]
            pub const fn encode_payload(&self) -> ::core::primitive::u64 {
                #encode
            }

            /// Unpack a payload produced by [`Self::encode_payload`].
            ///
            /// # Errors
            ///
            /// Returns `Err(raw)` when any bit above the live payload is set,
            /// when the high 8 bits are set, or when `raw` is not a canonical
            /// encoding (unknown tag or unknown fieldless discriminant).
            ///
            /// # Panics
            ///
            /// This function does not panic.
            #[inline(always)]
            #[must_use]
            pub const fn decode_payload(#raw: ::core::primitive::u64)
                -> ::core::result::Result<Self, ::core::primitive::u64>
            {
                #decode
            }
        }

        const _: () = {
            ::core::assert!(#name::PAYLOAD_BITS <= 56);
            #(#type_checks)*
            impl #runtime::OperationPayloadCodec for #name {
                #[inline(always)]
                fn encode_payload(&self) -> #runtime::OperationPayload {
                    #runtime::OperationPayload::new_unchecked(Self::encode_payload(self))
                }

                #[inline(always)]
                fn decode_payload(#raw: #runtime::OperationPayload)
                    -> ::core::result::Result<Self, #runtime::UringError>
                {
                    Self::decode_payload(#raw.raw()).map_err(#runtime::UringError::InvalidPayload)
                }
            }
        };
    }
}

fn layout_fields(layout: &Layout) -> Vec<&PackedField> {
    match layout {
        Layout::Fields { fields, .. } => fields.iter().collect(),
        Layout::Fieldless(_) => Vec::new(),
        Layout::Tagged { variants, .. } => variants
            .iter()
            .flat_map(|variant| variant.fields.iter())
            .collect(),
    }
}

fn encode_body(layout: &Layout) -> TokenStream {
    let raw = internal("raw");
    match layout {
        Layout::Fields { fields, .. } => {
            if fields.is_empty() {
                return quote! {
                    let _ = self;
                    0u64
                };
            }
            let stores = fields.iter().map(|field| {
                let read = field_read(field);
                let shifted = shift_left(quote!((#read as ::core::primitive::u64)), field.offset);
                quote! { #raw |= #shifted; }
            });
            quote! {
                let mut #raw = 0u64;
                #(#stores)*
                #raw
            }
        }
        Layout::Fieldless(arms) => {
            let arms = arms.iter().map(|arm| {
                let name = &arm.name;
                let value = Literal::u64_unsuffixed(arm.discriminant);
                quote! { Self::#name => #value }
            });
            quote! {
                match self {
                    #(#arms,)*
                }
            }
        }
        Layout::Tagged { tag_bits, variants } => {
            let arms = variants
                .iter()
                .map(|variant| tagged_encode_arm(*tag_bits, variant));
            quote! {
                match self {
                    #(#arms,)*
                }
            }
        }
    }
}

fn tagged_encode_arm(tag_bits: u32, variant: &TaggedArm) -> TokenStream {
    let pattern = construct_variant(variant);
    let tag = Literal::u64_unsuffixed(variant.tag);
    let raw = internal("raw");
    if variant.fields.is_empty() {
        return quote! { #pattern => #tag };
    }
    let placed = variant.fields.iter().map(|field| {
        let binding = field_binding(field);
        let offset = tag_bits.saturating_add(field.offset);
        shift_left(quote!((*#binding as ::core::primitive::u64)), offset)
    });
    quote! {
        #pattern => {
            let mut #raw = #tag;
            #(#raw |= #placed;)*
            #raw
        }
    }
}

fn decode_body(bits: u32, layout: &Layout) -> TokenStream {
    let raw = internal("raw");
    match layout {
        Layout::Fields { style, fields } => {
            let guard = high_guard(quote!(#raw), bits);
            let locals = fields.iter().map(|field| field_decode(field, quote!(#raw)));
            let constructed = construct_struct(style, fields);
            quote! {
                #guard
                #(#locals)*
                ::core::result::Result::Ok(#constructed)
            }
        }
        Layout::Fieldless(arms) => {
            let arms = arms.iter().map(|arm| {
                let name = &arm.name;
                let value = Literal::u64_unsuffixed(arm.discriminant);
                quote! { #value => ::core::result::Result::Ok(Self::#name) }
            });
            quote! {
                if #raw > 0x00FF_FFFF_FFFF_FFFFu64 {
                    return ::core::result::Result::Err(#raw);
                }
                match #raw {
                    #(#arms,)*
                    _ => ::core::result::Result::Err(#raw),
                }
            }
        }
        Layout::Tagged { tag_bits, variants } => tagged_decode(*tag_bits, variants),
    }
}

fn tagged_decode(tag_bits: u32, variants: &[TaggedArm]) -> TokenStream {
    let raw = internal("raw");
    let body = internal("body");
    let tag = internal("tag");
    let arms = variants.iter().map(|variant| {
        let tag = Literal::u64_unsuffixed(variant.tag);
        let guard = high_guard(quote!(#body), variant.field_bits);
        let locals = variant
            .fields
            .iter()
            .map(|field| field_decode(field, quote!(#body)));
        let constructed = construct_variant(variant);
        quote! {
            #tag => {
                #guard
                #(#locals)*
                ::core::result::Result::Ok(#constructed)
            }
        }
    });
    let split = if tag_bits == 0 {
        quote! {
            let #tag = 0u64;
            let #body = #raw;
        }
    } else {
        let mask = tag_mask(tag_bits);
        quote! {
            let #tag = #raw & #mask;
            let #body = #raw >> #tag_bits;
        }
    };
    // The tag remains a u64 even when a sole variant forces its value to zero.
    quote! {
        if #raw > 0x00FF_FFFF_FFFF_FFFFu64 {
            return ::core::result::Result::Err(#raw);
        }
        #split
        match #tag {
            #(#arms)*
            _ => ::core::result::Result::Err(#raw),
        }
    }
}

fn field_decode(field: &PackedField, source: TokenStream) -> TokenStream {
    let binding = field_binding(field);
    let ty = &field.ty;
    let masked = mask_shift(source, field.offset, field.bits);
    quote! { let #binding = (#masked) as #ty; }
}

fn named_field(field: &PackedField) -> TokenStream {
    let binding = field_binding(field);
    match &field.kind {
        FieldKind::Named(name) => quote!(#name: #binding),
        FieldKind::Unnamed(_) => quote!(#binding),
    }
}

fn construct_struct(style: &VariantStyle, fields: &[PackedField]) -> TokenStream {
    let names = fields.iter().map(named_field);
    match style {
        VariantStyle::Unit => quote!(Self),
        VariantStyle::Named => quote!(Self { #(#names),* }),
        VariantStyle::Unnamed => quote!(Self(#(#names),*)),
    }
}

fn construct_variant(variant: &TaggedArm) -> TokenStream {
    let name = &variant.name;
    let names = variant.fields.iter().map(named_field);
    match variant.style {
        VariantStyle::Unit => quote!(Self::#name),
        VariantStyle::Named => quote!(Self::#name { #(#names),* }),
        VariantStyle::Unnamed => quote!(Self::#name(#(#names),*)),
    }
}

fn field_binding(field: &PackedField) -> Ident {
    field.binding.clone()
}

fn field_read(field: &PackedField) -> TokenStream {
    match &field.kind {
        FieldKind::Named(name) => quote!(self.#name),
        FieldKind::Unnamed(index) => quote!(self.#index),
    }
}

fn shift_left(value: TokenStream, offset: u32) -> TokenStream {
    if offset == 0 {
        value
    } else {
        quote!((#value) << #offset)
    }
}

fn mask_shift(source: TokenStream, offset: u32, bits: u32) -> TokenStream {
    let mask = Literal::u64_suffixed(field_mask(bits));
    if offset == 0 {
        quote!((#source) & #mask)
    } else {
        quote!(((#source) >> #offset) & #mask)
    }
}

fn high_guard(source: TokenStream, bits: u32) -> TokenStream {
    let raw = internal("raw");
    if bits == 0 {
        quote! {
            if #source != 0 {
                return ::core::result::Result::Err(#raw);
            }
        }
    } else {
        quote! {
            if (#source >> #bits) != 0 {
                return ::core::result::Result::Err(#raw);
            }
        }
    }
}

fn field_mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

fn tag_mask(tag_bits: u32) -> Literal {
    Literal::u64_unsuffixed(field_mask(tag_bits))
}
