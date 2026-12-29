//! Token rendering for a validated subsystem declaration.

use proc_macro2::TokenStream;
use quote::quote;
use syn::{AttrStyle, Attribute, ItemEnum, Path};

use super::DeclaredVariant;

/// Emit the enum and its routing items.
///
/// Callers pass only variants that already have distinct ids in `1..=255`.
/// `runtime` is the path under which the caller reaches the `liburing` crate.
///
/// # Panics
///
/// This function does not panic.
pub(super) fn render(item: &ItemEnum, declared: &[DeclaredVariant], runtime: &Path) -> TokenStream {
    let (outer_attrs, inner_attrs) = split_attrs(&item.attrs);
    let vis = &item.vis;
    let name = &item.ident;
    let id_param = syn::Ident::new("__uring_subsystem_id", proc_macro2::Span::mixed_site());
    let state_binding = syn::Ident::new("__uring_dispatch_state", proc_macro2::Span::mixed_site());
    let callback_binding =
        syn::Ident::new("__uring_dispatch_callback", proc_macro2::Span::mixed_site());
    let completion_binding = syn::Ident::new(
        "__uring_dispatch_completion",
        proc_macro2::Span::mixed_site(),
    );
    let context_binding =
        syn::Ident::new("__uring_dispatch_context", proc_macro2::Span::mixed_site());
    let value_binding = syn::Ident::new("__uring_subsystem_value", proc_macro2::Span::mixed_site());
    let widened_binding =
        syn::Ident::new("__uring_subsystem_widened", proc_macro2::Span::mixed_site());
    let variant_tokens = declared.iter().map(|variant| &variant.tokens);
    let all_entries = declared.iter().map(|variant| {
        let ident = &variant.ident;
        quote!(Self::#ident)
    });
    let from_arms = declared.iter().map(|variant| {
        let ident = &variant.ident;
        let id_literal = &variant.id_literal;
        quote! {
            #id_literal => ::core::option::Option::Some(Self::#ident),
        }
    });
    let dispatch_arms = declared.iter().map(|variant| {
        let ident = &variant.ident;
        let id_literal = &variant.id_literal;
        quote! {
            #id_literal => #callback_binding(#name::#ident, &mut *#state_binding, #completion_binding, #context_binding),
        }
    });
    let assert_ids = declared.iter().map(|variant| {
        let ident = &variant.ident;
        let id_literal = &variant.id_literal;
        quote! {
            {
                let _: [(); 1] = [(); routing_id_in_range(#id_literal)];
                let _: [(); 1] = [(); routing_id_in_range(#name::#ident as ::core::primitive::u8)];
            }
        }
    });

    quote! {
        #(#outer_attrs)*
        #[derive(
            ::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug,
            ::core::cmp::PartialEq, ::core::cmp::Eq, ::core::hash::Hash,
        )]
        #[repr(u8)]
        #vis enum #name {
            #(#inner_attrs)*
            #(#variant_tokens)*
        }

        const _: () = {
            // Function items keep outer constants out of generated binding patterns.
            fn #id_param() {}
            fn #state_binding() {}
            fn #callback_binding() {}
            fn #completion_binding() {}
            fn #context_binding() {}
            fn #value_binding() {}
            fn #widened_binding() {}
            let _ = (#id_param, #state_binding, #callback_binding, #completion_binding, #context_binding, #value_binding, #widened_binding);

            /// Routing helpers for every declared subsystem.
            impl #name {
                /// Every declared subsystem, in source order.
                pub const ALL: &'static [Self] = &[#(#all_entries),*];

                /// Routing byte in 1..=255.
                ///
                /// # Errors
                ///
                /// This function does not return an error.
                ///
                /// # Panics
                ///
                /// This function does not panic.
                #[inline(always)]
                pub const fn id(self) -> ::core::primitive::u8 {
                    self as ::core::primitive::u8
                }

                /// Inverse of id. Returns None for 0 and for any undeclared id.
                ///
                /// # Errors
                ///
                /// This function does not return an error.
                ///
                /// # Panics
                ///
                /// This function does not panic.
                #[inline(always)]
                pub const fn from_id(#id_param: ::core::primitive::u8) -> ::core::option::Option<Self> {
                    match #id_param {
                        #(#from_arms)*
                        _ => ::core::option::Option::None,
                    }
                }

                /// Borrow worker state for statically routed completion handling.
                ///
                /// The returned dispatcher implements `CompletionDispatcher` and accepts
                /// each declared subsystem without owning the worker or allocating.
                /// All callbacks borrow the same state; dropping the dispatcher returns
                /// the exclusive state borrow to its caller.
                ///
                /// # Errors
                ///
                /// Construction does not fail. Dispatch returns `InvalidSubsystemId`
                /// for an undeclared routing byte, or propagates the callback's error.
                ///
                /// # Panics
                ///
                /// Construction does not panic. Dispatch propagates callback panics.
                pub fn dispatcher<'__uring_state, __UringState, __UringCallback>(
                    #state_binding: &'__uring_state mut __UringState,
                    #callback_binding: __UringCallback,
                ) -> impl #runtime::CompletionDispatcher + '__uring_state
                where
                    __UringCallback: ::core::ops::FnMut(
                        Self,
                        &mut __UringState,
                        #runtime::Completion,
                        &mut #runtime::SubmissionContext<'_>,
                    ) -> #runtime::Result<()> + '__uring_state,
                {
                    struct __UringDispatcher<'__uring_state, __UringState, __UringCallback> {
                        state: &'__uring_state mut __UringState,
                        callback: __UringCallback,
                    }

                    impl<__UringState, __UringCallback> #runtime::CompletionDispatcher
                        for __UringDispatcher<'_, __UringState, __UringCallback>
                    where
                        __UringCallback: ::core::ops::FnMut(
                            #name,
                            &mut __UringState,
                            #runtime::Completion,
                            &mut #runtime::SubmissionContext<'_>,
                        ) -> #runtime::Result<()>,
                    {
                        #[inline(always)]
                        fn dispatch(
                            &mut self,
                            #completion_binding: #runtime::Completion,
                            #context_binding: &mut #runtime::SubmissionContext<'_>,
                        ) -> #runtime::Result<()> {
                            let #state_binding = &mut *self.state;
                            let #callback_binding = &mut self.callback;
                            match #completion_binding.operation_id.subsystem_id().raw() {
                                #(#dispatch_arms)*
                                #id_param => ::core::result::Result::Err(
                                    #runtime::UringError::InvalidSubsystemId(#id_param),
                                ),
                            }
                        }
                    }

                    __UringDispatcher {
                        state: #state_binding,
                        callback: #callback_binding,
                    }
                }
            }

            /// Converts a subsystem into its routing byte.
            impl ::core::convert::From<#name> for ::core::primitive::u8 {
                /// Converts a subsystem into its routing byte in `1..=255`.
                ///
                /// # Errors
                ///
                /// This function does not return an error.
                ///
                /// # Panics
                ///
                /// This function does not panic.
                fn from(#value_binding: #name) -> ::core::primitive::u8 {
                    #value_binding.id()
                }
            }

            /// Converts a routing byte into a declared subsystem.
            impl ::core::convert::TryFrom<::core::primitive::u8> for #name {
                /// Byte that is `0` or not a declared subsystem.
                type Error = ::core::primitive::u8;

                /// Converts a routing byte into a subsystem.
                ///
                /// # Errors
                ///
                /// Returns `Err(id)` when `id` is `0` or is not a declared subsystem.
                ///
                /// # Panics
                ///
                /// This function does not panic.
                fn try_from(#id_param: ::core::primitive::u8) -> ::core::result::Result<Self, ::core::primitive::u8> {
                    match Self::from_id(#id_param) {
                        ::core::option::Option::Some(#value_binding) => ::core::result::Result::Ok(#value_binding),
                        ::core::option::Option::None => ::core::result::Result::Err(#id_param),
                    }
                }
            }

            // Each declared subsystem id must sit in 1..=255.
            const fn routing_id_in_range(#id_param: ::core::primitive::u8) -> ::core::primitive::usize {
                let #widened_binding: ::core::primitive::u16 = #id_param as ::core::primitive::u16;
                ((#widened_binding >= 1) && (#widened_binding <= 255)) as ::core::primitive::usize
            }
            #(#assert_ids)*
        };
    }
}

/// Split outer attributes from inner attributes.
///
/// Inner attributes, including inner doc comments, must be emitted inside the
/// enum body. Outer attributes stay in front of the item.
///
/// # Panics
///
/// This function does not panic.
fn split_attrs(attrs: &[Attribute]) -> (Vec<&Attribute>, Vec<&Attribute>) {
    let mut outer = Vec::new();
    let mut inner = Vec::new();
    for attr in attrs {
        if matches!(attr.style, AttrStyle::Inner(_)) {
            inner.push(attr);
        } else {
            outer.push(attr);
        }
    }
    (outer, inner)
}
