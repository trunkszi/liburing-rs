//! Expansion of [`OperationPayloadCodec`](crate::derive_operation_payload_codec).

mod render;

use proc_macro2::{Span, TokenStream};
use syn::{
    Data, DataEnum, DataStruct, DeriveInput, Error, Expr, Fields, Ident, Index, Result, Type,
    Variant, spanned::Spanned,
};

use crate::runtime::runtime_path;

const MAX_BITS: u32 = 56;
const MAX_RAW: u64 = 0x00FF_FFFF_FFFF_FFFF;

enum Layout {
    Fields {
        style: VariantStyle,
        fields: Vec<PackedField>,
    },
    Fieldless(Vec<Arm>),
    Tagged {
        tag_bits: u32,
        variants: Vec<TaggedArm>,
    },
}

struct PackedField {
    bits: u32,
    offset: u32,
    ty: Type,
    kind: FieldKind,
    binding: Ident,
}

enum FieldKind {
    Named(Ident),
    Unnamed(Index),
}

struct Arm {
    name: Ident,
    discriminant: u64,
}

struct TaggedArm {
    name: Ident,
    tag: u64,
    style: VariantStyle,
    fields: Vec<PackedField>,
    field_bits: u32,
}

enum VariantStyle {
    Unit,
    Named,
    Unnamed,
}

/// Build the inherent payload codec for one derive input.
pub(crate) fn expand(input: TokenStream) -> Result<TokenStream> {
    let input: DeriveInput = syn::parse2(input)?;
    if !input.generics.params.is_empty() || input.generics.where_clause.is_some() {
        return Err(Error::new_spanned(
            input.generics,
            "OperationPayloadCodec does not support generic types",
        ));
    }
    let layout = match &input.data {
        Data::Struct(data) => {
            let (style, fields) = struct_fields(data)?;
            Layout::Fields { style, fields }
        }
        Data::Enum(data) => enum_layout(data)?,
        Data::Union(_) => {
            return Err(Error::new_spanned(
                input,
                "OperationPayloadCodec does not support unions",
            ));
        }
    };
    let bits = layout_bits(&layout);
    if bits > MAX_BITS {
        return Err(Error::new(
            input.ident.span(),
            format!("OperationPayloadCodec packed width is {bits} bits; the maximum is 56"),
        ));
    }
    Ok(render::render(
        &input.ident,
        bits,
        &layout,
        &runtime_path()?,
    ))
}

fn layout_bits(layout: &Layout) -> u32 {
    match layout {
        Layout::Fields { fields, .. } => fields.iter().map(|field| field.bits).sum(),
        Layout::Fieldless(arms) => arms
            .iter()
            .map(|arm| value_bits(arm.discriminant))
            .max()
            .unwrap_or(0),
        Layout::Tagged { tag_bits, variants } => {
            let widest = variants
                .iter()
                .map(|variant| variant.field_bits)
                .max()
                .unwrap_or(0);
            tag_bits.saturating_add(widest)
        }
    }
}

fn struct_fields(data: &DataStruct) -> Result<(VariantStyle, Vec<PackedField>)> {
    let style = match &data.fields {
        Fields::Unit => VariantStyle::Unit,
        Fields::Named(_) => VariantStyle::Named,
        Fields::Unnamed(_) => VariantStyle::Unnamed,
    };
    Ok((style, pack_fields(&data.fields)?))
}

fn enum_layout(data: &DataEnum) -> Result<Layout> {
    if data.variants.is_empty() {
        return Err(Error::new_spanned(
            data.enum_token,
            "OperationPayloadCodec requires at least one variant",
        ));
    }
    let data_carrying = data
        .variants
        .iter()
        .any(|variant| !matches!(variant.fields, Fields::Unit));
    if data_carrying {
        tagged_layout(data)
    } else {
        Ok(Layout::Fieldless(fieldless_arms(&data.variants)?))
    }
}

fn tagged_layout(data: &DataEnum) -> Result<Layout> {
    let tag_bits = tag_width(data.variants.len())?;
    let mut variants = Vec::new();
    for (index, variant) in data.variants.iter().enumerate() {
        if variant.discriminant.is_some() {
            return Err(Error::new_spanned(
                variant,
                "explicit discriminants require a fieldless enum",
            ));
        }
        let fields = pack_fields(&variant.fields)?;
        let field_bits = sum_bits(&fields).map_err(|error| Error::new(variant.span(), error))?;
        let style = match &variant.fields {
            Fields::Unit => VariantStyle::Unit,
            Fields::Named(_) => VariantStyle::Named,
            Fields::Unnamed(_) => VariantStyle::Unnamed,
        };
        variants.push(TaggedArm {
            name: variant.ident.clone(),
            tag: u64::try_from(index)
                .map_err(|_| Error::new_spanned(variant, "variant tag does not fit in 56 bits"))?,
            style,
            fields,
            field_bits,
        });
    }
    let total = tag_bits
        .checked_add(
            variants
                .iter()
                .map(|variant| variant.field_bits)
                .max()
                .unwrap_or(0),
        )
        .ok_or_else(|| Error::new_spanned(data.enum_token, "packed width overflows"))?;
    if total > MAX_BITS {
        return Err(Error::new_spanned(
            data.enum_token,
            format!("OperationPayloadCodec packed width is {total} bits; the maximum is 56"),
        ));
    }
    Ok(Layout::Tagged { tag_bits, variants })
}

fn fieldless_arms<'a>(variants: impl IntoIterator<Item = &'a Variant>) -> Result<Vec<Arm>> {
    let mut next = 0u64;
    let mut overflowed = false;
    let mut arms: Vec<Arm> = Vec::new();
    for variant in variants {
        let discriminant = if let Some((_, expr)) = &variant.discriminant {
            literal_u64(expr)?
        } else if overflowed {
            return Err(Error::new_spanned(
                variant,
                "implicit discriminant overflows 64 bits",
            ));
        } else {
            next
        };
        if discriminant > MAX_RAW {
            return Err(Error::new_spanned(
                variant,
                "discriminant does not fit in 56 bits",
            ));
        }
        if arms.iter().any(|arm| arm.discriminant == discriminant) {
            return Err(Error::new_spanned(
                variant,
                "fieldless discriminants must be unique",
            ));
        }
        arms.push(Arm {
            name: variant.ident.clone(),
            discriminant,
        });
        match discriminant.checked_add(1) {
            Some(value) => next = value,
            None => overflowed = true,
        }
    }
    Ok(arms)
}

fn pack_fields(fields: &Fields) -> Result<Vec<PackedField>> {
    let mut packed = Vec::new();
    let mut offset = 0u32;
    for (index, field) in fields.iter().enumerate() {
        let bits = integer_bits(&field.ty)?;
        let binding = internal(&format!("field_{index}"));
        let kind = if let Some(name) = &field.ident {
            FieldKind::Named(name.clone())
        } else {
            FieldKind::Unnamed(Index::from(index))
        };
        packed.push(PackedField {
            bits,
            offset,
            ty: field.ty.clone(),
            kind,
            binding,
        });
        offset = offset.checked_add(bits).ok_or_else(|| {
            Error::new_spanned(&field.ty, "OperationPayloadCodec field widths overflow")
        })?;
    }
    if offset > MAX_BITS {
        return Err(Error::new_spanned(
            fields,
            format!("OperationPayloadCodec packed width is {offset} bits; the maximum is 56"),
        ));
    }
    Ok(packed)
}

fn integer_bits(ty: &Type) -> Result<u32> {
    let Type::Path(path) = ty else {
        return Err(bad_field(ty));
    };
    if path.qself.is_some() {
        return Err(bad_field(ty));
    }
    let segments: Vec<_> = path.path.segments.iter().collect();
    if segments.iter().any(|segment| !segment.arguments.is_empty()) {
        return Err(bad_field(ty));
    }
    let segment = match segments.as_slice() {
        [primitive] if path.path.leading_colon.is_none() => *primitive,
        [root, module, primitive]
            if (root.ident == "core" || root.ident == "std") && module.ident == "primitive" =>
        {
            *primitive
        }
        _ => return Err(bad_field(ty)),
    };
    match segment.ident.to_string().as_str() {
        "u8" => Ok(8),
        "u16" => Ok(16),
        "u32" => Ok(32),
        _ => Err(bad_field(ty)),
    }
}

fn bad_field(ty: &Type) -> Error {
    Error::new_spanned(
        ty,
        "OperationPayloadCodec fields must be primitive u8, u16, or u32, optionally qualified by \
         core::primitive or std::primitive",
    )
}

fn literal_u64(expr: &Expr) -> Result<u64> {
    match expr {
        Expr::Lit(literal) => match &literal.lit {
            syn::Lit::Int(value) => value.base10_parse::<u64>(),
            _ => Err(Error::new_spanned(
                expr,
                "discriminant must be an integer literal",
            )),
        },
        Expr::Paren(inner) => literal_u64(&inner.expr),
        Expr::Group(inner) => literal_u64(&inner.expr),
        _ => Err(Error::new_spanned(
            expr,
            "discriminant must be an integer literal",
        )),
    }
}

fn tag_width(count: usize) -> Result<u32> {
    if count == 0 {
        return Err(Error::new(
            proc_macro2::Span::call_site(),
            "OperationPayloadCodec requires at least one variant",
        ));
    }
    if count == 1 {
        return Ok(0);
    }
    Ok(usize::BITS - (count - 1).leading_zeros())
}

fn value_bits(value: u64) -> u32 {
    if value == 0 {
        0
    } else {
        u64::BITS - value.leading_zeros()
    }
}

fn sum_bits(fields: &[PackedField]) -> core::result::Result<u32, &'static str> {
    fields.iter().try_fold(0u32, |total, field| {
        total
            .checked_add(field.bits)
            .ok_or("OperationPayloadCodec field widths overflow")
    })
}

/// Name a generated binding so that caller items cannot capture or shadow it.
fn internal(name: &str) -> Ident {
    Ident::new(&format!("__uring_payload_{name}"), Span::mixed_site())
}
