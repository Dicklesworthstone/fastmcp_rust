//! Procedural macros for FastMCP.
//!
//! This crate provides attribute macros for defining MCP handlers:
//! - `#[tool]` - Define a tool handler
//! - `#[resource]` - Define a resource handler
//! - `#[prompt]` - Define a prompt handler
//! - `#[extension]` - Define a sealed typed extension handler (`extension-authoring`)
//!
//! MCP 2026-07-28 support is under implementation and remains unverified. The
//! public protocol constant is still `2024-11-05`, and macro source presence
//! is not aggregate conformance or release evidence. Async handler forms await
//! the caller-owned request future directly and do not create or re-enter a
//! runtime. Their synchronous trait entry points report explicit misuse.
//!
//! # Example
//!
//! ```ignore
//! use fastmcp_rust::prelude::*;
//!
//! /// Greets a user by name.
//! #[tool]
//! async fn greet(
//!     ctx: &McpContext,
//!     /// The name to greet
//!     name: String,
//! ) -> McpResult<String> {
//!     ctx.checkpoint()?;
//!     Ok(format!("Hello, {name}!"))
//! }
//!
//! /// A configuration file resource.
//! #[resource(uri = "config://app")]
//! fn app_config(ctx: &McpContext) -> McpResult<String> {
//!     ctx.checkpoint()?;
//!     std::fs::read_to_string("config.json")
//!         .map_err(|error| McpError::internal_error(error.to_string()))
//! }
//!
//! /// A code review prompt.
//! #[prompt]
//! async fn code_review(
//!     ctx: &McpContext,
//!     /// The code to review
//!     code: String,
//! ) -> McpResult<Vec<PromptMessage>> {
//!     ctx.checkpoint()?;
//!     Ok(vec![PromptMessage {
//!         role: Role::User,
//!         content: Content::Text { text: format!("Review this code:\n\n{code}") },
//!     }])
//! }
//! ```
//!
//! # Role in the System
//!
//! `fastmcp-derive` is the **ergonomics layer** of FastMCP. The attribute
//! macros expand handler functions into the trait implementations used by
//! `fastmcp-server`, and they also generate JSON Schema metadata consumed by
//! `fastmcp-protocol` during tool registration.
//!
//! Most users never need to depend on this crate directly; it is re-exported
//! by the `fastmcp-rust` façade for `use fastmcp_rust::prelude::*`.

#![forbid(unsafe_code)]

#[cfg(feature = "extension-authoring")]
mod extension;

use std::collections::HashMap;

use proc_macro::TokenStream;
use proc_macro_crate::{FoundCrate, crate_name};
use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::{format_ident, quote};
use syn::ext::IdentExt as _;
use syn::spanned::Spanned as _;
use syn::{
    Attribute, FnArg, Ident, ItemFn, Lit, LitStr, Meta, Pat, Token, Type, parse::Parse,
    parse::ParseStream, parse_macro_input,
};

/// Defines a typed extension handler using the sealed facade contract.
///
/// The function takes `ExtensionContext<'_, Settings>` by value followed by an
/// owned request, and returns `McpResult<Response>`. Both synchronous and async
/// functions are supported; the generated adapter runs in the caller's future.
/// The generated `FunctionNameExtension` unit struct has a `register` method
/// that installs its typed handler into an `ExtensionBuilder` before freeze.
///
/// Required attributes are `method`, `params_schema`, and `result_schema`, all
/// string literals. Cargo dependency renames are resolved automatically. Use
/// `crate = "facade_alias"` to select one actual facade dependency when multiple
/// facade dependencies are declared. Component crates are never a fallback.
///
/// ```ignore
/// #[extension(
///     method = "com.example/search",
///     params_schema = "com.example/SearchRequest",
///     result_schema = "com.example/SearchResponse",
/// )]
/// async fn search(
///     context: ExtensionContext<'_, SearchSettings>,
///     request: SearchRequest,
/// ) -> McpResult<SearchResponse> {
///     context.checkpoint()?;
///     Ok(SearchResponse { query: request.query })
/// }
/// ```
#[cfg(feature = "extension-authoring")]
#[proc_macro_attribute]
pub fn extension(attr: TokenStream, item: TokenStream) -> TokenStream {
    extension::expand(attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Crate paths used by handler macro expansions.
///
/// When the consumer depends on the `fastmcp-rust` facade, every generated
/// path goes through its private re-export namespace. Otherwise, direct
/// `fastmcp-derive` consumers retain the narrower subcrate arrangement used by
/// this workspace. Both routes honor Cargo dependency renames.
struct HandlerCratePaths {
    core: TokenStream2,
    protocol: TokenStream2,
    server: TokenStream2,
}

struct ToolCratePaths {
    handler: HandlerCratePaths,
    serde_json: TokenStream2,
}

fn found_crate_path(found: FoundCrate, package: &str) -> TokenStream2 {
    match found {
        FoundCrate::Itself if package == "fastmcp-rust" => quote!(::fastmcp_rust),
        FoundCrate::Itself => quote!(crate),
        FoundCrate::Name(name) => {
            let ident = Ident::new(&name.replace('-', "_"), Span::call_site());
            quote!(::#ident)
        }
    }
}

fn direct_crate_path(package: &str) -> syn::Result<TokenStream2> {
    // This crate's own unit tests expand handlers to inspect their tokens,
    // never to compile them, and its manifest deliberately depends on no
    // runtime crate. There, an unresolved package names its canonical crate.
    #[cfg(test)]
    if crate_name(package).is_err() {
        let ident = Ident::new(&package.replace('-', "_"), Span::call_site());
        return Ok(quote!(::#ident));
    }
    crate_name(package)
        .map(|found| found_crate_path(found, package))
        .map_err(|error| {
            syn::Error::new(
                Span::call_site(),
                format!(
                    "FastMCP macro expansion requires either the `fastmcp-rust` facade or a direct `{package}` dependency: {error}"
                ),
            )
        })
}

fn handler_crate_paths() -> syn::Result<HandlerCratePaths> {
    if let Ok(found) = crate_name("fastmcp-rust") {
        let facade = found_crate_path(found, "fastmcp-rust");
        return Ok(HandlerCratePaths {
            core: quote!(#facade::__private::core),
            protocol: quote!(#facade::__private::protocol),
            server: quote!(#facade::__private::server),
        });
    }

    Ok(HandlerCratePaths {
        core: direct_crate_path("fastmcp-core")?,
        protocol: direct_crate_path("fastmcp-protocol")?,
        server: direct_crate_path("fastmcp-server")?,
    })
}

fn tool_crate_paths() -> syn::Result<ToolCratePaths> {
    Ok(ToolCratePaths {
        handler: handler_crate_paths()?,
        serde_json: serde_json_crate_path()?,
    })
}

fn serde_json_crate_path() -> syn::Result<TokenStream2> {
    if let Ok(found) = crate_name("fastmcp-rust") {
        let facade = found_crate_path(found, "fastmcp-rust");
        Ok(quote!(#facade::__private::serde_json))
    } else {
        direct_crate_path("serde_json")
    }
}

fn schema_protocol_crate_path() -> syn::Result<TokenStream2> {
    if let Ok(found) = crate_name("fastmcp-rust") {
        let facade = found_crate_path(found, "fastmcp-rust");
        Ok(quote!(#facade::__private::protocol))
    } else {
        direct_crate_path("fastmcp-protocol")
    }
}

/// Extracts documentation from attributes.
fn extract_doc_comments(attrs: &[Attribute]) -> Option<String> {
    let docs: Vec<String> = attrs
        .iter()
        .filter_map(|attr| {
            if attr.path().is_ident("doc") {
                if let Meta::NameValue(nv) = &attr.meta {
                    if let syn::Expr::Lit(syn::ExprLit {
                        lit: Lit::Str(s), ..
                    }) = &nv.value
                    {
                        return Some(s.value().trim().to_string());
                    }
                }
            }
            None
        })
        .collect();

    if docs.is_empty() {
        None
    } else {
        Some(docs.join("\n"))
    }
}

/// Checks if a type is `&McpContext`.
fn is_mcp_context_ref(ty: &Type) -> bool {
    if let Type::Reference(type_ref) = ty {
        if let Type::Path(type_path) = type_ref.elem.as_ref() {
            return type_path
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "McpContext");
        }
    }
    false
}

/// Checks whether a parameter is the macro's optional MRTR resume input.
///
/// A resumable handler runs once before the peer has supplied any embedded
/// input and again only after the router has validated a completed exchange.
/// `Option<&MrtrCompletedInputs>` expresses both states without exposing a
/// client-provided wire value to the user function.
fn is_mrtr_completed_inputs_option_ref(ty: &Type) -> bool {
    let Some(inner) = option_inner_type(ty) else {
        return false;
    };
    let Type::Reference(reference) = inner else {
        return false;
    };
    let Type::Path(type_path) = reference.elem.as_ref() else {
        return false;
    };
    type_path
        .path
        .segments
        .last()
        .is_some_and(|segment| segment.ident == "MrtrCompletedInputs")
}

/// Detects the completed-input type in a parameter even when it is not in
/// the required optional-reference form. This lets expansion reject the
/// near-identical non-optional form instead of treating it as an ordinary
/// tool, resource, or prompt argument.
fn contains_mrtr_completed_inputs(ty: &Type) -> bool {
    match ty {
        Type::Path(type_path) => type_path.path.segments.iter().any(|segment| {
            segment.ident == "MrtrCompletedInputs"
                || match &segment.arguments {
                    syn::PathArguments::AngleBracketed(arguments) => arguments
                        .args
                        .iter()
                        .filter_map(|argument| match argument {
                            syn::GenericArgument::Type(value) => Some(value),
                            _ => None,
                        })
                        .any(contains_mrtr_completed_inputs),
                    _ => false,
                }
        }),
        Type::Reference(reference) => contains_mrtr_completed_inputs(&reference.elem),
        Type::Group(group) => contains_mrtr_completed_inputs(&group.elem),
        Type::Paren(paren) => contains_mrtr_completed_inputs(&paren.elem),
        _ => false,
    }
}

fn invalid_mrtr_resume_parameter_error(ty: &Type) -> syn::Error {
    syn::Error::new_spanned(ty, "MRTR resume input must be Option<&MrtrCompletedInputs>")
}

/// Recognizes the paths for which the macro owns a built-in schema shape.
///
/// Qualified application types resolve through their actual schema provider:
/// `domain::Value` is not arbitrary JSON, and `domain::Option<T>` need not
/// share the standard option's representation or missing-field behavior.
/// Bare names retain the conventional prelude/import spelling. Other qualified
/// paths, including aliases, use context-aware provider dispatch.
fn is_builtin_schema_path(path: &syn::TypePath) -> bool {
    if path.qself.is_some() {
        return false;
    }
    let segments = &path.path.segments;
    let Some(last) = segments.last() else {
        return false;
    };
    if segments.len() == 1 {
        return true;
    }
    if segments
        .iter()
        .take(segments.len() - 1)
        .any(|part| !part.arguments.is_none())
    {
        return false;
    }
    let namespace = segments
        .iter()
        .take(segments.len() - 1)
        .map(|part| part.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    if matches!(
        namespace.as_str(),
        "std::prelude::v1"
            | "std::prelude::rust_2015"
            | "std::prelude::rust_2018"
            | "std::prelude::rust_2021"
            | "std::prelude::rust_2024"
    ) {
        return matches!(
            last.ident.to_string().as_str(),
            "Option" | "String" | "Vec" | "Box"
        );
    }
    if matches!(
        namespace.as_str(),
        "core::prelude::v1"
            | "core::prelude::rust_2015"
            | "core::prelude::rust_2018"
            | "core::prelude::rust_2021"
            | "core::prelude::rust_2024"
    ) {
        return last.ident == "Option";
    }
    match last.ident.to_string().as_str() {
        "str" | "char" | "bool" | "i8" | "i16" | "i32" | "i64" | "i128" | "isize" | "u8"
        | "u16" | "u32" | "u64" | "u128" | "usize" | "f32" | "f64" => {
            matches!(namespace.as_str(), "std::primitive" | "core::primitive")
        }
        "String" => matches!(namespace.as_str(), "std::string" | "alloc::string"),
        "Option" => matches!(namespace.as_str(), "std::option" | "core::option"),
        "Vec" => matches!(namespace.as_str(), "std::vec" | "alloc::vec"),
        "Box" => matches!(namespace.as_str(), "std::boxed" | "alloc::boxed"),
        "Rc" => matches!(namespace.as_str(), "std::rc" | "alloc::rc"),
        "Arc" => matches!(namespace.as_str(), "std::sync" | "alloc::sync"),
        "Cow" => matches!(namespace.as_str(), "std::borrow" | "alloc::borrow"),
        "HashMap" => matches!(
            namespace.as_str(),
            "std::collections" | "std::collections::hash_map"
        ),
        "HashSet" => matches!(
            namespace.as_str(),
            "std::collections" | "std::collections::hash_set"
        ),
        "BTreeMap" => matches!(
            namespace.as_str(),
            "std::collections"
                | "alloc::collections"
                | "std::collections::btree_map"
                | "alloc::collections::btree_map"
        ),
        "BTreeSet" => matches!(
            namespace.as_str(),
            "std::collections"
                | "alloc::collections"
                | "std::collections::btree_set"
                | "alloc::collections::btree_set"
        ),
        "Value" => matches!(namespace.as_str(), "serde_json" | "serde_json::value"),
        _ => false,
    }
}

/// Checks if a type uses the standard `Option<T>` spelling.
fn is_option_type(ty: &Type) -> bool {
    if let Type::Path(type_path) = ty {
        return is_builtin_schema_path(type_path)
            && type_path
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "Option");
    }
    false
}

/// Returns the inner type if `ty` is `Option<T>`.
fn option_inner_type(ty: &Type) -> Option<&Type> {
    if let Type::Path(type_path) = ty
        && is_builtin_schema_path(type_path)
    {
        if let Some(segment) = type_path.path.segments.last() {
            if segment.ident == "Option" {
                if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                    if let Some(syn::GenericArgument::Type(inner_ty)) = args.args.first() {
                        return Some(inner_ty);
                    }
                }
            }
        }
    }
    None
}

/// Returns true if the type is `String`.
fn is_string_type(ty: &Type) -> bool {
    if let Type::Path(type_path) = ty {
        return is_builtin_schema_path(type_path)
            && type_path
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "String");
    }
    false
}

fn default_lit_expr_for_type(lit: &Lit, ty: &Type) -> syn::Result<TokenStream2> {
    if is_option_type(ty) {
        let inner = option_inner_type(ty).ok_or_else(|| {
            syn::Error::new(
                ty.span(),
                "Option<T> default requires a concrete inner type",
            )
        })?;
        let inner_expr = default_lit_expr_for_type(lit, inner)?;
        return Ok(quote! { Some(#inner_expr) });
    }

    if is_string_type(ty) {
        let Lit::Str(s) = lit else {
            return Err(syn::Error::new(
                lit.span(),
                "default for String must be a string literal",
            ));
        };
        return Ok(quote! { #s.to_string() });
    }

    Ok(quote! { #lit })
}

/// Parses a human-readable duration string and returns milliseconds.
///
/// Supports formats like "30s", "5m", "1h", "500ms", "1h30m".
fn parse_duration_to_millis(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty string".to_string());
    }

    let mut total_millis: u64 = 0;
    let mut current_num = String::new();
    let mut number_has_separator = false;
    let mut chars = s.chars().peekable();

    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            if number_has_separator {
                return Err("whitespace cannot split the digits of a duration number".to_string());
            }
            current_num.push(c);
        } else if c.is_ascii_alphabetic() {
            if current_num.is_empty() {
                return Err(format!(
                    "unexpected unit character '{c}' without preceding number"
                ));
            }

            let num: u64 = current_num
                .parse()
                .map_err(|_| format!("invalid number: {current_num}"))?;

            // Check for multi-character units (ms)
            let unit = if c == 'm' && chars.peek() == Some(&'s') {
                chars.next(); // consume 's'
                "ms"
            } else {
                // Single character unit
                match c {
                    'h' => "h",
                    'm' => "m",
                    's' => "s",
                    _ => return Err(format!("unknown unit '{c}'")),
                }
            };

            let millis = match unit {
                "ms" => num,
                "s" => num
                    .checked_mul(1000)
                    .ok_or_else(|| format!("duration overflow for component: {num}s"))?,
                "m" => num
                    .checked_mul(60_000)
                    .ok_or_else(|| format!("duration overflow for component: {num}m"))?,
                "h" => num
                    .checked_mul(3_600_000)
                    .ok_or_else(|| format!("duration overflow for component: {num}h"))?,
                _ => unreachable!(),
            };

            total_millis = total_millis
                .checked_add(millis)
                .ok_or_else(|| "duration overflow".to_string())?;
            current_num.clear();
            number_has_separator = false;
        } else if c.is_whitespace() {
            number_has_separator |= !current_num.is_empty();
        } else {
            return Err(format!("unexpected character '{c}'"));
        }
    }

    if !current_num.is_empty() {
        return Err(format!(
            "number '{current_num}' missing unit (use s, m, h, or ms)"
        ));
    }

    if total_millis == 0 {
        return Err("duration must be greater than zero".to_string());
    }

    Ok(total_millis)
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod duration_parse_tests {
    use super::parse_duration_to_millis;

    #[test]
    fn parse_duration_compound_values() {
        assert_eq!(parse_duration_to_millis("1h30m"), Ok(5_400_000));
        assert_eq!(parse_duration_to_millis("500ms"), Ok(500));
    }

    #[test]
    fn parse_duration_component_overflow_returns_error() {
        let input = format!("{}s", u64::MAX);
        let err = parse_duration_to_millis(&input).expect_err("overflowing component must fail");
        assert!(err.contains("overflow"));
    }

    #[test]
    fn parse_duration_total_overflow_returns_error() {
        let input = format!("{}ms1ms", u64::MAX);
        let err = parse_duration_to_millis(&input).expect_err("overflowing total must fail");
        assert!(err.contains("overflow"));
    }

    // =========================================================================
    // Additional coverage tests (bd-1d2h)
    // =========================================================================

    #[test]
    fn parse_single_units() {
        assert_eq!(parse_duration_to_millis("30s"), Ok(30_000));
        assert_eq!(parse_duration_to_millis("5m"), Ok(300_000));
        assert_eq!(parse_duration_to_millis("2h"), Ok(7_200_000));
        assert_eq!(parse_duration_to_millis("100ms"), Ok(100));
    }

    #[test]
    fn parse_empty_and_whitespace() {
        assert!(parse_duration_to_millis("").is_err());
        assert!(parse_duration_to_millis("  ").is_err());
    }

    #[test]
    fn parse_missing_unit() {
        let err = parse_duration_to_millis("42").unwrap_err();
        assert!(err.contains("missing unit"));
    }

    #[test]
    fn parse_unit_without_number() {
        let err = parse_duration_to_millis("s").unwrap_err();
        assert!(err.contains("without preceding number"));
    }

    #[test]
    fn parse_unknown_unit() {
        let err = parse_duration_to_millis("10x").unwrap_err();
        assert!(err.contains("unknown unit"));
    }

    #[test]
    fn parse_unexpected_character() {
        let err = parse_duration_to_millis("10s$").unwrap_err();
        assert!(err.contains("unexpected character"));
    }

    #[test]
    fn parse_zero_duration() {
        let err = parse_duration_to_millis("0s").unwrap_err();
        assert!(err.contains("greater than zero"));
    }

    #[test]
    fn parse_whitespace_between_components() {
        assert_eq!(parse_duration_to_millis("1h 30m"), Ok(5_400_000));
    }

    #[test]
    fn parse_trimmed_input() {
        assert_eq!(parse_duration_to_millis("  10s  "), Ok(10_000));
    }

    #[test]
    fn parse_duration_rejects_whitespace_inside_numeric_tokens() {
        assert_eq!(parse_duration_to_millis("1 h 30 m"), Ok(5_400_000));
        for split in ["1 0s", "5 00ms", "1h 3 0m", "1\t0s"] {
            let err = parse_duration_to_millis(split)
                .expect_err("whitespace inside numeric digits must fail");
            assert_eq!(
                err,
                "whitespace cannot split the digits of a duration number"
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod helper_tests {
    use super::{extract_template_params, to_pascal_case};

    #[test]
    fn template_params_use_reversible_protocol_template() {
        let params = extract_template_params("mcp://resource{/collection}/manifest{?revision}")
            .expect("the protocol's reversible template subset parses");
        assert_eq!(params, vec!["collection", "revision"]);
    }

    #[test]
    fn template_params_flatten_every_variable_in_named_expression() {
        let params = extract_template_params("mcp://resource{?collection*,revision*}")
            .expect("the protocol's reversible multi-variable expression parses");
        assert_eq!(params, vec!["collection", "revision"]);
    }

    #[test]
    fn template_params_none() {
        let params =
            extract_template_params("static/path/no/params").expect("literal-only template parses");
        assert_eq!(params, [] as [String; 0]);
    }

    #[test]
    fn template_params_single() {
        let params =
            extract_template_params("config://{name}").expect("single parameter template parses");
        assert_eq!(params, vec!["name"]);
    }

    #[test]
    fn template_params_reject_one_lossy_prefix_via_protocol_template() {
        let accepted = "mcp://resource{/collection}/manifest{?revision}";
        let rejected = "mcp://resource{/collection:3}/manifest{?revision}";
        assert_eq!(
            extract_template_params(accepted).expect("unmodified template is reversible"),
            vec!["collection", "revision"]
        );
        let error = extract_template_params(rejected)
            .expect_err("changing only one variable to a lossy prefix is rejected");
        assert!(error.contains("URI template cannot be reverse matched"));
    }

    #[test]
    fn pascal_case_single_word() {
        assert_eq!(to_pascal_case("hello"), "Hello");
    }

    #[test]
    fn pascal_case_snake_case() {
        assert_eq!(to_pascal_case("my_tool_handler"), "MyToolHandler");
    }

    #[test]
    fn pascal_case_already_pascal() {
        assert_eq!(to_pascal_case("Hello"), "Hello");
    }

    #[test]
    fn pascal_case_empty() {
        assert_eq!(to_pascal_case(""), "");
    }

    #[test]
    fn pascal_case_leading_underscore() {
        // Leading underscore produces an empty first segment
        assert_eq!(to_pascal_case("_private"), "Private");
    }
}

/// Extracts reversible RFC 6570 variable names from a URI template string.
///
/// Resource macro admission intentionally shares the protocol parser and
/// reversible matcher compiler with Router registration. The macro needs Rust
/// argument names, not expression syntax, so it returns every variable from
/// each admitted reversible expression in source order.
fn extract_template_params(uri: &str) -> Result<Vec<String>, String> {
    let matcher = fastmcp_protocol::UriTemplate::parse(uri)
        .map_err(|error| format!("invalid RFC 6570 URI template: {error}"))?
        .compile_reversible()
        .map_err(|error| format!("URI template is not reversible: {error}"))?;

    Ok(matcher
        .template()
        .parts()
        .iter()
        .flat_map(|part| match part {
            fastmcp_protocol::UriTemplatePart::Literal(_) => Vec::new(),
            fastmcp_protocol::UriTemplatePart::Expression(expression) => expression
                .variables()
                .iter()
                .map(|variable| variable.name().to_owned())
                .collect(),
        })
        .collect())
}

/// Converts a snake_case identifier to PascalCase.
fn to_pascal_case(s: &str) -> String {
    s.split('_')
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect()
}

/// Represents different return type conversion strategies.
enum ReturnTypeKind {
    /// Returns a final CompleteResult<FinalCallToolResult> directly.
    FinalComplete,
    /// Returns Result<CompleteResult<FinalCallToolResult>, E>.
    ResultFinalComplete,
    /// Returns McpResult<CompleteResult<FinalCallToolResult>>.
    McpResultFinalComplete,
    /// Returns Vec<Content> directly
    VecContent,
    /// Returns String, wrap in Content::Text
    String,
    /// Returns Result<T, E> - need to unwrap and convert T
    ResultVecContent,
    /// Returns Result<String, E> - unwrap and wrap in Content::Text
    ResultString,
    /// Returns McpResult<Vec<Content>>
    McpResultVecContent,
    /// Returns McpResult<String>
    McpResultString,
    /// Unknown type - try to convert via Display or Debug
    Other,
    /// Returns `Result<T, E>` for some other `T`: unwrap, then Display `T`.
    ///
    /// Without this, such a return type fell into [`Other`], whose generator
    /// Displays the WHOLE `Result` instead of its `Ok` value -- so a tool
    /// returning `McpResult<bool>` failed with "`Result<bool, McpError>`
    /// doesn't implement `std::fmt::Display`" even though `bool` does. The
    /// `Other` arm's own comment says "convert via ToString or Debug", which
    /// was always about the value, not the Result wrapping it.
    ResultOther,
    /// Returns `McpResult<T>` for some other `T`: unwrap, then Display `T`.
    McpResultOther,
    /// Unit type () - return empty content
    Unit,
}

/// Analyzes a function's return type and determines conversion strategy.
fn analyze_return_type(output: &syn::ReturnType) -> ReturnTypeKind {
    match final_complete_return_kind(output, "FinalCallToolResult") {
        Some(FinalCompleteReturnKind::Direct) => return ReturnTypeKind::FinalComplete,
        Some(FinalCompleteReturnKind::Result) => return ReturnTypeKind::ResultFinalComplete,
        Some(FinalCompleteReturnKind::McpResult) => {
            return ReturnTypeKind::McpResultFinalComplete;
        }
        None => {}
    }

    match output {
        syn::ReturnType::Default => ReturnTypeKind::Unit,
        syn::ReturnType::Type(_, ty) => analyze_type(ty),
    }
}

/// Analyzes a type and determines what kind of return it is.
fn analyze_type(ty: &Type) -> ReturnTypeKind {
    if let Type::Path(type_path) = ty {
        if let Some(segment) = type_path.path.segments.last() {
            let type_name = segment.ident.to_string();

            match type_name.as_str() {
                "String" => return ReturnTypeKind::String,
                "Vec" => {
                    // Check if it's Vec<Content>
                    if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                        if let Some(syn::GenericArgument::Type(Type::Path(inner_path))) =
                            args.args.first()
                        {
                            if inner_path
                                .path
                                .segments
                                .last()
                                .is_some_and(|s| s.ident == "Content")
                            {
                                return ReturnTypeKind::VecContent;
                            }
                        }
                    }
                }
                "Result" | "McpResult" => {
                    // Check the Ok type
                    if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                        if let Some(syn::GenericArgument::Type(inner_ty)) = args.args.first() {
                            let inner_kind = analyze_type(inner_ty);
                            return match inner_kind {
                                ReturnTypeKind::VecContent => {
                                    if type_name == "McpResult" {
                                        ReturnTypeKind::McpResultVecContent
                                    } else {
                                        ReturnTypeKind::ResultVecContent
                                    }
                                }
                                ReturnTypeKind::String => {
                                    if type_name == "McpResult" {
                                        ReturnTypeKind::McpResultString
                                    } else {
                                        ReturnTypeKind::ResultString
                                    }
                                }
                                // NOT `Other`: that generator Displays the
                                // whole Result. Unwrap first, then Display the
                                // Ok value, which is what the fallback always
                                // meant and what the failing consumer expects
                                // (public_async_memory.rs asserts the text
                                // content of an `McpResult<bool>` tool is
                                // "true").
                                _ => {
                                    if type_name == "McpResult" {
                                        ReturnTypeKind::McpResultOther
                                    } else {
                                        ReturnTypeKind::ResultOther
                                    }
                                }
                            };
                        }
                    }
                }
                _ => {}
            }
        }
    }
    ReturnTypeKind::Other
}

/// Generates the exact final-to-legacy content projection available to the
/// current tool handler trait. Content annotations, metadata, resource links,
/// and the final tool-error bit cannot be represented by `Vec<Content>`, so
/// the conversion rejects them rather than silently weakening a final result.
fn generate_final_tool_payload_projection(value: TokenStream2) -> TokenStream2 {
    quote! {
        let final_result = #value;
        if final_result.is_error {
            Err(fastmcp_core::McpError::internal_error(
                "final tool result cannot be projected exactly through the legacy handler",
            ))
        } else {
            final_result
                .content
                .into_iter()
                .map(|content| {
                    let content_wire = serde_json::to_value(&content).map_err(|error| {
                        fastmcp_core::McpError::internal_error(format!(
                            "failed to inspect final tool content for exact legacy projection: {error}",
                        ))
                    })?;
                    let has_only_wire_fields = |value: &serde_json::Value, allowed: &[&str]| {
                        value
                            .as_object()
                            .is_some_and(|object| object.keys().all(|key| allowed.contains(&key.as_str())))
                    };
                    match content {
                        fastmcp_protocol::common_types::ContentBlock::Text {
                            text,
                            annotations: None,
                            meta: None,
                            ..
                        } if has_only_wire_fields(&content_wire, &["type", "text"]) => {
                            Ok(fastmcp_protocol::Content::Text { text })
                        }
                        fastmcp_protocol::common_types::ContentBlock::Image {
                            data,
                            mime_type,
                            annotations: None,
                            meta: None,
                            ..
                        } if has_only_wire_fields(&content_wire, &["type", "data", "mimeType"]) => {
                            Ok(fastmcp_protocol::Content::Image { data, mime_type })
                        }
                        fastmcp_protocol::common_types::ContentBlock::Audio {
                            data,
                            mime_type,
                            annotations: None,
                            meta: None,
                            ..
                        } if has_only_wire_fields(&content_wire, &["type", "data", "mimeType"]) => {
                            Ok(fastmcp_protocol::Content::Audio { data, mime_type })
                        }
                        fastmcp_protocol::common_types::ContentBlock::Resource {
                            resource,
                            annotations: None,
                            meta: None,
                            ..
                        } if has_only_wire_fields(&content_wire, &["type", "resource"]) => {
                            let resource_wire = serde_json::to_value(&resource).map_err(|error| {
                                fastmcp_core::McpError::internal_error(format!(
                                    "failed to inspect final embedded resource for exact legacy projection: {error}",
                                ))
                            })?;
                            let resource = match resource {
                                fastmcp_protocol::common_types::EmbeddedResourceContents::Text {
                                    uri,
                                    text,
                                    mime_type,
                                    ..
                                } if has_only_wire_fields(&resource_wire, &["uri", "text", "mimeType"]) => {
                                    Ok(fastmcp_protocol::ResourceContent {
                                        uri: uri.as_str().to_owned(),
                                        mime_type,
                                        text: Some(text),
                                        blob: None,
                                    })
                                }
                                fastmcp_protocol::common_types::EmbeddedResourceContents::Blob {
                                    uri,
                                    blob,
                                    mime_type,
                                    ..
                                } if has_only_wire_fields(&resource_wire, &["uri", "blob", "mimeType"]) => {
                                    Ok(fastmcp_protocol::ResourceContent {
                                        uri: uri.as_str().to_owned(),
                                        mime_type,
                                        text: None,
                                        blob: Some(blob),
                                    })
                                }
                                _ => Err(fastmcp_core::McpError::internal_error(
                                    "final embedded resource cannot be projected exactly through the legacy handler",
                                )),
                            }?;
                            Ok(fastmcp_protocol::Content::Resource { resource })
                        }
                        _ => Err(fastmcp_core::McpError::internal_error(
                            "final tool content cannot be projected exactly through the legacy handler",
                        )),
                    }
                })
                .collect()
        }
    }
}

/// Generates code to convert a function result to Vec<Content>.
fn generate_result_conversion(output: &syn::ReturnType) -> TokenStream2 {
    let kind = analyze_return_type(output);

    match kind {
        ReturnTypeKind::FinalComplete => {
            generate_final_tool_payload_projection(quote! { result.payload })
        }
        ReturnTypeKind::ResultFinalComplete => {
            let projection =
                generate_final_tool_payload_projection(quote! { result_value.payload });
            quote! {
                let result_value = result
                    .map_err(|error| fastmcp_core::McpError::internal_error(error.to_string()))?;
                #projection
            }
        }
        ReturnTypeKind::McpResultFinalComplete => {
            let projection =
                generate_final_tool_payload_projection(quote! { result_value.payload });
            quote! {
                let result_value = result?;
                #projection
            }
        }
        ReturnTypeKind::Unit => quote! {
            Ok(vec![])
        },
        ReturnTypeKind::VecContent => quote! {
            Ok(result)
        },
        ReturnTypeKind::String => quote! {
            Ok(vec![fastmcp_protocol::Content::Text { text: result }])
        },
        ReturnTypeKind::ResultVecContent => quote! {
            result.map_err(|e| fastmcp_core::McpError::internal_error(e.to_string()))
        },
        ReturnTypeKind::McpResultVecContent => quote! {
            result
        },
        ReturnTypeKind::ResultString => quote! {
            result
                .map(|s| vec![fastmcp_protocol::Content::Text { text: s }])
                .map_err(|e| fastmcp_core::McpError::internal_error(e.to_string()))
        },
        ReturnTypeKind::McpResultString => quote! {
            result.map(|s| vec![fastmcp_protocol::Content::Text { text: s }])
        },
        ReturnTypeKind::ResultOther => quote! {
            result
                .map(|value| vec![fastmcp_protocol::Content::Text { text: format!("{value}") }])
                .map_err(|e| fastmcp_core::McpError::internal_error(e.to_string()))
        },
        ReturnTypeKind::McpResultOther => quote! {
            result.map(|value| vec![fastmcp_protocol::Content::Text { text: format!("{value}") }])
        },
        ReturnTypeKind::Other => quote! {
            // Convert via ToString or Debug as fallback. This arm now sees only
            // BARE values: a `Result`/`McpResult` wrapping an unrecognized `T`
            // is classified as ResultOther/McpResultOther above, so the Display
            // bound lands on `T` rather than on the Result.
            let text = format!("{}", result);
            Ok(vec![fastmcp_protocol::Content::Text { text }])
        },
    }
}

/// Serializes a schema-bound success once and constructs its selected result
/// surface. Final results retain the JSON value's exact root shape, including
/// an explicit null, and mirror the same value in their text content.
fn generate_schema_bound_content(value: TokenStream2, final_result: bool) -> TokenStream2 {
    let encode = if final_result {
        quote! { fastmcp_protocol::schema::serialize_tool_output }
    } else {
        quote! { fastmcp_protocol::schema::encode_tool_output }
    };
    let content = if final_result {
        quote! {
            Ok(fastmcp_protocol::CompleteResult::new(
                fastmcp_protocol::FinalCallToolResult {
                    content: vec![fastmcp_protocol::common_types::ContentBlock::text(result_value.to_string())],
                    is_error: false,
                    structured_content: Some(result_value),
                },
                fastmcp_protocol::ResultMeta::empty(),
            ))
        }
    } else {
        quote! {
            Ok(vec![fastmcp_protocol::Content::Text {
                text: result_value,
            }])
        }
    };
    quote! {
        let result_value = #encode(&(#value)).map_err(|error| {
            fastmcp_core::McpError::internal_error(format!(
                "failed to serialize schema-bound tool result: {error}",
            ))
        })?;
        #content
    }
}

/// Generates conversion for a tool that declares an output schema.
///
/// Final handlers serialize both typed and inline-schema results. The legacy
/// surface also uses this conversion for typed schemas and for serializable
/// return types outside its existing string/content conversions.
fn generate_schema_bound_result_conversion(
    output: &syn::ReturnType,
    final_result: bool,
) -> TokenStream2 {
    let wrapped_result = match output {
        syn::ReturnType::Type(_, output_type) => match output_type.as_ref() {
            Type::Path(type_path) => type_path
                .path
                .segments
                .last()
                .map(|segment| segment.ident == "Result" || segment.ident == "McpResult")
                .unwrap_or(false),
            _ => false,
        },
        _ => false,
    };

    if !wrapped_result {
        return generate_schema_bound_content(quote! { result }, final_result);
    }

    let is_mcp_result = match output {
        syn::ReturnType::Type(_, output_type) => match output_type.as_ref() {
            Type::Path(type_path) => type_path
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "McpResult"),
            _ => false,
        },
        _ => false,
    };

    if is_mcp_result || (final_result && final_tool_outcome_result_preserves_mcp_error(output)) {
        let content = generate_schema_bound_content(quote! { result_value }, final_result);
        quote! {
            let result_value = result?;
            #content
        }
    } else {
        let content = generate_schema_bound_content(quote! { result_value }, final_result);
        let map_error = if final_result {
            quote! { fastmcp_core::McpError::tool_error(error.to_string()) }
        } else {
            quote! { fastmcp_core::McpError::internal_error(error.to_string()) }
        };
        quote! {
            let result_value = result
                .map_err(|error| #map_error)?;
            #content
        }
    }
}

/// Chooses the conversion policy for a tool result.
fn generate_tool_result_conversion(
    output: &syn::ReturnType,
    schema_bound_result: bool,
) -> TokenStream2 {
    if final_complete_return_kind(output, "FinalCallToolResult").is_some() {
        generate_result_conversion(output)
    } else if final_tool_outcome_return_kind(output).is_some() {
        quote! {
            Err(fastmcp_core::McpError::internal_error(
                "final #[tool] handlers must be invoked through ToolHandler::call_final_outcome",
            ))
        }
    } else if schema_bound_result {
        generate_schema_bound_result_conversion(output, false)
    } else {
        generate_result_conversion(output)
    }
}

/// Generates the exact final result conversion for a tool that already
/// returns the public final complete-result algebra. The legacy execution path
/// remains responsible for its strict, lossless projection to `Vec<Content>`.
fn generate_final_tool_result_conversion(output: &syn::ReturnType) -> Option<TokenStream2> {
    match final_complete_return_kind(output, "FinalCallToolResult")? {
        FinalCompleteReturnKind::Direct => Some(quote! { Ok(result) }),
        FinalCompleteReturnKind::Result => Some(quote! {
            result.map_err(|error| fastmcp_core::McpError::internal_error(error.to_string()))
        }),
        FinalCompleteReturnKind::McpResult => Some(quote! { result }),
    }
}

/// Generates the direct final-outcome conversion for a tool returning the
/// complete, input-required, or task-creation algebra.
fn generate_final_tool_outcome_conversion(output: &syn::ReturnType) -> Option<TokenStream2> {
    match final_tool_outcome_return_kind(output)? {
        FinalCompleteReturnKind::Direct => Some(quote! { Ok(result) }),
        FinalCompleteReturnKind::Result
            if final_tool_outcome_result_preserves_mcp_error(output) =>
        {
            Some(quote! { result })
        }
        FinalCompleteReturnKind::Result => Some(quote! {
            result.map_err(|error| fastmcp_core::McpError::internal_error(error.to_string()))
        }),
        FinalCompleteReturnKind::McpResult => Some(quote! { result }),
    }
}

/// Validates the explicit final-Tasks opt-in before expansion.
///
/// A tool may only advertise task creation when its exact result algebra can
/// actually emit `FinalToolOutcome::CreateTask`. Keeping this opt-in separate
/// from ordinary final-result handlers prevents an accidental capability claim
/// from widening router admission.
fn validate_tool_tasks_return(output: &syn::ReturnType) -> syn::Result<()> {
    if final_tool_outcome_return_kind(output).is_some() {
        return Ok(());
    }

    Err(syn::Error::new_spanned(
        output,
        "#[tool(tasks)] requires a canonical FinalToolOutcome return type: fastmcp_rust::FinalToolOutcome, Result<fastmcp_rust::FinalToolOutcome, E>, or McpResult<fastmcp_rust::FinalToolOutcome>",
    ))
}

/// Emits the capability declaration only for the validated explicit opt-in.
fn generate_tool_tasks_declaration(tasks: bool) -> TokenStream2 {
    if tasks {
        quote! {
            fn declares_final_tasks(&self) -> bool {
                true
            }
        }
    } else {
        TokenStream2::new()
    }
}

/// Emits the immutable MRTR capability for every handler whose return algebra
/// can produce `InputRequired`.
///
/// A resume-input parameter changes which hook receives a retry, but it is not
/// what makes the handler MRTR-capable: a canonical final-outcome return can
/// mint a continuation on its initial call too. Declaring that capability
/// before invocation lets the router reject an unbound transport without
/// executing application code or degrading the failure into an internal
/// post-handler error.
fn generate_final_mrtr_declaration(enabled: bool) -> TokenStream2 {
    if enabled {
        quote! {
            fn declares_final_mrtr(&self) -> bool {
                true
            }
        }
    } else {
        TokenStream2::new()
    }
}

/// Emits typed final MCP Apps UI metadata for a validated tool declaration.
#[cfg(feature = "apps")]
fn generate_tool_apps_metadata(ui: Option<&ToolAppsUi>) -> TokenStream2 {
    let Some(ui) = ui else {
        return TokenStream2::new();
    };

    let resource_uri = &ui.resource_uri;
    let visibility = match ui.visibility.as_deref() {
        Some(visibility) => {
            let entries = visibility.iter().map(|visibility| match visibility {
                ToolAppsToolVisibility::Model => {
                    quote!(fastmcp_protocol::McpAppsToolVisibility::Model)
                }
                ToolAppsToolVisibility::App => {
                    quote!(fastmcp_protocol::McpAppsToolVisibility::App)
                }
            });
            quote!(Some(vec![#(#entries),*]))
        }
        None => quote!(None),
    };

    quote! {
        fn final_metadata(&self) -> Option<&fastmcp_protocol::OpenMetadata> {
            static METADATA: std::sync::OnceLock<fastmcp_protocol::OpenMetadata> =
                std::sync::OnceLock::new();
            Some(METADATA.get_or_init(|| {
                let resource_uri = fastmcp_protocol::AbsoluteUri::parse(#resource_uri)
                    .expect("#[tool(ui(...))] validates its resource URI during macro expansion");
                fastmcp_protocol::McpAppsToolMetadata::try_new(Some(resource_uri), #visibility)
                    .expect("#[tool(ui(...))] validates its metadata during macro expansion")
                    .to_open_metadata()
                    .expect("validated MCP Apps metadata encodes as open metadata")
            }))
        }
    }
}

fn generate_tool_execution_methods(
    is_async: bool,
    expects_context: bool,
    fn_name: &Ident,
    param_names: &[&Ident],
    param_extractions: &[TokenStream2],
    result_conversion: &TokenStream2,
    final_result_conversion: Option<&TokenStream2>,
    final_outcome_conversion: Option<&TokenStream2>,
) -> TokenStream2 {
    let final_outcome_request_method = if final_outcome_conversion.is_some() {
        quote! {
            fn call_final_outcome_async_in_request<'a>(
                &'a self,
                ctx: &'a fastmcp_core::McpContext,
                request_cx: &'a fastmcp_core::Cx,
                arguments: serde_json::Value,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<fastmcp_server::FinalToolOutcome>,
            > {
                Box::pin(async move {
                    if request_cx.checkpoint().is_err() {
                        return fastmcp_core::cancelled();
                    }

                    let outcome = self.call_final_outcome_async(ctx, arguments).await;
                    if request_cx.checkpoint().is_err() {
                        fastmcp_core::cancelled()
                    } else {
                        outcome
                    }
                })
            }
        }
    } else {
        quote! {
            fn call_final_outcome_async_in_request<'a>(
                &'a self,
                ctx: &'a fastmcp_core::McpContext,
                request_cx: &'a fastmcp_core::Cx,
                arguments: serde_json::Value,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<fastmcp_server::FinalToolOutcome>,
            > {
                Box::pin(async move {
                    match self.call_final_async_in_request(ctx, request_cx, arguments).await {
                        fastmcp_core::Outcome::Ok(result) => {
                            fastmcp_core::Outcome::Ok(
                                fastmcp_server::FinalToolOutcome::Complete(result),
                            )
                        }
                        fastmcp_core::Outcome::Err(error) => fastmcp_core::Outcome::Err(error),
                        fastmcp_core::Outcome::Cancelled(reason) => {
                            fastmcp_core::Outcome::Cancelled(reason)
                        }
                        fastmcp_core::Outcome::Panicked(payload) => {
                            fastmcp_core::Outcome::Panicked(payload)
                        }
                    }
                })
            }
        }
    };
    let modern_request_methods = quote! {
        fn call_async_in_request<'a>(
            &'a self,
            ctx: &'a fastmcp_core::McpContext,
            _request_cx: &'a fastmcp_core::Cx,
            arguments: serde_json::Value,
        ) -> fastmcp_server::BoxFuture<
            'a,
            fastmcp_core::McpOutcome<Vec<fastmcp_protocol::Content>>,
        > {
            self.call_async(ctx, arguments)
        }

        fn call_final_async_in_request<'a>(
            &'a self,
            ctx: &'a fastmcp_core::McpContext,
            _request_cx: &'a fastmcp_core::Cx,
            arguments: serde_json::Value,
        ) -> fastmcp_server::BoxFuture<
            'a,
            fastmcp_core::McpOutcome<
                fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalCallToolResult>,
            >,
        > {
            self.call_final_async(ctx, arguments)
        }

        #final_outcome_request_method
    };
    let sync_invocation = if expects_context {
        quote! { super::#fn_name(ctx, #(#param_names),*) }
    } else {
        quote! { super::#fn_name(#(#param_names),*) }
    };

    if !is_async {
        let legacy_method = if final_outcome_conversion.is_some() {
            quote! {
                fn call(
                    &self,
                    _ctx: &fastmcp_core::McpContext,
                    _arguments: serde_json::Value,
                ) -> fastmcp_core::McpResult<Vec<fastmcp_protocol::Content>> {
                    Err(fastmcp_core::McpError::internal_error(
                        "final #[tool] handlers must be invoked through ToolHandler::call_final_outcome",
                    ))
                }
            }
        } else {
            quote! {
                fn call(
                    &self,
                    ctx: &fastmcp_core::McpContext,
                    arguments: serde_json::Value,
                ) -> fastmcp_core::McpResult<Vec<fastmcp_protocol::Content>> {
                    let arguments = arguments.as_object()
                        .cloned()
                        .unwrap_or_default();

                    #(#param_extractions)*

                    let result = #sync_invocation;
                    #result_conversion
                }
            }
        };
        let final_method = final_result_conversion.map_or_else(TokenStream2::new, |conversion| {
            quote! {
                fn call_final(
                    &self,
                    ctx: &fastmcp_core::McpContext,
                    arguments: serde_json::Value,
                ) -> fastmcp_core::McpResult<
                    fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalCallToolResult>,
                > {
                    let arguments = arguments.as_object()
                        .cloned()
                        .unwrap_or_default();

                    #(#param_extractions)*

                    let result = #sync_invocation;
                    #conversion
                }
            }
        });
        let final_outcome_method =
            final_outcome_conversion.map_or_else(TokenStream2::new, |conversion| {
                quote! {
                    fn call_final_outcome(
                        &self,
                        ctx: &fastmcp_core::McpContext,
                        arguments: serde_json::Value,
                    ) -> fastmcp_core::McpResult<fastmcp_server::FinalToolOutcome> {
                        let arguments = arguments.as_object()
                            .cloned()
                            .unwrap_or_default();

                        #(#param_extractions)*

                        let result = #sync_invocation;
                        #conversion
                    }
                }
            });
        return quote! {
            #legacy_method

            #final_method

            #final_outcome_method

            #modern_request_methods
        };
    }

    let async_invocation = if expects_context {
        quote! { super::#fn_name(ctx, #(#param_names),*).await }
    } else {
        quote! { super::#fn_name(#(#param_names),*).await }
    };

    let final_method = if let Some(conversion) = final_result_conversion {
        quote! {
            fn call_final_async<'a>(
                &'a self,
                ctx: &'a fastmcp_core::McpContext,
                arguments: serde_json::Value,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<
                    fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalCallToolResult>,
                >,
            > {
                Box::pin(async move {
                    let result: fastmcp_core::McpResult<
                        fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalCallToolResult>,
                    > = async move {
                        let arguments = arguments.as_object()
                            .cloned()
                            .unwrap_or_default();

                        #(#param_extractions)*

                        let result = #async_invocation;
                        #conversion
                    }.await;

                    match result {
                        Ok(value) => fastmcp_core::Outcome::Ok(value),
                        Err(error) => fastmcp_core::Outcome::Err(error),
                    }
                })
            }
        }
    } else if final_outcome_conversion.is_none() {
        quote! {
            fn call_final_async<'a>(
                &'a self,
                ctx: &'a fastmcp_core::McpContext,
                arguments: serde_json::Value,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<
                    fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalCallToolResult>,
                >,
            > {
                Box::pin(async move {
                    match self.call_async(ctx, arguments).await {
                        fastmcp_core::Outcome::Ok(content) => {
                            match fastmcp_server::promote_legacy_tool_content(content) {
                                Ok(complete) => fastmcp_core::Outcome::Ok(complete),
                                Err(error) => fastmcp_core::Outcome::Err(error),
                            }
                        }
                        fastmcp_core::Outcome::Err(error) => fastmcp_core::Outcome::Err(error),
                        fastmcp_core::Outcome::Cancelled(cancelled) => {
                            fastmcp_core::Outcome::Cancelled(cancelled)
                        }
                        fastmcp_core::Outcome::Panicked(panic) => {
                            fastmcp_core::Outcome::Panicked(panic)
                        }
                    }
                })
            }
        }
    } else {
        TokenStream2::new()
    };

    let final_outcome_method =
        final_outcome_conversion.map_or_else(TokenStream2::new, |conversion| {
            quote! {
                fn call_final_outcome_async<'a>(
                    &'a self,
                    ctx: &'a fastmcp_core::McpContext,
                    arguments: serde_json::Value,
                ) -> fastmcp_server::BoxFuture<
                    'a,
                    fastmcp_core::McpOutcome<fastmcp_server::FinalToolOutcome>,
                > {
                    Box::pin(async move {
                        let result: fastmcp_core::McpResult<fastmcp_server::FinalToolOutcome> = async move {
                            let arguments = arguments.as_object()
                                .cloned()
                                .unwrap_or_default();

                            #(#param_extractions)*

                            let result = #async_invocation;
                            #conversion
                        }.await;

                        match result {
                            Ok(value) => fastmcp_core::Outcome::Ok(value),
                            Err(error) => fastmcp_core::Outcome::Err(error),
                        }
                    })
                }
            }
        });

    let legacy_async_method = if final_outcome_conversion.is_some() {
        quote! {
            fn call_async<'a>(
                &'a self,
                _ctx: &'a fastmcp_core::McpContext,
                _arguments: serde_json::Value,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<Vec<fastmcp_protocol::Content>>,
            > {
                Box::pin(async {
                    fastmcp_core::Outcome::Err(fastmcp_core::McpError::internal_error(
                        "final #[tool] handlers must be invoked through ToolHandler::call_final_outcome_async",
                    ))
                })
            }
        }
    } else {
        quote! {
            fn call_async<'a>(
                &'a self,
                ctx: &'a fastmcp_core::McpContext,
                arguments: serde_json::Value,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<Vec<fastmcp_protocol::Content>>,
            > {
                Box::pin(async move {
                    let result: fastmcp_core::McpResult<Vec<fastmcp_protocol::Content>> = async move {
                        let arguments = arguments.as_object()
                            .cloned()
                            .unwrap_or_default();

                        #(#param_extractions)*

                        let result = #async_invocation;
                        #result_conversion
                    }.await;

                    match result {
                        Ok(value) => fastmcp_core::Outcome::Ok(value),
                        Err(error) => fastmcp_core::Outcome::Err(error),
                    }
                })
            }
        }
    };

    quote! {
        fn call(
            &self,
            _ctx: &fastmcp_core::McpContext,
            _arguments: serde_json::Value,
        ) -> fastmcp_core::McpResult<Vec<fastmcp_protocol::Content>> {
            Err(fastmcp_core::McpError::internal_error(
                "async #[tool] handlers must be invoked through ToolHandler::call_async",
            ))
        }

        #legacy_async_method

        #final_method

        #final_outcome_method

        #modern_request_methods
    }
}

/// Emits the retry-only tool hook for a macro handler that opted into the
/// typed MRTR input parameter. Ordinary generated entry points keep passing
/// `None`; this hook is reached only after router admission supplied the
/// completed input map.
fn generate_tool_mrtr_resume_method(
    is_async: bool,
    expects_context: bool,
    fn_name: &Ident,
    param_names: &[&Ident],
    param_extractions: &[TokenStream2],
    resume_name: &Ident,
    resume_type: &Type,
    final_outcome_conversion: &TokenStream2,
) -> TokenStream2 {
    let sync_invocation = if expects_context {
        quote! { super::#fn_name(ctx, #(#param_names),*) }
    } else {
        quote! { super::#fn_name(#(#param_names),*) }
    };
    let async_invocation = if expects_context {
        quote! { super::#fn_name(ctx, #(#param_names),*).await }
    } else {
        quote! { super::#fn_name(#(#param_names),*).await }
    };
    let invocation = if is_async {
        quote! {
            let result: fastmcp_core::McpResult<fastmcp_server::FinalToolOutcome> = async move {
                let arguments = arguments.as_object().cloned().unwrap_or_default();
                #(#param_extractions)*
                let #resume_name: #resume_type = resume_inputs;
                let result = #async_invocation;
                #final_outcome_conversion
            }.await;
        }
    } else {
        quote! {
            let result: fastmcp_core::McpResult<fastmcp_server::FinalToolOutcome> = (|| {
                let arguments = arguments.as_object().cloned().unwrap_or_default();
                #(#param_extractions)*
                let #resume_name: #resume_type = resume_inputs;
                let result = #sync_invocation;
                #final_outcome_conversion
            })();
        }
    };

    quote! {
        fn call_final_outcome_async_resuming_in_request<'a>(
            &'a self,
            ctx: &'a fastmcp_core::McpContext,
            request_cx: &'a fastmcp_core::Cx,
            arguments: serde_json::Value,
            resume_inputs: Option<&'a fastmcp_server::bidirectional::MrtrCompletedInputs>,
        ) -> fastmcp_server::BoxFuture<'a, fastmcp_core::McpOutcome<fastmcp_server::FinalToolOutcome>> {
            Box::pin(async move {
                if request_cx.checkpoint().is_err() {
                    return fastmcp_core::cancelled();
                }
                #invocation
                if request_cx.checkpoint().is_err() {
                    fastmcp_core::cancelled()
                } else {
                    match result {
                        Ok(value) => fastmcp_core::Outcome::Ok(value),
                        Err(error) => fastmcp_core::Outcome::Err(error),
                    }
                }
            })
        }
    }
}

// ============================================================================
// Prompt Return Type Analysis
// ============================================================================

/// The explicit final complete-result forms which can be projected through a
/// legacy handler trait without discarding method payload content.
#[derive(Clone, Copy)]
enum FinalCompleteReturnKind {
    Direct,
    Result,
    McpResult,
}

fn return_type_value(output: &syn::ReturnType) -> Option<&Type> {
    match output {
        syn::ReturnType::Default => None,
        syn::ReturnType::Type(_, value) => Some(value),
    }
}

fn type_last_segment(ty: &Type) -> Option<&syn::PathSegment> {
    let Type::Path(type_path) = ty else {
        return None;
    };
    if type_path.qself.is_some() {
        return None;
    }
    type_path.path.segments.last()
}

fn type_has_last_ident(ty: &Type, expected: &str) -> bool {
    type_last_segment(ty).is_some_and(|segment| segment.ident == expected)
}

fn first_type_argument(ty: &Type) -> Option<&Type> {
    let segment = type_last_segment(ty)?;
    let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments else {
        return None;
    };
    arguments.args.iter().find_map(|argument| match argument {
        syn::GenericArgument::Type(value) => Some(value),
        _ => None,
    })
}

fn is_complete_result_for(ty: &Type, payload: &str) -> bool {
    type_has_last_ident(ty, "CompleteResult")
        && first_type_argument(ty).is_some_and(|value| type_has_last_ident(value, payload))
}

fn final_complete_return_kind(
    output: &syn::ReturnType,
    payload: &str,
) -> Option<FinalCompleteReturnKind> {
    let value = return_type_value(output)?;
    if is_complete_result_for(value, payload) {
        return Some(FinalCompleteReturnKind::Direct);
    }

    let success = first_type_argument(value)?;
    if !is_complete_result_for(success, payload) {
        return None;
    }
    if type_has_last_ident(value, "McpResult") {
        Some(FinalCompleteReturnKind::McpResult)
    } else if type_has_last_ident(value, "Result") {
        Some(FinalCompleteReturnKind::Result)
    } else {
        None
    }
}

fn final_tool_outcome_return_kind(output: &syn::ReturnType) -> Option<FinalCompleteReturnKind> {
    let value = return_type_value(output)?;
    if is_canonical_final_tool_outcome(value) {
        return Some(FinalCompleteReturnKind::Direct);
    }

    let success = first_type_argument(value)?;
    if !is_canonical_final_tool_outcome(success) {
        return None;
    }
    if type_has_last_ident(value, "McpResult") {
        Some(FinalCompleteReturnKind::McpResult)
    } else if type_has_last_ident(value, "Result") {
        Some(FinalCompleteReturnKind::Result)
    } else {
        None
    }
}

/// Classifies the complete-or-input-required algebra used by final resources
/// and prompts. Unlike a bare `CompleteResult`, this return type preserves an
/// application request for more embedded input until the router mints the
/// retry state.
fn final_method_outcome_return_kind(
    output: &syn::ReturnType,
    final_payload: &str,
) -> Option<FinalCompleteReturnKind> {
    let value = return_type_value(output)?;
    let outcome_payload = |candidate: &Type| {
        let Type::Path(type_path) = candidate else {
            return false;
        };
        let Some(segment) = type_path.path.segments.last() else {
            return false;
        };
        if segment.ident != "FinalMethodOutcome" {
            return false;
        }
        first_type_argument(candidate)
            .is_some_and(|payload| type_has_last_ident(payload, final_payload))
    };

    if outcome_payload(value) {
        return Some(FinalCompleteReturnKind::Direct);
    }
    let success = first_type_argument(value)?;
    if !outcome_payload(success) {
        return None;
    }
    if type_has_last_ident(value, "McpResult") {
        Some(FinalCompleteReturnKind::McpResult)
    } else if type_has_last_ident(value, "Result") {
        Some(FinalCompleteReturnKind::Result)
    } else {
        None
    }
}

fn final_tool_outcome_result_preserves_mcp_error(output: &syn::ReturnType) -> bool {
    let Some(value) = return_type_value(output) else {
        return false;
    };
    let Type::Path(type_path) = value else {
        return false;
    };
    let Some(segment) = type_path.path.segments.last() else {
        return false;
    };
    if segment.ident != "Result" {
        return false;
    }
    let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments else {
        return false;
    };
    arguments
        .args
        .iter()
        .filter_map(|argument| match argument {
            syn::GenericArgument::Type(value) => Some(value),
            _ => None,
        })
        .nth(1)
        .is_some_and(|error| type_has_last_ident(error, "McpError"))
}

fn final_tool_outcome_candidate(output: &syn::ReturnType) -> Option<&Type> {
    let value = return_type_value(output)?;
    if type_has_last_ident(value, "FinalToolOutcome") {
        return Some(value);
    }

    let success = first_type_argument(value)?;
    type_has_last_ident(success, "FinalToolOutcome").then_some(success)
}

fn is_canonical_final_tool_outcome(ty: &Type) -> bool {
    let Type::Path(type_path) = ty else {
        return false;
    };
    let segments = &type_path.path.segments;
    if segments.len() < 2
        || segments
            .last()
            .is_none_or(|segment| segment.ident != "FinalToolOutcome")
    {
        return false;
    }

    let Some(root) = segments.first().map(|segment| segment.ident.to_string()) else {
        return false;
    };
    if matches!(root.as_str(), "fastmcp_rust" | "fastmcp_server") {
        return true;
    }

    ["fastmcp-rust", "fastmcp-server"]
        .into_iter()
        .any(|package| matches!(crate_name(package), Ok(FoundCrate::Name(name)) if name == root))
}

fn type_contains_final_result_term(ty: &Type) -> bool {
    const FINAL_RESULT_TERMS: &[&str] = &[
        "CompleteResult",
        "InputRequiredResult",
        "CacheableResult",
        "PaginatedResult",
        "FinalCallToolResult",
        "FinalToolOutcome",
        "FinalMethodOutcome",
        "FinalReadResourceResult",
        "FinalGetPromptResult",
        "ReadResourceResult",
        "GetPromptResult",
    ];

    match ty {
        Type::Path(type_path) => type_path.path.segments.iter().any(|segment| {
            FINAL_RESULT_TERMS.iter().any(|term| segment.ident == *term)
                || match &segment.arguments {
                    syn::PathArguments::AngleBracketed(arguments) => arguments
                        .args
                        .iter()
                        .filter_map(|argument| match argument {
                            syn::GenericArgument::Type(value) => Some(value),
                            _ => None,
                        })
                        .any(type_contains_final_result_term),
                    _ => false,
                }
        }),
        Type::Array(array) => type_contains_final_result_term(&array.elem),
        Type::Group(group) => type_contains_final_result_term(&group.elem),
        Type::Paren(paren) => type_contains_final_result_term(&paren.elem),
        Type::Ptr(pointer) => type_contains_final_result_term(&pointer.elem),
        Type::Reference(reference) => type_contains_final_result_term(&reference.elem),
        Type::Slice(slice) => type_contains_final_result_term(&slice.elem),
        Type::Tuple(tuple) => tuple.elems.iter().any(type_contains_final_result_term),
        _ => false,
    }
}

fn validate_final_handler_return(
    output: &syn::ReturnType,
    handler: &str,
    payload: &str,
    final_payload: Option<&str>,
    legacy_output: &str,
) -> syn::Result<()> {
    let Some(value) = return_type_value(output) else {
        return Ok(());
    };
    if payload == "FinalCallToolResult"
        && let Some(candidate) = final_tool_outcome_candidate(output)
        && !is_canonical_final_tool_outcome(candidate)
    {
        return Err(syn::Error::new_spanned(
            candidate,
            "final #[tool] outcomes must use fastmcp_rust::FinalToolOutcome or fastmcp_server::FinalToolOutcome",
        ));
    }
    if final_complete_return_kind(output, payload).is_some()
        || (payload == "FinalCallToolResult" && final_tool_outcome_return_kind(output).is_some())
        || final_payload.is_some_and(|final_payload| {
            final_method_outcome_return_kind(output, final_payload).is_some()
        })
        || final_payload
            .is_some_and(|payload| final_complete_return_kind(output, payload).is_some())
        || !type_contains_final_result_term(value)
    {
        return Ok(());
    }

    let direct_forms = final_payload.map_or_else(
        || format!("CompleteResult<{payload}>"),
        |final_payload| format!("CompleteResult<{payload}> or CompleteResult<{final_payload}>"),
    );
    let wrapped_forms = final_payload.map_or_else(
        || format!("Result<CompleteResult<{payload}>, E>, or McpResult<CompleteResult<{payload}>>"),
        |final_payload| format!(
            "Result<CompleteResult<{payload}>, E>, Result<CompleteResult<{final_payload}>, E>, McpResult<CompleteResult<{payload}>>, or McpResult<CompleteResult<{final_payload}>>",
        ),
    );

    Err(syn::Error::new_spanned(
        output,
        format!(
            "ambiguous or cross-era final #[{handler}] return; use {direct_forms}, {wrapped_forms} so the legacy handler can project {legacy_output}",
        ),
    ))
}

/// Represents return type strategies for prompt handlers.
enum PromptReturnTypeKind {
    /// Returns a final CompleteResult<GetPromptResult> directly.
    FinalComplete,
    /// Returns Result<CompleteResult<GetPromptResult>, E>.
    ResultFinalComplete,
    /// Returns McpResult<CompleteResult<GetPromptResult>>.
    McpResultFinalComplete,
    /// Returns Vec<PromptMessage> directly
    VecPromptMessage,
    /// Returns Result<Vec<PromptMessage>, E>
    ResultVecPromptMessage,
    /// Returns McpResult<Vec<PromptMessage>>
    McpResultVecPromptMessage,
    /// Unknown type - will fail at compile time
    Other,
}

/// Analyzes a prompt function's return type.
fn analyze_prompt_return_type(output: &syn::ReturnType) -> PromptReturnTypeKind {
    match final_complete_return_kind(output, "GetPromptResult") {
        Some(FinalCompleteReturnKind::Direct) => return PromptReturnTypeKind::FinalComplete,
        Some(FinalCompleteReturnKind::Result) => {
            return PromptReturnTypeKind::ResultFinalComplete;
        }
        Some(FinalCompleteReturnKind::McpResult) => {
            return PromptReturnTypeKind::McpResultFinalComplete;
        }
        None => {}
    }
    match output {
        syn::ReturnType::Default => PromptReturnTypeKind::Other, // () not valid for prompts
        syn::ReturnType::Type(_, ty) => analyze_prompt_type(ty),
    }
}

/// Analyzes a type for prompt return type classification.
fn analyze_prompt_type(ty: &Type) -> PromptReturnTypeKind {
    if let Type::Path(type_path) = ty {
        if let Some(segment) = type_path.path.segments.last() {
            let type_name = segment.ident.to_string();

            match type_name.as_str() {
                "Vec" => {
                    // Check if it's Vec<PromptMessage>
                    if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                        if let Some(syn::GenericArgument::Type(Type::Path(inner_path))) =
                            args.args.first()
                        {
                            if inner_path
                                .path
                                .segments
                                .last()
                                .is_some_and(|s| s.ident == "PromptMessage")
                            {
                                return PromptReturnTypeKind::VecPromptMessage;
                            }
                        }
                    }
                }
                "Result" | "McpResult" => {
                    // Check the Ok type
                    if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                        if let Some(syn::GenericArgument::Type(inner_ty)) = args.args.first() {
                            let inner_kind = analyze_prompt_type(inner_ty);
                            return match inner_kind {
                                PromptReturnTypeKind::VecPromptMessage => {
                                    if type_name == "McpResult" {
                                        PromptReturnTypeKind::McpResultVecPromptMessage
                                    } else {
                                        PromptReturnTypeKind::ResultVecPromptMessage
                                    }
                                }
                                // The payload may be a type alias that the macro cannot
                                // inspect. Preserve the outer error boundary and let
                                // Rust check that the successful value is a message vec.
                                _ if type_name == "McpResult" => {
                                    PromptReturnTypeKind::McpResultVecPromptMessage
                                }
                                _ => PromptReturnTypeKind::ResultVecPromptMessage,
                            };
                        }
                    }
                }
                _ => {}
            }
        }
    }
    PromptReturnTypeKind::Other
}

/// Generates code to convert a prompt function result to McpResult<Vec<PromptMessage>>.
fn generate_prompt_result_conversion(output: &syn::ReturnType) -> TokenStream2 {
    let kind = analyze_prompt_return_type(output);

    match kind {
        PromptReturnTypeKind::FinalComplete => quote! {
            Ok(result.payload.messages)
        },
        PromptReturnTypeKind::ResultFinalComplete => quote! {
            result
                .map(|complete| complete.payload.messages)
                .map_err(|error| fastmcp_core::McpError::internal_error(error.to_string()))
        },
        PromptReturnTypeKind::McpResultFinalComplete => quote! {
            Ok(result?.payload.messages)
        },
        PromptReturnTypeKind::VecPromptMessage => quote! {
            Ok(result)
        },
        PromptReturnTypeKind::ResultVecPromptMessage => quote! {
            result.map_err(|e| fastmcp_core::McpError::internal_error(e.to_string()))
        },
        PromptReturnTypeKind::McpResultVecPromptMessage => quote! {
            result
        },
        PromptReturnTypeKind::Other => quote! {
            // Fallback: assume the result is Vec<PromptMessage>
            Ok(result)
        },
    }
}

/// Generates the final prompt result conversion for handlers that already
/// return the final prompt result algebra.
fn generate_final_prompt_result_conversion(output: &syn::ReturnType) -> Option<TokenStream2> {
    match final_complete_return_kind(output, "FinalGetPromptResult")? {
        FinalCompleteReturnKind::Direct => Some(quote! { Ok(result) }),
        FinalCompleteReturnKind::Result => Some(quote! {
            result.map_err(|error| fastmcp_core::McpError::internal_error(error.to_string()))
        }),
        FinalCompleteReturnKind::McpResult => Some(quote! { result }),
    }
}

/// Converts a prompt's complete-or-input-required final algebra without a
/// legacy prompt-message projection.
fn generate_final_prompt_outcome_conversion(output: &syn::ReturnType) -> Option<TokenStream2> {
    match final_method_outcome_return_kind(output, "FinalGetPromptResult")? {
        FinalCompleteReturnKind::Direct => Some(quote! { Ok(result) }),
        FinalCompleteReturnKind::Result => Some(quote! {
            result.map_err(|error| fastmcp_core::McpError::internal_error(error.to_string()))
        }),
        FinalCompleteReturnKind::McpResult => Some(quote! { result }),
    }
}

fn generate_prompt_execution_methods(
    is_async: bool,
    expects_context: bool,
    fn_name: &Ident,
    param_names: &[Ident],
    param_extractions: &[TokenStream2],
    result_conversion: &TokenStream2,
    final_result_conversion: Option<&TokenStream2>,
    emit_async_final_outcome: bool,
) -> TokenStream2 {
    let modern_request_methods = quote! {
        fn get_async_in_request<'a>(
            &'a self,
            ctx: &'a fastmcp_core::McpContext,
            _request_cx: &'a fastmcp_core::Cx,
            arguments: std::collections::HashMap<String, String>,
        ) -> fastmcp_server::BoxFuture<
            'a,
            fastmcp_core::McpOutcome<Vec<fastmcp_protocol::PromptMessage>>,
        > {
            self.get_async(ctx, arguments)
        }

        fn get_final_async_in_request<'a>(
            &'a self,
            ctx: &'a fastmcp_core::McpContext,
            _request_cx: &'a fastmcp_core::Cx,
            arguments: std::collections::HashMap<String, String>,
        ) -> fastmcp_server::BoxFuture<
            'a,
            fastmcp_core::McpOutcome<
                fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalGetPromptResult>,
            >,
        > {
            self.get_final_async(ctx, arguments)
        }
    };
    let sync_invocation = if expects_context {
        quote! { super::#fn_name(ctx, #(#param_names),*) }
    } else {
        quote! { super::#fn_name(#(#param_names),*) }
    };

    if !is_async {
        let final_method = final_result_conversion.map_or_else(TokenStream2::new, |conversion| {
            quote! {
                fn get_final(
                    &self,
                    ctx: &fastmcp_core::McpContext,
                    arguments: std::collections::HashMap<String, String>,
                ) -> fastmcp_core::McpResult<
                    fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalGetPromptResult>,
                > {
                    #(#param_extractions)*
                    let result = #sync_invocation;
                    #conversion
                }
            }
        });
        let legacy_methods = if final_result_conversion.is_some() {
            quote! {
                fn get(
                    &self,
                    _ctx: &fastmcp_core::McpContext,
                    _arguments: std::collections::HashMap<String, String>,
                ) -> fastmcp_core::McpResult<Vec<fastmcp_protocol::PromptMessage>> {
                    #result_conversion
                }
            }
        } else {
            quote! {
                fn get(
                    &self,
                    ctx: &fastmcp_core::McpContext,
                    arguments: std::collections::HashMap<String, String>,
                ) -> fastmcp_core::McpResult<Vec<fastmcp_protocol::PromptMessage>> {
                    #(#param_extractions)*
                    let result = #sync_invocation;
                    #result_conversion
                }
            }
        };
        return quote! {
            #legacy_methods
            #final_method
            #modern_request_methods
        };
    }

    let async_invocation = if expects_context {
        quote! { super::#fn_name(ctx, #(#param_names),*).await }
    } else {
        quote! { super::#fn_name(#(#param_names),*).await }
    };

    let final_method = final_result_conversion.map_or_else(TokenStream2::new, |conversion| {
        quote! {
            fn get_final_async<'a>(
                &'a self,
                ctx: &'a fastmcp_core::McpContext,
                arguments: std::collections::HashMap<String, String>,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<
                    fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalGetPromptResult>,
                >,
            > {
                Box::pin(async move {
                    let result: fastmcp_core::McpResult<
                        fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalGetPromptResult>,
                    > = async move {
                        #(#param_extractions)*
                        let result = #async_invocation;
                        #conversion
                    }.await;

                    match result {
                        Ok(value) => fastmcp_core::Outcome::Ok(value),
                        Err(error) => fastmcp_core::Outcome::Err(error),
                    }
                })
            }
        }
    });

    let legacy_methods = if final_result_conversion.is_some() {
        quote! {
            fn get(
                &self,
                _ctx: &fastmcp_core::McpContext,
                _arguments: std::collections::HashMap<String, String>,
            ) -> fastmcp_core::McpResult<Vec<fastmcp_protocol::PromptMessage>> {
                #result_conversion
            }
        }
    } else {
        quote! {
            fn get(
                &self,
                _ctx: &fastmcp_core::McpContext,
                _arguments: std::collections::HashMap<String, String>,
            ) -> fastmcp_core::McpResult<Vec<fastmcp_protocol::PromptMessage>> {
                Err(fastmcp_core::McpError::internal_error(
                    "async #[prompt] handlers must be invoked through PromptHandler::get_async",
                ))
            }

            fn get_async<'a>(
                &'a self,
                ctx: &'a fastmcp_core::McpContext,
                arguments: std::collections::HashMap<String, String>,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<Vec<fastmcp_protocol::PromptMessage>>,
            > {
                Box::pin(async move {
                    let result: fastmcp_core::McpResult<
                        Vec<fastmcp_protocol::PromptMessage>,
                    > = async move {
                        #(#param_extractions)*
                        let result = #async_invocation;
                        #result_conversion
                    }.await;

                    match result {
                        Ok(value) => fastmcp_core::Outcome::Ok(value),
                        Err(error) => fastmcp_core::Outcome::Err(error),
                    }
                })
            }
        }
    };

    let async_outcome_hook = if emit_async_final_outcome {
        if final_result_conversion.is_some() {
            quote! {
                fn get_final_outcome_async_in_request<'a>(
                    &'a self,
                    ctx: &'a fastmcp_core::McpContext,
                    request_cx: &'a fastmcp_core::Cx,
                    arguments: std::collections::HashMap<String, String>,
                ) -> fastmcp_server::BoxFuture<
                    'a,
                    fastmcp_core::McpOutcome<
                        fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalGetPromptResult>,
                    >,
                > {
                    Box::pin(async move {
                        match self.get_final_async_in_request(ctx, request_cx, arguments).await {
                            fastmcp_core::Outcome::Ok(complete) => {
                                fastmcp_core::Outcome::Ok(
                                    fastmcp_server::FinalMethodOutcome::Complete(complete),
                                )
                            }
                            fastmcp_core::Outcome::Err(error) => fastmcp_core::Outcome::Err(error),
                            fastmcp_core::Outcome::Cancelled(cancelled) => {
                                fastmcp_core::Outcome::Cancelled(cancelled)
                            }
                            fastmcp_core::Outcome::Panicked(panic) => {
                                fastmcp_core::Outcome::Panicked(panic)
                            }
                        }
                    })
                }
            }
        } else {
            quote! {
                fn get_final_outcome_async_in_request<'a>(
                    &'a self,
                    ctx: &'a fastmcp_core::McpContext,
                    request_cx: &'a fastmcp_core::Cx,
                    arguments: std::collections::HashMap<String, String>,
                ) -> fastmcp_server::BoxFuture<
                    'a,
                    fastmcp_core::McpOutcome<
                        fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalGetPromptResult>,
                    >,
                > {
                    Box::pin(async move {
                        match self.get_async_in_request(ctx, request_cx, arguments).await {
                            fastmcp_core::Outcome::Ok(messages) => {
                                match fastmcp_server::promote_legacy_prompt_messages(messages) {
                                    Ok(complete) => fastmcp_core::Outcome::Ok(
                                        fastmcp_server::FinalMethodOutcome::Complete(complete),
                                    ),
                                    Err(error) => fastmcp_core::Outcome::Err(error),
                                }
                            }
                            fastmcp_core::Outcome::Err(error) => fastmcp_core::Outcome::Err(error),
                            fastmcp_core::Outcome::Cancelled(cancelled) => {
                                fastmcp_core::Outcome::Cancelled(cancelled)
                            }
                            fastmcp_core::Outcome::Panicked(panic) => {
                                fastmcp_core::Outcome::Panicked(panic)
                            }
                        }
                    })
                }
            }
        }
    } else {
        TokenStream2::new()
    };

    quote! {
        #legacy_methods
        #final_method
        #modern_request_methods
        #async_outcome_hook
    }
}

/// Emits the final complete-or-input-required prompt hooks for a resumable
/// macro handler. The accepted MRTR map is supplied only through the retry
/// hook after router validation.
fn generate_prompt_mrtr_outcome_methods(
    is_async: bool,
    expects_context: bool,
    fn_name: &Ident,
    param_names: &[Ident],
    param_extractions: &[TokenStream2],
    resume_name: &Ident,
    resume_type: &Type,
    conversion: &TokenStream2,
) -> TokenStream2 {
    let sync_invocation = if expects_context {
        quote! { super::#fn_name(ctx, #(#param_names),*) }
    } else {
        quote! { super::#fn_name(#(#param_names),*) }
    };
    let async_invocation = if expects_context {
        quote! { super::#fn_name(ctx, #(#param_names),*).await }
    } else {
        quote! { super::#fn_name(#(#param_names),*).await }
    };
    let initial_invocation = if is_async {
        quote! {
            let result: fastmcp_core::McpResult<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalGetPromptResult>> = async move {
                #(#param_extractions)*
                let #resume_name: #resume_type = None;
                let result = #async_invocation;
                #conversion
            }.await;
        }
    } else {
        quote! {
            let result: fastmcp_core::McpResult<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalGetPromptResult>> = (|| {
                #(#param_extractions)*
                let #resume_name: #resume_type = None;
                let result = #sync_invocation;
                #conversion
            })();
        }
    };
    let resumed_invocation = if is_async {
        quote! {
            let result: fastmcp_core::McpResult<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalGetPromptResult>> = async move {
                #(#param_extractions)*
                let #resume_name: #resume_type = resume_inputs;
                let result = #async_invocation;
                #conversion
            }.await;
        }
    } else {
        quote! {
            let result: fastmcp_core::McpResult<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalGetPromptResult>> = (|| {
                #(#param_extractions)*
                let #resume_name: #resume_type = resume_inputs;
                let result = #sync_invocation;
                #conversion
            })();
        }
    };
    let outcome = quote! {
        match result {
            Ok(value) => fastmcp_core::Outcome::Ok(value),
            Err(error) => fastmcp_core::Outcome::Err(error),
        }
    };

    quote! {
        fn get_final_outcome_async_in_request<'a>(
            &'a self,
            ctx: &'a fastmcp_core::McpContext,
            _request_cx: &'a fastmcp_core::Cx,
            arguments: std::collections::HashMap<String, String>,
        ) -> fastmcp_server::BoxFuture<'a, fastmcp_core::McpOutcome<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalGetPromptResult>>> {
            Box::pin(async move {
                let _ = ctx;
                let _ = &arguments;
                #initial_invocation
                #outcome
            })
        }

        fn get_final_outcome_async_resuming_in_request<'a>(
            &'a self,
            ctx: &'a fastmcp_core::McpContext,
            _request_cx: &'a fastmcp_core::Cx,
            arguments: std::collections::HashMap<String, String>,
            resume_inputs: Option<&'a fastmcp_server::bidirectional::MrtrCompletedInputs>,
        ) -> fastmcp_server::BoxFuture<'a, fastmcp_core::McpOutcome<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalGetPromptResult>>> {
            Box::pin(async move {
                let _ = ctx;
                let _ = &arguments;
                #resumed_invocation
                #outcome
            })
        }
    }
}

// ============================================================================
// Resource Return Type Analysis
// ============================================================================

/// Represents return type strategies for resource handlers.
enum ResourceReturnTypeKind {
    /// Returns a final CompleteResult<ReadResourceResult> directly.
    FinalComplete,
    /// Returns Result<CompleteResult<ReadResourceResult>, E>.
    ResultFinalComplete,
    /// Returns McpResult<CompleteResult<ReadResourceResult>>.
    McpResultFinalComplete,
    /// Returns String directly
    String,
    /// Returns Vec<ResourceContent> directly
    VecResourceContent,
    /// Returns Result<String, E>
    ResultString,
    /// Returns McpResult<String>
    McpResultString,
    /// Returns Result<Vec<ResourceContent>, E>
    ResultVecResourceContent,
    /// Returns McpResult<Vec<ResourceContent>>
    McpResultVecResourceContent,
    /// Returns Result<T, E> where T uses ToString
    ResultOther,
    /// Returns McpResult<T> where T uses ToString
    McpResultOther,
    /// Unknown type - use ToString
    Other,
}

/// Analyzes a resource function's return type.
fn analyze_resource_return_type(output: &syn::ReturnType) -> ResourceReturnTypeKind {
    match final_complete_return_kind(output, "ReadResourceResult") {
        Some(FinalCompleteReturnKind::Direct) => return ResourceReturnTypeKind::FinalComplete,
        Some(FinalCompleteReturnKind::Result) => {
            return ResourceReturnTypeKind::ResultFinalComplete;
        }
        Some(FinalCompleteReturnKind::McpResult) => {
            return ResourceReturnTypeKind::McpResultFinalComplete;
        }
        None => {}
    }
    match output {
        syn::ReturnType::Default => ResourceReturnTypeKind::Other, // () not typical for resources
        syn::ReturnType::Type(_, ty) => analyze_resource_type(ty),
    }
}

/// Analyzes a type for resource return type classification.
fn analyze_resource_type(ty: &Type) -> ResourceReturnTypeKind {
    if let Type::Path(type_path) = ty {
        if let Some(segment) = type_path.path.segments.last() {
            let type_name = segment.ident.to_string();

            match type_name.as_str() {
                "String" => return ResourceReturnTypeKind::String,
                "Vec" => {
                    // Check if it's Vec<ResourceContent>
                    if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                        if let Some(syn::GenericArgument::Type(Type::Path(inner_path))) =
                            args.args.first()
                        {
                            if inner_path
                                .path
                                .segments
                                .last()
                                .is_some_and(|s| s.ident == "ResourceContent")
                            {
                                return ResourceReturnTypeKind::VecResourceContent;
                            }
                        }
                    }
                }
                "Result" | "McpResult" => {
                    // Check the Ok type
                    if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                        if let Some(syn::GenericArgument::Type(inner_ty)) = args.args.first() {
                            let inner_kind = analyze_resource_type(inner_ty);
                            return match inner_kind {
                                ResourceReturnTypeKind::String => {
                                    if type_name == "McpResult" {
                                        ResourceReturnTypeKind::McpResultString
                                    } else {
                                        ResourceReturnTypeKind::ResultString
                                    }
                                }
                                ResourceReturnTypeKind::VecResourceContent => {
                                    if type_name == "McpResult" {
                                        ResourceReturnTypeKind::McpResultVecResourceContent
                                    } else {
                                        ResourceReturnTypeKind::ResultVecResourceContent
                                    }
                                }
                                _ if type_name == "McpResult" => {
                                    ResourceReturnTypeKind::McpResultOther
                                }
                                _ => ResourceReturnTypeKind::ResultOther,
                            };
                        }
                    }
                }
                _ => {}
            }
        }
    }
    ResourceReturnTypeKind::Other
}

/// Generates code to convert a resource function result to McpResult<Vec<ResourceContent>>.
///
/// The generated code handles:
/// - `String` → wrap in ResourceContent
/// - `Result<String, E>` → unwrap result, then wrap in ResourceContent
/// - `McpResult<String>` → unwrap result, then wrap in ResourceContent
/// - `Result<T, E>` / `McpResult<T>` → unwrap result, then use ToString on T
/// - Other types → use ToString trait
///
/// The generated code uses `uri` and `mime_type` variables that must be in scope.
fn generate_resource_result_conversion(output: &syn::ReturnType, mime_type: &str) -> TokenStream2 {
    let kind = analyze_resource_return_type(output);

    match kind {
        ResourceReturnTypeKind::FinalComplete => quote! {
            Ok(result.payload.contents)
        },
        ResourceReturnTypeKind::ResultFinalComplete => quote! {
            result
                .map(|complete| complete.payload.contents)
                .map_err(|error| fastmcp_core::McpError::internal_error(error.to_string()))
        },
        ResourceReturnTypeKind::McpResultFinalComplete => quote! {
            Ok(result?.payload.contents)
        },
        ResourceReturnTypeKind::String => quote! {
            let text = result;
            Ok(vec![fastmcp_protocol::ResourceContent {
                uri: uri.to_string(),
                mime_type: Some(#mime_type.to_string()),
                text: Some(text),
                blob: None,
            }])
        },
        ResourceReturnTypeKind::VecResourceContent => quote! {
            Ok(result)
        },
        ResourceReturnTypeKind::ResultString => quote! {
            let text = result.map_err(|e| fastmcp_core::McpError::internal_error(e.to_string()))?;
            Ok(vec![fastmcp_protocol::ResourceContent {
                uri: uri.to_string(),
                mime_type: Some(#mime_type.to_string()),
                text: Some(text),
                blob: None,
            }])
        },
        ResourceReturnTypeKind::McpResultString => quote! {
            let text = result?;
            Ok(vec![fastmcp_protocol::ResourceContent {
                uri: uri.to_string(),
                mime_type: Some(#mime_type.to_string()),
                text: Some(text),
                blob: None,
            }])
        },
        ResourceReturnTypeKind::ResultVecResourceContent => quote! {
            result.map_err(|e| fastmcp_core::McpError::internal_error(e.to_string()))
        },
        ResourceReturnTypeKind::McpResultVecResourceContent => quote! {
            result
        },
        ResourceReturnTypeKind::ResultOther => quote! {
            let text = result
                .map_err(|e| fastmcp_core::McpError::internal_error(e.to_string()))?
                .to_string();
            Ok(vec![fastmcp_protocol::ResourceContent {
                uri: uri.to_string(),
                mime_type: Some(#mime_type.to_string()),
                text: Some(text),
                blob: None,
            }])
        },
        ResourceReturnTypeKind::McpResultOther => quote! {
            let text = result?.to_string();
            Ok(vec![fastmcp_protocol::ResourceContent {
                uri: uri.to_string(),
                mime_type: Some(#mime_type.to_string()),
                text: Some(text),
                blob: None,
            }])
        },
        ResourceReturnTypeKind::Other => quote! {
            // Fallback: use ToString trait
            let text = result.to_string();
            Ok(vec![fastmcp_protocol::ResourceContent {
                uri: uri.to_string(),
                mime_type: Some(#mime_type.to_string()),
                text: Some(text),
                blob: None,
            }])
        },
    }
}

/// Generates the final resource result conversion for handlers that already
/// return the final resource result algebra.
fn generate_final_resource_result_conversion(output: &syn::ReturnType) -> Option<TokenStream2> {
    match final_complete_return_kind(output, "FinalReadResourceResult")? {
        FinalCompleteReturnKind::Direct => Some(quote! { Ok(result) }),
        FinalCompleteReturnKind::Result => Some(quote! {
            result.map_err(|error| fastmcp_core::McpError::internal_error(error.to_string()))
        }),
        FinalCompleteReturnKind::McpResult => Some(quote! { result }),
    }
}

/// Marks a final `#[resource]` expansion as the author of its cache hints.
fn explicit_final_resource_cache_hint_methods() -> TokenStream2 {
    // Every other crate-path resolution in this file propagates with `?`; this
    // was the one site that swallowed the error and substituted a path, and the
    // path it substituted was `::fastmcp_server`. A leading `::` names an
    // EXTERN CRATE, which is exactly the shape that kept `#[prompt]` and
    // `#[resource]` from expanding for any consumer whose manifest names only
    // `fastmcp-rust` -- in-workspace tests could not see it because Cargo gives
    // a package's own dependencies to its own test targets. Emit the macro's own
    // diagnostic instead, so a consumer missing both entry points is told which
    // dependency to add rather than shown an unresolved crate they never named.
    let server = match handler_crate_paths() {
        Ok(paths) => paths.server,
        Err(error) => return error.to_compile_error(),
    };
    quote! {
        fn final_resource_read_cache_hint_provenance(
            &self,
        ) -> #server::FinalResourceReadCacheHintProvenance {
            #server::FinalResourceReadCacheHintProvenance::Explicit
        }
    }
}

/// Converts a resource's complete-or-input-required final algebra without
/// projecting it through the legacy resource result surface.
fn generate_final_resource_outcome_conversion(output: &syn::ReturnType) -> Option<TokenStream2> {
    match final_method_outcome_return_kind(output, "FinalReadResourceResult")? {
        FinalCompleteReturnKind::Direct => Some(quote! { Ok(result) }),
        FinalCompleteReturnKind::Result => Some(quote! {
            result.map_err(|error| fastmcp_core::McpError::internal_error(error.to_string()))
        }),
        FinalCompleteReturnKind::McpResult => Some(quote! { result }),
    }
}

/// Emits the canonical final resource-outcome hook for a non-resumable macro
/// handler. Resumable handlers need a second hook that receives admitted MRTR
/// inputs and are generated by `generate_resource_mrtr_outcome_methods`.
fn generate_resource_final_outcome_method(
    is_async: bool,
    fn_name: &Ident,
    call_args: &TokenStream2,
    param_extractions: &[TokenStream2],
    conversion: &TokenStream2,
) -> TokenStream2 {
    let invocation = if is_async {
        quote! {
            let result: fastmcp_core::McpResult<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalReadResourceResult>> = async move {
                #(#param_extractions)*
                let result = super::#fn_name(#call_args).await;
                #conversion
            }.await;
        }
    } else {
        quote! {
            let result: fastmcp_core::McpResult<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalReadResourceResult>> = (|| {
                #(#param_extractions)*
                let result = super::#fn_name(#call_args);
                #conversion
            })();
        }
    };

    quote! {
        fn read_final_outcome_async_with_uri_in_request<'a>(
            &'a self,
            ctx: &'a fastmcp_core::McpContext,
            _request_cx: &'a fastmcp_core::Cx,
            _uri: &'a str,
            uri_params: &'a std::collections::HashMap<String, String>,
        ) -> fastmcp_server::BoxFuture<'a, fastmcp_core::McpOutcome<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalReadResourceResult>>> {
            Box::pin(async move {
                let _ = ctx;
                let _ = uri_params;
                #invocation
                match result {
                    Ok(value) => fastmcp_core::Outcome::Ok(value),
                    Err(error) => fastmcp_core::Outcome::Err(error),
                }
            })
        }
    }
}

fn generate_final_legacy_rejection(handler: &str, final_hook: &str) -> TokenStream2 {
    let message = format!("final #[{handler}] handlers must be invoked through {final_hook}");
    quote! {
        Err(fastmcp_core::McpError::internal_error(#message))
    }
}

fn generate_resource_execution_methods(
    is_async: bool,
    fn_name: &Ident,
    call_args: &TokenStream2,
    uri: &str,
    param_extractions: &[TokenStream2],
    result_conversion: &TokenStream2,
    final_result_conversion: Option<&TokenStream2>,
    final_outcome_conversion: Option<&TokenStream2>,
    emit_async_final_outcome: bool,
) -> TokenStream2 {
    let default_async_outcome_hook = if emit_async_final_outcome {
        quote! {
            fn read_final_outcome_async_with_uri_in_request<'a>(
                &'a self,
                ctx: &'a fastmcp_core::McpContext,
                request_cx: &'a fastmcp_core::Cx,
                uri: &'a str,
                uri_params: &'a std::collections::HashMap<String, String>,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<
                    fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalReadResourceResult>,
                >,
            > {
                Box::pin(async move {
                    match self
                        .read_async_with_uri_in_request(ctx, request_cx, uri, uri_params)
                        .await
                    {
                        fastmcp_core::Outcome::Ok(contents) => {
                            match fastmcp_server::promote_legacy_resource_contents(contents) {
                                Ok(complete) => fastmcp_core::Outcome::Ok(
                                    fastmcp_server::FinalMethodOutcome::Complete(complete),
                                ),
                                Err(error) => fastmcp_core::Outcome::Err(error),
                            }
                        }
                        fastmcp_core::Outcome::Err(error) => fastmcp_core::Outcome::Err(error),
                        fastmcp_core::Outcome::Cancelled(cancelled) => {
                            fastmcp_core::Outcome::Cancelled(cancelled)
                        }
                        fastmcp_core::Outcome::Panicked(panic) => {
                            fastmcp_core::Outcome::Panicked(panic)
                        }
                    }
                })
            }
        }
    } else {
        TokenStream2::new()
    };
    let modern_request_methods = quote! {
        fn read_async_with_uri_in_request<'a>(
            &'a self,
            ctx: &'a fastmcp_core::McpContext,
            _request_cx: &'a fastmcp_core::Cx,
            uri: &'a str,
            uri_params: &'a std::collections::HashMap<String, String>,
        ) -> fastmcp_server::BoxFuture<
            'a,
            fastmcp_core::McpOutcome<Vec<fastmcp_protocol::ResourceContent>>,
        > {
            self.read_async_with_uri(ctx, uri, uri_params)
        }

        fn read_final_async_with_uri_in_request<'a>(
            &'a self,
            ctx: &'a fastmcp_core::McpContext,
            _request_cx: &'a fastmcp_core::Cx,
            uri: &'a str,
            uri_params: &'a std::collections::HashMap<String, String>,
        ) -> fastmcp_server::BoxFuture<
            'a,
            fastmcp_core::McpOutcome<
                fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalReadResourceResult>,
            >,
        > {
            self.read_final_async_with_uri(ctx, uri, uri_params)
        }

        #default_async_outcome_hook
    };
    let final_outcome_method =
        final_outcome_conversion.map_or_else(TokenStream2::new, |conversion| {
            generate_resource_final_outcome_method(
                is_async,
                fn_name,
                call_args,
                param_extractions,
                conversion,
            )
        });
    let explicit_cache_hints =
        if final_result_conversion.is_some() || final_outcome_conversion.is_some() {
            explicit_final_resource_cache_hint_methods()
        } else {
            TokenStream2::new()
        };
    if !is_async {
        let final_method = final_result_conversion.map_or_else(TokenStream2::new, |conversion| {
            quote! {
                fn read_final(
                    &self,
                    ctx: &fastmcp_core::McpContext,
                ) -> fastmcp_core::McpResult<
                    fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalReadResourceResult>,
                > {
                    let uri_params = std::collections::HashMap::new();
                    self.read_final_with_uri(ctx, #uri, &uri_params)
                }

                fn read_final_with_uri(
                    &self,
                    ctx: &fastmcp_core::McpContext,
                    uri: &str,
                    uri_params: &std::collections::HashMap<String, String>,
                ) -> fastmcp_core::McpResult<
                    fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalReadResourceResult>,
                > {
                    #(#param_extractions)*
                    let result = super::#fn_name(#call_args);
                    #conversion
                }
            }
        });
        let legacy_methods = if final_result_conversion.is_some() {
            quote! {
                fn read(
                    &self,
                    _ctx: &fastmcp_core::McpContext,
                ) -> fastmcp_core::McpResult<Vec<fastmcp_protocol::ResourceContent>> {
                    #result_conversion
                }
            }
        } else {
            quote! {
                fn read(
                    &self,
                    ctx: &fastmcp_core::McpContext,
                ) -> fastmcp_core::McpResult<Vec<fastmcp_protocol::ResourceContent>> {
                    let uri_params = std::collections::HashMap::new();
                    self.read_with_uri(ctx, #uri, &uri_params)
                }

                fn read_with_uri(
                    &self,
                    ctx: &fastmcp_core::McpContext,
                    uri: &str,
                    uri_params: &std::collections::HashMap<String, String>,
                ) -> fastmcp_core::McpResult<Vec<fastmcp_protocol::ResourceContent>> {
                    #(#param_extractions)*
                    let result = super::#fn_name(#call_args);
                    #result_conversion
                }

                fn read_async_with_uri<'a>(
                    &'a self,
                    ctx: &'a fastmcp_core::McpContext,
                    uri: &'a str,
                    uri_params: &'a std::collections::HashMap<String, String>,
                ) -> fastmcp_server::BoxFuture<
                    'a,
                    fastmcp_core::McpOutcome<Vec<fastmcp_protocol::ResourceContent>>,
                > {
                    Box::pin(async move {
                        match self.read_with_uri(ctx, uri, uri_params) {
                            Ok(value) => fastmcp_core::Outcome::Ok(value),
                            Err(error) => fastmcp_core::Outcome::Err(error),
                        }
                    })
                }
            }
        };
        return quote! {
            #legacy_methods
            #explicit_cache_hints
            #final_method
            #final_outcome_method
            #modern_request_methods
        };
    }

    let final_method = final_result_conversion.map_or_else(TokenStream2::new, |conversion| {
        quote! {
            fn read_final_async_with_uri<'a>(
                &'a self,
                ctx: &'a fastmcp_core::McpContext,
                uri: &'a str,
                uri_params: &'a std::collections::HashMap<String, String>,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<
                    fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalReadResourceResult>,
                >,
            > {
                Box::pin(async move {
                    let result: fastmcp_core::McpResult<
                        fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalReadResourceResult>,
                    > = async move {
                        #(#param_extractions)*
                        let result = super::#fn_name(#call_args).await;
                        #conversion
                    }.await;

                    match result {
                        Ok(value) => fastmcp_core::Outcome::Ok(value),
                        Err(error) => fastmcp_core::Outcome::Err(error),
                    }
                })
            }

            fn read_final_async<'a>(
                &'a self,
                ctx: &'a fastmcp_core::McpContext,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<
                    fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalReadResourceResult>,
                >,
            > {
                Box::pin(async move {
                    let uri_params = std::collections::HashMap::new();
                    self.read_final_async_with_uri(ctx, #uri, &uri_params).await
                })
            }
        }
    });

    let legacy_methods = if final_result_conversion.is_some() {
        quote! {
            fn read(
                &self,
                _ctx: &fastmcp_core::McpContext,
            ) -> fastmcp_core::McpResult<Vec<fastmcp_protocol::ResourceContent>> {
                #result_conversion
            }
        }
    } else {
        quote! {
            fn read(
                &self,
                _ctx: &fastmcp_core::McpContext,
            ) -> fastmcp_core::McpResult<Vec<fastmcp_protocol::ResourceContent>> {
                Err(fastmcp_core::McpError::internal_error(
                    "async #[resource] handlers must be invoked through ResourceHandler::read_async",
                ))
            }

            fn read_async_with_uri<'a>(
                &'a self,
                ctx: &'a fastmcp_core::McpContext,
                uri: &'a str,
                uri_params: &'a std::collections::HashMap<String, String>,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<Vec<fastmcp_protocol::ResourceContent>>,
            > {
                Box::pin(async move {
                    let result: fastmcp_core::McpResult<
                        Vec<fastmcp_protocol::ResourceContent>,
                    > = async move {
                        #(#param_extractions)*
                        let result = super::#fn_name(#call_args).await;
                        #result_conversion
                    }.await;

                    match result {
                        Ok(value) => fastmcp_core::Outcome::Ok(value),
                        Err(error) => fastmcp_core::Outcome::Err(error),
                    }
                })
            }

            fn read_async<'a>(
                &'a self,
                ctx: &'a fastmcp_core::McpContext,
            ) -> fastmcp_server::BoxFuture<
                'a,
                fastmcp_core::McpOutcome<Vec<fastmcp_protocol::ResourceContent>>,
            > {
                Box::pin(async move {
                    let uri_params = std::collections::HashMap::new();
                    self.read_async_with_uri(ctx, #uri, &uri_params).await
                })
            }
        }
    };

    quote! {
        #legacy_methods
        #explicit_cache_hints
        #final_method
        #final_outcome_method
        #modern_request_methods
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod async_handler_expansion_tests {
    #[cfg(not(feature = "apps"))]
    use super::TOOL_APPS_UI_FEATURE_DIAGNOSTIC;
    #[cfg(feature = "apps")]
    use super::generate_tool_apps_metadata;
    use super::{
        ToolAttrs, found_crate_path, generate_final_prompt_result_conversion,
        generate_final_resource_outcome_conversion, generate_final_resource_result_conversion,
        generate_final_tool_outcome_conversion, generate_final_tool_payload_projection,
        generate_final_tool_result_conversion, generate_prompt_execution_methods,
        generate_resource_execution_methods, generate_tool_execution_methods,
        validate_final_handler_return,
    };
    #[cfg(feature = "tasks")]
    use super::{generate_tool_tasks_declaration, validate_tool_tasks_return};
    use proc_macro_crate::FoundCrate;
    use quote::{format_ident, quote};

    fn assert_direct_async_expansion(tokens: proc_macro2::TokenStream, async_method: &str) {
        let expansion = tokens.to_string();
        assert!(expansion.contains(async_method), "{expansion}");
        assert!(expansion.contains(". await"), "{expansion}");
        assert!(!expansion.contains("block_on"), "{expansion}");
        assert!(!expansion.contains("runtime ::"), "{expansion}");
    }

    #[test]
    fn async_tool_expansion_awaits_without_runtime_reentry() {
        let fn_name = format_ident!("example_tool");
        let param = format_ident!("value");
        let tokens = generate_tool_execution_methods(
            true,
            true,
            &fn_name,
            &[&param],
            &[quote! { let value: String = String::new(); }],
            &quote! { Ok(vec![]) },
            None,
            None,
        );

        assert_direct_async_expansion(tokens.clone(), "fn call_async");
        assert_direct_async_expansion(tokens, "fn call_final_async");
    }

    #[test]
    fn async_resource_expansion_awaits_without_runtime_reentry() {
        let fn_name = format_ident!("example_resource");
        let generated = generate_resource_execution_methods(
            true,
            &fn_name,
            &quote! { ctx },
            "example://resource",
            &[],
            &quote! { Ok(vec![]) },
            None,
            None,
            true,
        );

        assert_direct_async_expansion(generated.clone(), "fn read_async_with_uri");
        assert_direct_async_expansion(generated, "fn read_final_outcome_async_with_uri_in_request");
    }

    #[test]
    fn async_prompt_expansion_awaits_without_runtime_reentry() {
        let fn_name = format_ident!("example_prompt");
        let param = format_ident!("value");
        let tokens = generate_prompt_execution_methods(
            true,
            true,
            &fn_name,
            &[param],
            &[quote! { let value: String = String::new(); }],
            &quote! { Ok(vec![]) },
            None,
            true,
        );

        assert_direct_async_expansion(tokens, "fn get_async");
    }

    #[test]
    fn sync_tool_expansion_keeps_the_synchronous_entry_point() {
        let fn_name = format_ident!("sync_tool");
        let tokens = generate_tool_execution_methods(
            false,
            false,
            &fn_name,
            &[],
            &[],
            &quote! { Ok(vec![]) },
            None,
            None,
        )
        .to_string();

        assert!(tokens.contains("fn call"), "{tokens}");
        assert!(!tokens.contains("fn call_async <"), "{tokens}");
        assert!(!tokens.contains("fn call_final ("), "{tokens}");
        assert!(tokens.contains("fn call_async_in_request"), "{tokens}");
        assert!(
            tokens.contains("fn call_final_outcome_async_in_request"),
            "{tokens}"
        );
    }

    #[test]
    fn modern_request_contract_expands_for_tool_resource_and_prompt() {
        let tool_name = format_ident!("modern_tool");
        let tool_output: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalCallToolResult>
        );
        let tool_conversion = generate_final_tool_result_conversion(&tool_output)
            .expect("final tool output selects the final hook");
        let tool = generate_tool_execution_methods(
            true,
            true,
            &tool_name,
            &[],
            &[],
            &quote! { Ok(vec![]) },
            Some(&tool_conversion),
            None,
        )
        .to_string();
        assert!(tool.contains("fn call_async_in_request"), "{tool}");
        assert!(tool.contains("fn call_final_async_in_request"), "{tool}");
        assert!(
            tool.contains("fn call_final_outcome_async_in_request"),
            "{tool}"
        );
        assert!(tool.contains("fastmcp_core :: Cx"), "{tool}");
        assert!(tool.contains("FinalToolOutcome :: Complete"), "{tool}");

        let resource_name = format_ident!("modern_resource");
        let resource_output: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalReadResourceResult>
        );
        let resource_conversion = generate_final_resource_result_conversion(&resource_output)
            .expect("final resource output selects the final hook");
        let resource = generate_resource_execution_methods(
            true,
            &resource_name,
            &quote! { ctx },
            "modern://resource",
            &[],
            &quote! { Ok(vec![]) },
            Some(&resource_conversion),
            None,
            false,
        )
        .to_string();
        assert!(
            resource.contains("fn read_async_with_uri_in_request"),
            "{resource}"
        );
        assert!(
            resource.contains("fn read_final_async_with_uri_in_request"),
            "{resource}"
        );
        assert!(
            resource.contains("FinalResourceReadCacheHintProvenance :: Explicit"),
            "{resource}"
        );

        let prompt_name = format_ident!("modern_prompt");
        let prompt_output: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalGetPromptResult>
        );
        let prompt_conversion = generate_final_prompt_result_conversion(&prompt_output)
            .expect("final prompt output selects the final hook");
        let prompt = generate_prompt_execution_methods(
            true,
            true,
            &prompt_name,
            &[],
            &[],
            &quote! { Ok(vec![]) },
            Some(&prompt_conversion),
            true,
        )
        .to_string();
        assert!(prompt.contains("fn get_async_in_request"), "{prompt}");
        assert!(prompt.contains("fn get_final_async_in_request"), "{prompt}");
        assert!(
            prompt.contains("fn get_final_outcome_async_in_request"),
            "{prompt}"
        );
    }

    #[test]
    fn async_final_resource_outcome_expands_the_router_outcome_hook() {
        let resource_name = format_ident!("async_final_resource_outcome");
        let resource_output: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalReadResourceResult>
        );
        let outcome_conversion = generate_final_resource_outcome_conversion(&resource_output)
            .expect("final resource outcome selects the final outcome hook");
        let generated = generate_resource_execution_methods(
            true,
            &resource_name,
            &quote! { ctx, collection, revision },
            "mcp://resource{?collection*,revision*}",
            &[
                quote! { let collection: String = uri_params.get("collection").expect("collection").clone(); },
                quote! { let revision: String = uri_params.get("revision").expect("revision").clone(); },
            ],
            &quote! { Err(fastmcp_core::McpError::internal_error("legacy")) },
            None,
            Some(&outcome_conversion),
            false,
        );

        assert_direct_async_expansion(
            generated.clone(),
            "fn read_final_outcome_async_with_uri_in_request",
        );
        let tokens = generated.to_string();
        assert!(tokens.contains("FinalMethodOutcome"), "{tokens}");
        assert!(tokens.contains("collection"), "{tokens}");
        assert!(tokens.contains("revision"), "{tokens}");
    }

    #[test]
    fn modern_request_contract_rejects_one_dimension_cross_handler_signature() {
        let accepted: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalGetPromptResult>
        );
        let rejected: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalReadResourceResult>
        );

        assert!(
            validate_final_handler_return(
                &accepted,
                "prompt",
                "GetPromptResult",
                Some("FinalGetPromptResult"),
                "Vec<PromptMessage>",
            )
            .is_ok()
        );
        let error = validate_final_handler_return(
            &rejected,
            "prompt",
            "GetPromptResult",
            Some("FinalGetPromptResult"),
            "Vec<PromptMessage>",
        )
        .expect_err("changing only the final payload type must fail closed");

        assert!(error.to_string().contains("FinalGetPromptResult"));
        assert!(error.to_string().contains("legacy handler"));
    }

    #[test]
    fn final_tool_expansion_keeps_exact_final_result_hook() {
        let fn_name = format_ident!("final_tool");
        let output: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalCallToolResult>
        );
        let conversion = generate_final_tool_result_conversion(&output)
            .expect("the complete final tool result selects the final hook");
        let tokens = generate_tool_execution_methods(
            false,
            false,
            &fn_name,
            &[],
            &[],
            &quote! { Ok(vec![]) },
            Some(&conversion),
            None,
        )
        .to_string();

        assert!(tokens.contains("fn call_final"), "{tokens}");
        assert!(tokens.contains("FinalCallToolResult"), "{tokens}");
        assert!(!tokens.contains("result . payload"), "{tokens}");
    }

    #[test]
    fn final_tool_outcome_return_forms_select_the_disjoint_hook() {
        let fn_name = format_ident!("final_tool_outcome");
        for output in [
            syn::parse_quote!(-> fastmcp_server::FinalToolOutcome),
            syn::parse_quote!(-> Result<fastmcp_server::FinalToolOutcome, std::io::Error>),
            syn::parse_quote!(-> fastmcp_core::McpResult<fastmcp_server::FinalToolOutcome>),
        ] {
            let conversion = generate_final_tool_outcome_conversion(&output)
                .expect("every supported final tool outcome return form selects the outcome hook");
            let tokens = generate_tool_execution_methods(
                false,
                false,
                &fn_name,
                &[],
                &[],
                &quote! { unreachable!() },
                None,
                Some(&conversion),
            )
            .to_string();

            assert!(tokens.contains("fn call_final_outcome"), "{tokens}");
            assert!(tokens.contains("FinalToolOutcome"), "{tokens}");
            // The path lives inside a string literal, which stringifies
            // verbatim rather than with token-stream spacing.
            assert!(
                tokens.contains("must be invoked through ToolHandler::call_final_outcome"),
                "{tokens}"
            );
            assert!(!tokens.contains("fn call_final ("), "{tokens}");
        }
    }

    #[cfg(feature = "tasks")]
    #[test]
    fn tool_tasks_opt_in_is_bound_to_canonical_final_tool_outcomes() {
        let attrs: ToolAttrs = syn::parse_str("tasks").expect("the bare tasks opt-in parses");
        assert!(attrs.tasks);

        for output in [
            syn::parse_quote!(-> fastmcp_rust::FinalToolOutcome),
            syn::parse_quote!(-> Result<fastmcp_rust::FinalToolOutcome, std::io::Error>),
            syn::parse_quote!(-> fastmcp_core::McpResult<fastmcp_rust::FinalToolOutcome>),
        ] {
            validate_tool_tasks_return(&output)
                .expect("each canonical final tool outcome return enables the tasks opt-in");
        }

        let incompatible: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_rust::CompleteResult<fastmcp_rust::FinalCallToolResult>
        );
        let error = validate_tool_tasks_return(&incompatible)
            .expect_err("changing only the return algebra must reject the tasks opt-in");
        assert_eq!(
            error.to_string(),
            "#[tool(tasks)] requires a canonical FinalToolOutcome return type: fastmcp_rust::FinalToolOutcome, Result<fastmcp_rust::FinalToolOutcome, E>, or McpResult<fastmcp_rust::FinalToolOutcome>",
        );

        let declaration = generate_tool_tasks_declaration(true).to_string();
        assert!(
            declaration.contains("fn declares_final_tasks"),
            "{declaration}"
        );
        assert!(declaration.contains("true"), "{declaration}");
        assert!(generate_tool_tasks_declaration(false).is_empty());
    }

    #[cfg(not(feature = "tasks"))]
    #[test]
    fn tool_tasks_forms_require_the_feature_before_expansion() {
        const DIAGNOSTIC: &str = "#[tool(tasks)] requires the fastmcp-derive `tasks` feature; enable fastmcp-rust's `tasks` feature or fastmcp-derive's `tasks` feature";

        for attributes in ["tasks", "tasks = true", "tasks()"] {
            let error = syn::parse_str::<ToolAttrs>(attributes)
                .expect_err("every Tasks-specific spelling must be feature-gated");
            assert_eq!(error.to_string(), DIAGNOSTIC, "{attributes}");
        }
    }

    #[cfg(feature = "apps")]
    #[test]
    fn tool_apps_ui_syntax_parses_when_the_feature_is_enabled() {
        let attrs = syn::parse_str::<ToolAttrs>(
            "ui(resource_uri = \"ui://weather/dashboard\", visibility = [\"model\", \"app\"])",
        )
        .expect("the Apps UI declaration parses with the Apps feature enabled");
        assert_eq!(
            attrs
                .apps_ui
                .as_ref()
                .expect("the parsed Apps UI declaration is retained")
                .resource_uri,
            "ui://weather/dashboard"
        );
        let metadata = generate_tool_apps_metadata(attrs.apps_ui.as_ref()).to_string();
        assert!(metadata.contains("final_metadata"), "{metadata}");
        assert!(metadata.contains("McpAppsToolMetadata"), "{metadata}");
    }

    #[cfg(not(feature = "apps"))]
    #[test]
    fn tool_apps_ui_syntax_requires_the_feature_before_expansion() {
        let error = syn::parse_str::<ToolAttrs>(
            "ui(resource_uri = \"ui://weather/dashboard\", visibility = [\"model\", \"app\"])",
        )
        .expect_err("Apps UI syntax must remain unavailable without the feature");
        assert_eq!(error.to_string(), TOOL_APPS_UI_FEATURE_DIAGNOSTIC);
    }

    #[test]
    fn final_tool_outcome_rejects_ambiguous_lookalike_type() {
        let accepted: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_rust::FinalToolOutcome
        );
        let ambiguous: syn::ReturnType = syn::parse_quote!(
            -> FinalToolOutcome
        );
        let consumer_local: syn::ReturnType = syn::parse_quote!(
            -> crate::FinalToolOutcome
        );

        assert!(
            validate_final_handler_return(
                &accepted,
                "tool",
                "FinalCallToolResult",
                None,
                "Vec<Content>",
            )
            .is_ok()
        );
        let error = validate_final_handler_return(
            &ambiguous,
            "tool",
            "FinalCallToolResult",
            None,
            "Vec<Content>",
        )
        .expect_err("bare same-named return type must fail before expansion");

        assert!(error.to_string().contains("fastmcp_rust::FinalToolOutcome"));
        let error = validate_final_handler_return(
            &consumer_local,
            "tool",
            "FinalCallToolResult",
            None,
            "Vec<Content>",
        )
        .expect_err("consumer-local same-named return type must fail before expansion");
        assert!(error.to_string().contains("fastmcp_rust::FinalToolOutcome"));
    }

    #[test]
    fn final_tool_hook_preserves_complete_result_metadata_and_open_fields() {
        let fn_name = format_ident!("final_tool");
        let output: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalCallToolResult>
        );
        let final_conversion = generate_final_tool_result_conversion(&output)
            .expect("the complete final tool result selects the final hook");
        let legacy_conversion = generate_final_tool_payload_projection(quote! { result.payload });
        let tokens = generate_tool_execution_methods(
            false,
            false,
            &fn_name,
            &[],
            &[],
            &legacy_conversion,
            Some(&final_conversion),
            None,
        )
        .to_string();
        let (_, final_hook) = tokens
            .split_once("fn call_final")
            .expect("final tool expansion has a direct final hook");

        assert_eq!(final_conversion.to_string(), "Ok (result)");
        assert!(final_hook.contains("CompleteResult"), "{final_hook}");
        assert!(final_hook.contains("FinalCallToolResult"), "{final_hook}");
        assert!(final_hook.contains("Ok (result)"), "{final_hook}");
        // Guard against payload PROJECTION (`result . payload`), not the
        // `Outcome::Panicked(payload)` binding of the 4-valued bridge.
        assert!(!final_hook.contains(". payload"), "{final_hook}");
        assert!(!final_hook.contains("content . into_iter"), "{final_hook}");

        let async_tokens = generate_tool_execution_methods(
            true,
            false,
            &fn_name,
            &[],
            &[],
            &legacy_conversion,
            Some(&final_conversion),
            None,
        );
        assert_direct_async_expansion(async_tokens.clone(), "fn call_final_async");
        let async_expansion = async_tokens.to_string();
        let (_, final_async_hook) = async_expansion
            .split_once("fn call_final_async")
            .expect("async final tool expansion has a direct final hook");
        assert!(
            final_async_hook.contains("Ok (result)"),
            "{final_async_hook}"
        );
        // Same precision as the sync hook: forbid projection, not the
        // Outcome::Panicked binding.
        assert!(
            !final_async_hook.contains(". payload"),
            "{final_async_hook}"
        );
    }

    #[test]
    fn final_resource_and_prompt_hooks_preserve_final_result_algebras() {
        let resource_name = format_ident!("final_resource");
        let resource_param_extractions = [quote! {
            let segment: String = uri_params
                .get("segment")
                .expect("matched resource URI segment")
                .clone();
        }];
        let resource_output: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalReadResourceResult>
        );
        let resource_conversion = generate_final_resource_result_conversion(&resource_output)
            .expect("the complete final resource result selects the final hook");
        let resource_tokens = generate_resource_execution_methods(
            false,
            &resource_name,
            &quote! { ctx, segment },
            "example://resource",
            &resource_param_extractions,
            &quote! { Err(fastmcp_core::McpError::internal_error("legacy")) },
            Some(&resource_conversion),
            None,
            false,
        )
        .to_string();
        let (resource_legacy_hook, resource_final_hook) = resource_tokens
            .split_once("fn read_final")
            .expect("final resource expansion has a direct final hook");

        assert_eq!(resource_conversion.to_string(), "Ok (result)");
        assert!(
            resource_legacy_hook.contains("legacy"),
            "{resource_legacy_hook}"
        );
        assert!(
            !resource_legacy_hook.contains("final_resource ("),
            "a legacy projection must reject before evaluating the final resource: {resource_legacy_hook}"
        );
        assert!(resource_final_hook.contains("FinalReadResourceResult"));
        assert!(resource_final_hook.contains("uri_params . get"));
        assert!(resource_final_hook.contains("segment"));
        assert!(
            resource_tokens.contains("FinalResourceReadCacheHintProvenance :: Explicit"),
            "{resource_tokens}"
        );
        assert!(resource_final_hook.contains("Ok (result)"));
        assert!(!resource_final_hook.contains("payload"));
        assert!(!resource_final_hook.contains("contents . into_iter"));

        let resource_async_tokens = generate_resource_execution_methods(
            true,
            &resource_name,
            &quote! { ctx, segment },
            "example://resource",
            &resource_param_extractions,
            &quote! { Err(fastmcp_core::McpError::internal_error("legacy")) },
            Some(&resource_conversion),
            None,
            false,
        );
        assert_direct_async_expansion(
            resource_async_tokens.clone(),
            "fn read_final_async_with_uri",
        );
        let resource_async_expansion = resource_async_tokens.to_string();
        let (resource_legacy_async_hook, resource_final_async_hook) = resource_async_expansion
            .split_once("fn read_final_async_with_uri")
            .expect("async final resource expansion has a direct final hook");
        assert!(
            !resource_legacy_async_hook.contains("final_resource ("),
            "a legacy projection must reject before awaiting the final resource: {resource_legacy_async_hook}"
        );
        assert!(resource_final_async_hook.contains("Ok (result)"));
        assert!(resource_final_async_hook.contains("uri_params . get"));
        assert!(resource_final_async_hook.contains("segment"));
        assert!(!resource_final_async_hook.contains("payload"));

        let prompt_name = format_ident!("final_prompt");
        let prompt_param = format_ident!("topic");
        let prompt_params = [prompt_param];
        let prompt_param_extractions = [quote! {
            let topic: String = arguments
                .get("topic")
                .expect("prompt argument")
                .clone();
        }];
        let prompt_output: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalGetPromptResult>
        );
        let prompt_conversion = generate_final_prompt_result_conversion(&prompt_output)
            .expect("the complete final prompt result selects the final hook");
        let prompt_tokens = generate_prompt_execution_methods(
            false,
            false,
            &prompt_name,
            &prompt_params,
            &prompt_param_extractions,
            &quote! { Err(fastmcp_core::McpError::internal_error("legacy")) },
            Some(&prompt_conversion),
            false,
        )
        .to_string();
        let (prompt_legacy_hook, prompt_final_hook) = prompt_tokens
            .split_once("fn get_final")
            .expect("final prompt expansion has a direct final hook");

        assert_eq!(prompt_conversion.to_string(), "Ok (result)");
        assert!(
            prompt_legacy_hook.contains("legacy"),
            "{prompt_legacy_hook}"
        );
        assert!(
            !prompt_legacy_hook.contains("final_prompt ("),
            "a legacy projection must reject before evaluating the final prompt: {prompt_legacy_hook}"
        );
        assert!(prompt_final_hook.contains("FinalGetPromptResult"));
        assert!(prompt_final_hook.contains("arguments . get"));
        assert!(prompt_final_hook.contains("topic"));
        assert!(prompt_final_hook.contains("Ok (result)"));
        assert!(!prompt_final_hook.contains("payload"));
        assert!(!prompt_final_hook.contains("messages . into_iter"));

        let prompt_async_tokens = generate_prompt_execution_methods(
            true,
            false,
            &prompt_name,
            &prompt_params,
            &prompt_param_extractions,
            &quote! { Err(fastmcp_core::McpError::internal_error("legacy")) },
            Some(&prompt_conversion),
            true,
        );
        assert_direct_async_expansion(prompt_async_tokens.clone(), "fn get_final_async");
        let prompt_async_expansion = prompt_async_tokens.to_string();
        let (prompt_legacy_async_hook, prompt_final_async_hook) = prompt_async_expansion
            .split_once("fn get_final_async")
            .expect("async final prompt expansion has a direct final hook");
        assert!(
            !prompt_legacy_async_hook.contains("final_prompt ("),
            "a legacy projection must reject before awaiting the final prompt: {prompt_legacy_async_hook}"
        );
        assert!(prompt_final_async_hook.contains("Ok (result)"));
        assert!(prompt_final_async_hook.contains("arguments . get"));
        assert!(prompt_final_async_hook.contains("topic"));
        assert!(!prompt_final_async_hook.contains("payload"));
    }

    #[test]
    fn final_resource_and_prompt_signatures_reject_other_final_payload_with_one_type_change() {
        let accepted: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalReadResourceResult>
        );
        let rejected: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalGetPromptResult>
        );

        assert!(
            validate_final_handler_return(
                &accepted,
                "resource",
                "ReadResourceResult",
                Some("FinalReadResourceResult"),
                "Vec<ResourceContent>",
            )
            .is_ok()
        );
        let error = validate_final_handler_return(
            &rejected,
            "resource",
            "ReadResourceResult",
            Some("FinalReadResourceResult"),
            "Vec<ResourceContent>",
        )
        .expect_err("changing only the final payload type must fail closed");

        assert!(error.to_string().contains("FinalReadResourceResult"));
        assert!(error.to_string().contains("legacy handler"));

        assert!(
            validate_final_handler_return(
                &rejected,
                "prompt",
                "GetPromptResult",
                Some("FinalGetPromptResult"),
                "Vec<PromptMessage>",
            )
            .is_ok()
        );
        let error = validate_final_handler_return(
            &accepted,
            "prompt",
            "GetPromptResult",
            Some("FinalGetPromptResult"),
            "Vec<PromptMessage>",
        )
        .expect_err("changing only the final payload type must fail closed");

        assert!(error.to_string().contains("FinalGetPromptResult"));
        assert!(error.to_string().contains("legacy handler"));
    }

    #[test]
    fn final_tool_signature_rejects_legacy_payload_with_one_type_change() {
        let accepted: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalCallToolResult>
        );
        let rejected: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_protocol::CompleteResult<fastmcp_protocol::CallToolResult>
        );

        assert!(
            validate_final_handler_return(
                &accepted,
                "tool",
                "FinalCallToolResult",
                None,
                "Vec<Content>",
            )
            .is_ok()
        );
        let error = validate_final_handler_return(
            &rejected,
            "tool",
            "FinalCallToolResult",
            None,
            "Vec<Content>",
        )
        .expect_err("changing only result payload type must fail closed");

        assert!(error.to_string().contains("FinalCallToolResult"));
        assert!(error.to_string().contains("legacy handler"));
    }

    #[test]
    fn final_result_wrapper_forms_select_the_direct_modern_hooks() {
        let tool_result: syn::ReturnType = syn::parse_quote!(
            -> Result<
                fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalCallToolResult>,
                std::io::Error,
            >
        );
        let tool_mcp_result: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_core::McpResult<
                fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalCallToolResult>,
            >
        );
        assert!(
            generate_final_tool_result_conversion(&tool_result)
                .expect("Result final tool return selects the direct hook")
                .to_string()
                .contains("map_err")
        );
        assert_eq!(
            generate_final_tool_result_conversion(&tool_mcp_result)
                .expect("McpResult final tool return selects the direct hook")
                .to_string(),
            "result"
        );

        let resource_result: syn::ReturnType = syn::parse_quote!(
            -> Result<
                fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalReadResourceResult>,
                std::io::Error,
            >
        );
        let resource_mcp_result: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_core::McpResult<
                fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalReadResourceResult>,
            >
        );
        assert!(
            generate_final_resource_result_conversion(&resource_result)
                .expect("Result final resource return selects the direct hook")
                .to_string()
                .contains("map_err")
        );
        assert_eq!(
            generate_final_resource_result_conversion(&resource_mcp_result)
                .expect("McpResult final resource return selects the direct hook")
                .to_string(),
            "result"
        );

        let prompt_result: syn::ReturnType = syn::parse_quote!(
            -> Result<
                fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalGetPromptResult>,
                std::io::Error,
            >
        );
        let prompt_mcp_result: syn::ReturnType = syn::parse_quote!(
            -> fastmcp_core::McpResult<
                fastmcp_protocol::CompleteResult<fastmcp_protocol::FinalGetPromptResult>,
            >
        );
        assert!(
            generate_final_prompt_result_conversion(&prompt_result)
                .expect("Result final prompt return selects the direct hook")
                .to_string()
                .contains("map_err")
        );
        assert_eq!(
            generate_final_prompt_result_conversion(&prompt_mcp_result)
                .expect("McpResult final prompt return selects the direct hook")
                .to_string(),
            "result"
        );
    }

    #[test]
    fn final_tool_projection_matches_open_content_without_erasing_wire_fields() {
        let tokens = generate_final_tool_payload_projection(quote! { result.payload }).to_string();

        assert!(tokens.matches("..").count() >= 6, "{tokens}");
        assert!(tokens.contains("has_only_wire_fields"), "{tokens}");
        assert!(
            tokens.contains("serde_json :: to_value (& content)"),
            "{tokens}"
        );
        assert!(tokens.contains("exact legacy projection"), "{tokens}");
    }

    #[test]
    fn macro_source_contains_no_private_runtime_bridge() {
        let forbidden = ["runtime", "::", "block_on"].concat();
        assert!(!include_str!("lib.rs").contains(&forbidden));
    }

    #[test]
    fn renamed_facade_dependency_becomes_an_absolute_rust_path() {
        let path = found_crate_path(FoundCrate::Name("my_fastmcp".to_string()), "fastmcp-rust");
        assert_eq!(path.to_string(), ":: my_fastmcp");
    }
}

/// Only macro-owned primitive/container schemas can become nullable by widening
/// `type`: their remaining constraints apply solely to non-null instances.
/// Custom schemas can contain `enum`, `const`, or combinators that still reject
/// null even when `type` admits it, or when `type` is absent altogether.
fn uses_compact_nullable_schema(ty: &Type, generic_params: &[Ident]) -> bool {
    let Type::Path(type_path) = ty else {
        return false;
    };
    if !is_builtin_schema_path(type_path) {
        return false;
    }
    if let Type::Path(type_path) = ty
        && is_schema_generic_param(type_path, generic_params)
    {
        return false;
    }
    let Some(segment) = type_last_segment(ty) else {
        return false;
    };
    match segment.ident.to_string().as_str() {
        "String" | "str" | "char" | "i8" | "i16" | "i32" | "i64" | "i128" | "isize" | "u8"
        | "u16" | "u32" | "u64" | "u128" | "usize" | "f32" | "f64" | "bool" | "Vec" | "HashSet"
        | "BTreeSet" | "HashMap" | "BTreeMap" | "Value" => true,
        "Option" => option_inner_type(ty)
            .is_some_and(|inner| uses_compact_nullable_schema(inner, generic_params)),
        _ => false,
    }
}

/// Reports whether a path names one of the deriving item's own type parameters.
///
/// A parameter is always written bare: one segment, no qualified self, no
/// leading `::`, no arguments. `std::string::String`, `::T` and `T<U>` name
/// types even when a parameter shares the final identifier.
fn is_schema_generic_param(type_path: &syn::TypePath, generic_params: &[Ident]) -> bool {
    type_path.qself.is_none()
        && type_path.path.leading_colon.is_none()
        && type_path.path.segments.len() == 1
        && type_path.path.segments[0].arguments.is_none()
        && generic_params.contains(&type_path.path.segments[0].ident)
}

/// Resolves actual missing-field behavior without probing a JSON schema.
///
/// Known Option syntax remains independent of the payload's provider: an
/// inherent-only custom payload need not implement JsonSchemaType. Generic
/// parameters and aliases use bounded trait dispatch, with a conservative
/// fallback for handwritten providers that expose only json_schema().
fn type_accepts_missing(ty: &Type, generic_params: &[Ident]) -> TokenStream2 {
    match ty {
        Type::Paren(paren) => return type_accepts_missing(&paren.elem, generic_params),
        Type::Group(group) => return type_accepts_missing(&group.elem, generic_params),
        Type::Reference(reference) => return type_accepts_missing(&reference.elem, generic_params),
        // Autoref dispatch also covers generic parameters: explicit field
        // schema overrides may intentionally omit a JsonSchemaType bound.
        // Those providers must remain usable and conservatively required.
        Type::Path(type_path) if is_schema_generic_param(type_path, generic_params) => {}
        Type::Path(_) => {
            if option_inner_type(ty).is_some() {
                return quote! { true };
            }
            // Resolve wrappers by their actual implementation. A custom type
            // named Box/Rc/Arc need not share std's missing-field behavior,
            // and Cow must account for its owned deserialization form.
        }
        _ => return quote! { false },
    }
    quote! {{
        use fastmcp_protocol::schema::DispatchSchema as _;
        (&fastmcp_protocol::schema::SchemaTypeDispatch::<#ty>::new())
            .accepts_missing(__fastmcp_schema_context)
    }}
}

/// Resolves a custom or aliased type without guessing from its last identifier.
fn custom_type_to_json_schema(ty: &Type) -> TokenStream2 {
    quote! {{
        use fastmcp_protocol::schema::DispatchSchema as _;
        #[allow(unused_imports)]
        use fastmcp_protocol::schema::SchemaTypeFallback as _;
        (&fastmcp_protocol::schema::SchemaTypeDispatch::<#ty>::new()).schema(
            __fastmcp_schema_context,
            || <#ty>::json_schema(),
        )
    }}
}

/// Generates a JSON schema type for a Rust type.
///
/// The result may be a block expression. `json!` reads a brace-delimited
/// value as an object literal, so a splice into a `json!` value position must
/// be parenthesized.
///
/// `generic_params` carries the type parameters of the item being derived, so
/// an occurrence of one can be told apart from a nameable type. Callers outside
/// `#[derive(JsonSchema)]` pass an empty slice: a handler signature and a
/// transparent payload name concrete types only.
fn type_to_json_schema(ty: &Type, generic_params: &[Ident]) -> TokenStream2 {
    match ty {
        Type::Tuple(tuple) if tuple.elems.is_empty() => {
            return quote! { serde_json::json!({ "type": "null" }) };
        }
        Type::Tuple(tuple) => {
            let items: Vec<_> = tuple
                .elems
                .iter()
                .map(|elem| type_to_json_schema(elem, generic_params))
                .collect();
            let length = items.len();
            return quote! {
                serde_json::json!({
                    "type": "array",
                    "prefixItems": [#((#items)),*],
                    "minItems": #length,
                    "maxItems": #length,
                })
            };
        }
        Type::Array(array) => {
            let items = type_to_json_schema(&array.elem, generic_params);
            let length = &array.len;
            return quote! {
                // Keep the usize const-expression context without a generated
                // local that could resolve to a caller's same-named constant.
                // Unit arrays carry no element payload, even for large lengths.
                serde_json::json!({
                    "type": "array",
                    "items": (#items),
                    "minItems": ([(); #length].len()),
                    "maxItems": ([(); #length].len()),
                })
            };
        }
        Type::Slice(slice) => {
            let items = type_to_json_schema(&slice.elem, generic_params);
            return quote! {
                serde_json::json!({ "type": "array", "items": (#items) })
            };
        }
        Type::Paren(paren) => return type_to_json_schema(&paren.elem, generic_params),
        Type::Group(group) => return type_to_json_schema(&group.elem, generic_params),
        Type::Reference(reference) => {
            return type_to_json_schema(&reference.elem, generic_params);
        }
        _ => {}
    }
    let Type::Path(type_path) = ty else {
        return quote! { serde_json::json!({}) };
    };

    // A type parameter is not a nameable type, so the custom-type fallback
    // closure below cannot be emitted for one: `json_schema()` is an inherent
    // method of the deriving item's own `impl` block, and no bound can supply
    // an inherent method. The parameter does carry `JsonSchemaType` -- the use
    // site must declare it, because `subschema_for` requires it -- so the
    // context hook is both the only form that compiles and the one autoref
    // dispatch would have selected. Checked ahead of the built-in names
    // because a parameter named `String` or `Value` is neither of those types.
    if is_schema_generic_param(type_path, generic_params) {
        return quote! {
            __fastmcp_schema_context.subschema_for::<#ty>()
        };
    }

    if !is_builtin_schema_path(type_path) {
        return custom_type_to_json_schema(ty);
    }

    let segment = type_path.path.segments.last().unwrap();
    let type_name = segment.ident.to_string();

    match type_name.as_str() {
        "String" | "str" => quote! {
            serde_json::json!({ "type": "string" })
        },
        "char" => quote! {
            serde_json::json!({ "type": "string", "minLength": 1, "maxLength": 1 })
        },
        // Share the JavaScript-safe native integer policy with generic
        // payloads. Calling the body directly preserves concrete schema shapes
        // without adding registry entries or references for primitive fields.
        "i8" | "i16" | "i32" | "i64" | "i128" | "isize" | "u8" | "u16" | "u32" | "u64" | "u128"
        | "usize" => quote! {
            <#ty as fastmcp_protocol::schema::JsonSchemaType>::schema_body(
                __fastmcp_schema_context
            )
        },
        "f32" | "f64" => quote! {
            serde_json::json!({ "type": "number" })
        },
        "bool" => quote! {
            serde_json::json!({ "type": "boolean" })
        },
        "Box" | "Rc" | "Arc" | "Cow" => {
            if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                if let Some(inner_ty) = args.args.iter().find_map(|argument| match argument {
                    syn::GenericArgument::Type(ty) => Some(ty),
                    _ => None,
                }) {
                    return type_to_json_schema(inner_ty, generic_params);
                }
            }
            quote! {
                compile_error!("JSON Schema requires a payload type for this transparent wrapper")
            }
        }
        "Option" => {
            // Preserve compact built-in schemas used by parameter headers.
            // For custom types preserve every original constraint inside an
            // inclusive union. `oneOf` would reject null when T already admits
            // it. Keep any resource `$id` with the original schema so scoped
            // references retain their base; unscoped reference rebasing is a
            // separate reusable-schema concern.
            if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                if let Some(syn::GenericArgument::Type(inner_ty)) = args.args.first() {
                    let inner_schema = type_to_json_schema(inner_ty, generic_params);
                    if !uses_compact_nullable_schema(inner_ty, generic_params) {
                        return quote! {{
                            let mut inner_schema = #inner_schema;
                            // A dialect belongs to its schema resource. A
                            // custom root without an id keeps its declaration
                            // on the new root; an identified resource retains
                            // both its id and dialect inside the original arm.
                            let dialect = inner_schema.as_object_mut()
                                .filter(|schema| !schema.contains_key("$id"))
                                .and_then(|schema| schema.remove("$schema"));
                            let mut schema = serde_json::json!({
                                "anyOf": [inner_schema, { "type": "null" }]
                            });
                            if let Some(dialect) = dialect {
                                schema["$schema"] = dialect;
                            }
                            schema
                        }};
                    }
                    return quote! {{
                        let mut schema = #inner_schema;
                        if let Some(obj) = schema.as_object_mut() {
                            let widened = match obj.get("type") {
                                Some(serde_json::Value::String(existing)) => {
                                    if existing == "null" {
                                        None
                                    } else {
                                        Some(serde_json::json!([existing.clone(), "null"]))
                                    }
                                }
                                Some(serde_json::Value::Array(types)) => {
                                    if types.iter().any(|t| t == "null") {
                                        None
                                    } else {
                                        let mut types = types.clone();
                                        types.push(serde_json::json!("null"));
                                        Some(serde_json::Value::Array(types))
                                    }
                                }
                                _ => None,
                            };
                            if let Some(widened) = widened {
                                obj.insert("type".to_string(), widened);
                            }
                        }
                        schema
                    }};
                }
            }
            quote! { serde_json::json!({}) }
        }
        "Vec" => {
            // For Vec<T>, create array schema
            if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                if let Some(syn::GenericArgument::Type(inner_ty)) = args.args.first() {
                    let inner_schema = type_to_json_schema(inner_ty, generic_params);
                    return quote! {
                        serde_json::json!({
                            "type": "array",
                            "items": (#inner_schema)
                        })
                    };
                }
            }
            quote! { serde_json::json!({ "type": "array" }) }
        }
        "HashSet" | "BTreeSet" => {
            // For Set<T>, create array schema with uniqueItems
            if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                if let Some(syn::GenericArgument::Type(inner_ty)) = args.args.first() {
                    let inner_schema = type_to_json_schema(inner_ty, generic_params);
                    return quote! {
                        serde_json::json!({
                            "type": "array",
                            "items": (#inner_schema),
                            "uniqueItems": true
                        })
                    };
                }
            }
            quote! { serde_json::json!({ "type": "array", "uniqueItems": true }) }
        }
        "HashMap" | "BTreeMap" => {
            // For Map<K, V>, create object schema with additionalProperties
            if let syn::PathArguments::AngleBracketed(args) = &segment.arguments {
                // Check if key is String-like (implied for JSON object keys)
                // We mainly care about the value type (second arg)
                if args.args.len() >= 2 {
                    if let Some(syn::GenericArgument::Type(value_ty)) = args.args.iter().nth(1) {
                        let value_schema = type_to_json_schema(value_ty, generic_params);
                        return quote! {
                            serde_json::json!({
                                "type": "object",
                                "additionalProperties": (#value_schema)
                            })
                        };
                    }
                }
            }
            quote! { serde_json::json!({ "type": "object" }) }
        }
        "serde_json::Value" | "Value" => {
            // Any JSON value
            quote! { serde_json::json!({}) }
        }
        _ => {
            // Derived types share this document's explicit context, so a
            // repeated or recursive occurrence can use one local definition.
            // Autoref dispatch retains manually authored inherent providers:
            // those types need not implement the generated context hook.
            custom_type_to_json_schema(ty)
        }
    }
}

/// Emits the final complete-or-input-required resource hooks for a resumable
/// macro handler. The normal hook supplies `None`; the retry hook supplies
/// only router-admitted completed inputs.
fn generate_resource_mrtr_outcome_methods(
    is_async: bool,
    fn_name: &Ident,
    call_args: &TokenStream2,
    param_extractions: &[TokenStream2],
    resume_name: &Ident,
    resume_type: &Type,
    conversion: &TokenStream2,
) -> TokenStream2 {
    let initial_invocation = if is_async {
        quote! {
            let result: fastmcp_core::McpResult<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalReadResourceResult>> = async move {
                #(#param_extractions)*
                let #resume_name: #resume_type = None;
                let result = super::#fn_name(#call_args).await;
                #conversion
            }.await;
        }
    } else {
        quote! {
            let result: fastmcp_core::McpResult<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalReadResourceResult>> = (|| {
                #(#param_extractions)*
                let #resume_name: #resume_type = None;
                let result = super::#fn_name(#call_args);
                #conversion
            })();
        }
    };
    let resumed_invocation = if is_async {
        quote! {
            let result: fastmcp_core::McpResult<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalReadResourceResult>> = async move {
                #(#param_extractions)*
                let #resume_name: #resume_type = resume_inputs;
                let result = super::#fn_name(#call_args).await;
                #conversion
            }.await;
        }
    } else {
        quote! {
            let result: fastmcp_core::McpResult<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalReadResourceResult>> = (|| {
                #(#param_extractions)*
                let #resume_name: #resume_type = resume_inputs;
                let result = super::#fn_name(#call_args);
                #conversion
            })();
        }
    };
    let outcome = quote! {
        match result {
            Ok(value) => fastmcp_core::Outcome::Ok(value),
            Err(error) => fastmcp_core::Outcome::Err(error),
        }
    };
    let explicit_cache_hints = explicit_final_resource_cache_hint_methods();

    quote! {
        #explicit_cache_hints

        fn read_final_outcome_async_with_uri_in_request<'a>(
            &'a self,
            ctx: &'a fastmcp_core::McpContext,
            _request_cx: &'a fastmcp_core::Cx,
            _uri: &'a str,
            uri_params: &'a std::collections::HashMap<String, String>,
        ) -> fastmcp_server::BoxFuture<'a, fastmcp_core::McpOutcome<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalReadResourceResult>>> {
            Box::pin(async move {
                let _ = ctx;
                let _ = uri_params;
                #initial_invocation
                #outcome
            })
        }

        fn read_final_outcome_async_with_uri_resuming_in_request<'a>(
            &'a self,
            ctx: &'a fastmcp_core::McpContext,
            _request_cx: &'a fastmcp_core::Cx,
            _uri: &'a str,
            uri_params: &'a std::collections::HashMap<String, String>,
            resume_inputs: Option<&'a fastmcp_server::bidirectional::MrtrCompletedInputs>,
        ) -> fastmcp_server::BoxFuture<'a, fastmcp_core::McpOutcome<fastmcp_server::FinalMethodOutcome<fastmcp_protocol::FinalReadResourceResult>>> {
            Box::pin(async move {
                let _ = ctx;
                let _ = uri_params;
                #resumed_invocation
                #outcome
            })
        }
    }
}

// ============================================================================
// Tool Macro
// ============================================================================

/// Parsed attributes for #[tool].
#[derive(Debug)]
struct ToolAttrs {
    name: Option<String>,
    description: Option<String>,
    timeout: Option<String>,
    /// Opts a canonical final tool-outcome handler into final Tasks creation.
    tasks: bool,
    /// Typed final MCP Apps UI metadata attached to this tool.
    #[cfg(feature = "apps")]
    apps_ui: Option<ToolAppsUi>,
    tags: Vec<String>,
    defaults: HashMap<String, Lit>,
    /// Complete input schema expression; typed argument decoding is unchanged.
    input_schema: Option<syn::Expr>,
    /// Output schema as a JSON literal or type name
    output_schema: Option<syn::Expr>,
    /// Maps both framework-authored tool error kinds into the output schema.
    error_mapper: Option<syn::ExprPath>,
    /// Tool version string (e.g., "1.0.0").
    version: Option<String>,
    /// Optional icon source URL or data URI.
    icon: Option<String>,
    /// Annotation flags: `read_only`, `idempotent`, `destructive`, `open_world_hint`.
    /// Each is a boolean hint: bare (`read_only`) means `true`, or set explicitly
    /// (`open_world_hint = false`).
    annotations_read_only: Option<bool>,
    annotations_idempotent: Option<bool>,
    annotations_destructive: Option<bool>,
    annotations_open_world_hint: Option<bool>,
}

/// The validated `ui(...)` declaration accepted by `#[tool]`.
#[cfg(feature = "apps")]
#[derive(Debug)]
struct ToolAppsUi {
    resource_uri: String,
    visibility: Option<Vec<ToolAppsToolVisibility>>,
}

/// One explicit MCP Apps tool audience accepted by the macro surface.
#[cfg(feature = "apps")]
#[derive(Debug)]
enum ToolAppsToolVisibility {
    Model,
    App,
}

#[cfg(not(feature = "apps"))]
const TOOL_APPS_UI_FEATURE_DIAGNOSTIC: &str = "#[tool(ui(...))] requires Apps support; enable fastmcp-rust's `apps` feature, or for direct subcrate use enable both fastmcp-derive's and fastmcp-protocol's `apps` features";

/// Parses and validates one Apps UI declaration only when the macro host has
/// the matching Apps-enabled protocol dependency.
#[cfg(feature = "apps")]
fn parse_tool_apps_ui_metadata(
    input: ParseStream<'_>,
    ui_span: Span,
    apps_ui: &mut Option<ToolAppsUi>,
) -> syn::Result<()> {
    if apps_ui.is_some() {
        return Err(syn::Error::new(
            ui_span,
            "duplicate ui metadata declaration",
        ));
    }

    let content;
    syn::parenthesized!(content in input);
    let mut resource_uri = None;
    let mut visibility = None;
    while !content.is_empty() {
        let field: Ident = content.parse()?;
        match field.to_string().as_str() {
            "resource_uri" => {
                if resource_uri.is_some() {
                    return Err(syn::Error::new(field.span(), "duplicate ui resource_uri"));
                }
                content.parse::<Token![=]>()?;
                let uri: LitStr = content.parse()?;
                resource_uri = Some(uri);
            }
            "visibility" => {
                if visibility.is_some() {
                    return Err(syn::Error::new(field.span(), "duplicate ui visibility"));
                }
                content.parse::<Token![=]>()?;
                let values: syn::ExprArray = content.parse()?;
                let mut audiences = Vec::new();
                for value in values.elems {
                    let syn::Expr::Lit(syn::ExprLit {
                        lit: Lit::Str(value),
                        ..
                    }) = value
                    else {
                        return Err(syn::Error::new_spanned(
                            value,
                            "ui visibility entries must be string literals",
                        ));
                    };
                    let audience = match value.value().as_str() {
                        "model" => ToolAppsToolVisibility::Model,
                        "app" => ToolAppsToolVisibility::App,
                        _ => {
                            return Err(syn::Error::new(
                                value.span(),
                                "ui visibility entries must be `model` or `app`",
                            ));
                        }
                    };
                    audiences.push(audience);
                }
                visibility = Some(audiences);
            }
            _ => {
                return Err(syn::Error::new(
                    field.span(),
                    "ui metadata expects resource_uri and optional visibility",
                ));
            }
        }
        if !content.is_empty() {
            content.parse::<Token![,]>()?;
        }
    }

    let resource_uri = resource_uri
        .ok_or_else(|| syn::Error::new(ui_span, "ui metadata requires resource_uri"))?;
    let parsed_uri = fastmcp_protocol::common_types::AbsoluteUri::parse(&resource_uri.value())
        .map_err(|error| {
            syn::Error::new(
                resource_uri.span(),
                format!("ui resource_uri must be an absolute URI: {error}"),
            )
        })?;
    let typed_visibility = visibility.as_ref().map(|values| {
        values
            .iter()
            .map(|value| match value {
                ToolAppsToolVisibility::Model => fastmcp_protocol::McpAppsToolVisibility::Model,
                ToolAppsToolVisibility::App => fastmcp_protocol::McpAppsToolVisibility::App,
            })
            .collect()
    });
    fastmcp_protocol::McpAppsToolMetadata::try_new(Some(parsed_uri), typed_visibility).map_err(
        |error| {
            syn::Error::new(
                resource_uri.span(),
                format!("invalid MCP Apps tool UI metadata: {error}"),
            )
        },
    )?;
    *apps_ui = Some(ToolAppsUi {
        resource_uri: resource_uri.value(),
        visibility,
    });
    Ok(())
}

impl Parse for ToolAttrs {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let mut name = None;
        let mut description = None;
        let mut timeout = None;
        let mut tasks = false;
        #[cfg(feature = "apps")]
        let mut apps_ui = None;
        let mut tags = Vec::new();
        let mut defaults: HashMap<String, Lit> = HashMap::new();
        let mut input_schema = None;
        let mut output_schema = None;
        let mut error_mapper = None;
        let mut version = None;
        let mut icon = None;
        let mut annotations_read_only = None;
        let mut annotations_idempotent = None;
        let mut annotations_destructive = None;
        let mut annotations_open_world_hint = None;

        while !input.is_empty() {
            let ident: Ident = input.parse()?;

            match ident.to_string().as_str() {
                "name" => {
                    input.parse::<Token![=]>()?;
                    let lit: LitStr = input.parse()?;
                    name = Some(lit.value());
                }
                "description" => {
                    input.parse::<Token![=]>()?;
                    let lit: LitStr = input.parse()?;
                    description = Some(lit.value());
                }
                "timeout" => {
                    input.parse::<Token![=]>()?;
                    let lit: LitStr = input.parse()?;
                    timeout = Some(lit.value());
                }
                "tasks" => {
                    if !cfg!(feature = "tasks") {
                        return Err(syn::Error::new(
                            ident.span(),
                            "#[tool(tasks)] requires the fastmcp-derive `tasks` feature; enable fastmcp-rust's `tasks` feature or fastmcp-derive's `tasks` feature",
                        ));
                    }
                    if input.peek(Token![=]) {
                        return Err(syn::Error::new(
                            ident.span(),
                            "tasks is a bare opt-in; write #[tool(tasks)]",
                        ));
                    }
                    if tasks {
                        return Err(syn::Error::new(ident.span(), "duplicate tasks opt-in"));
                    }
                    tasks = true;
                }
                "icon" => {
                    input.parse::<Token![=]>()?;
                    icon = Some(parse_icon_src(input)?);
                }
                "ui" => {
                    #[cfg(feature = "apps")]
                    parse_tool_apps_ui_metadata(input, ident.span(), &mut apps_ui)?;
                    #[cfg(not(feature = "apps"))]
                    return Err(syn::Error::new(
                        ident.span(),
                        TOOL_APPS_UI_FEATURE_DIAGNOSTIC,
                    ));
                }
                "version" => {
                    input.parse::<Token![=]>()?;
                    let lit: LitStr = input.parse()?;
                    version = Some(lit.value());
                }
                "tags" => {
                    input.parse::<Token![=]>()?;
                    let expr_array: syn::ExprArray = input.parse()?;
                    for expr in expr_array.elems {
                        match expr {
                            syn::Expr::Lit(syn::ExprLit {
                                lit: Lit::Str(tag), ..
                            }) => tags.push(tag.value()),
                            other => {
                                return Err(syn::Error::new_spanned(
                                    other,
                                    "tags entries must be string literals",
                                ));
                            }
                        }
                    }
                }
                "defaults" => {
                    let content;
                    syn::parenthesized!(content in input);
                    while !content.is_empty() {
                        let key = content.call(Ident::parse_any)?;
                        let key_name = unraw_schema_name(&key);
                        if defaults.contains_key(&key_name) {
                            return Err(syn::Error::new(
                                key.span(),
                                format!("duplicate default for parameter `{key_name}`"),
                            ));
                        }
                        content.parse::<Token![=]>()?;
                        let lit: Lit = content.parse()?;
                        defaults.insert(key_name, lit);
                        if !content.is_empty() {
                            content.parse::<Token![,]>()?;
                        }
                    }
                }
                "input_schema" => {
                    if input_schema.is_some() {
                        return Err(syn::Error::new(ident.span(), "duplicate input_schema"));
                    }
                    input.parse::<Token![=]>()?;
                    let expr: syn::Expr = input.parse()?;
                    validate_input_schema_expr(&expr)?;
                    input_schema = Some(expr);
                }
                "output_schema" => {
                    input.parse::<Token![=]>()?;
                    // Accept any expression (json!(...), type name, etc.)
                    let expr: syn::Expr = input.parse()?;
                    output_schema = Some(expr);
                }
                "error_mapper" => {
                    if error_mapper.is_some() {
                        return Err(syn::Error::new(ident.span(), "duplicate error_mapper"));
                    }
                    input.parse::<Token![=]>()?;
                    error_mapper = Some(input.parse::<syn::ExprPath>()?);
                }
                "annotations" => {
                    let content;
                    syn::parenthesized!(content in input);
                    while !content.is_empty() {
                        let ann_ident: Ident = content.parse()?;
                        match ann_ident.to_string().as_str() {
                            "read_only" => {
                                annotations_read_only = Some(parse_annotation_bool(&content)?);
                            }
                            "idempotent" => {
                                annotations_idempotent = Some(parse_annotation_bool(&content)?);
                            }
                            "destructive" => {
                                annotations_destructive = Some(parse_annotation_bool(&content)?);
                            }
                            "open_world_hint" => {
                                annotations_open_world_hint =
                                    Some(parse_annotation_bool(&content)?);
                            }
                            other => {
                                return Err(syn::Error::new(
                                    ann_ident.span(),
                                    format!(
                                        "unknown annotation: {other}; expected read_only, idempotent, destructive, or open_world_hint"
                                    ),
                                ));
                            }
                        }
                        if !content.is_empty() {
                            content.parse::<Token![,]>()?;
                        }
                    }
                }
                _ => {
                    return Err(syn::Error::new(ident.span(), "unknown attribute"));
                }
            }

            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }

        if let Some(mapper) = error_mapper.as_ref()
            && output_schema.is_none()
        {
            return Err(syn::Error::new_spanned(
                mapper,
                "error_mapper requires output_schema",
            ));
        }

        Ok(Self {
            name,
            description,
            timeout,
            tasks,
            #[cfg(feature = "apps")]
            apps_ui,
            tags,
            defaults,
            input_schema,
            output_schema,
            error_mapper,
            version,
            icon,
            annotations_read_only,
            annotations_idempotent,
            annotations_destructive,
            annotations_open_world_hint,
        })
    }
}

/// Parses and admits one icon source URI for `#[tool]`, `#[resource]`, and
/// `#[prompt]`. The source must be a valid final `RawIcon` URI so the
/// generated handler can advertise both the legacy singular icon and the
/// modern icon set.
fn parse_icon_src(input: ParseStream<'_>) -> syn::Result<String> {
    let lit: LitStr = input.parse()?;
    let src = lit.value();
    fastmcp_protocol::common_types::RawIcon::try_new(&src)
        .map_err(|error| syn::Error::new(lit.span(), format!("invalid icon URI: {error}")))?;
    Ok(src)
}

fn generated_icon_field(icon: Option<&str>) -> TokenStream2 {
    icon.map_or_else(
        || quote! { None },
        |src| quote! { Some(fastmcp_protocol::Icon::new(#src)) },
    )
}

fn generated_icon_hooks(icon: Option<&str>) -> TokenStream2 {
    let Some(src) = icon else {
        return TokenStream2::new();
    };
    quote! {
        fn icon(&self) -> Option<&fastmcp_protocol::Icon> {
            static ICON: std::sync::OnceLock<fastmcp_protocol::Icon> = std::sync::OnceLock::new();
            Some(ICON.get_or_init(|| fastmcp_protocol::Icon::new(#src)))
        }

        fn final_icons(&self) -> Option<&[fastmcp_protocol::common_types::RawIcon]> {
            static ICONS: std::sync::OnceLock<Vec<fastmcp_protocol::common_types::RawIcon>> =
                std::sync::OnceLock::new();
            Some(
                ICONS
                    .get_or_init(|| {
                        vec![fastmcp_protocol::common_types::RawIcon::try_new(#src)
                            .expect("macro-validated icon source")]
                    })
                    .as_slice(),
            )
        }
    }
}

fn generated_resource_icon_hooks(icon: Option<&str>) -> TokenStream2 {
    let Some(src) = icon else {
        return TokenStream2::new();
    };
    let shared = generated_icon_hooks(Some(src));
    quote! {
        #shared

        fn final_template_icons(&self) -> Option<&[fastmcp_protocol::common_types::RawIcon]> {
            self.final_icons()
        }
    }
}

/// Parses a boolean annotation value: bare (`read_only`) yields `true`, an
/// explicit form (`open_world_hint = false`) yields the given literal.
fn parse_annotation_bool(input: ParseStream<'_>) -> syn::Result<bool> {
    if input.peek(Token![=]) {
        input.parse::<Token![=]>()?;
        Ok(input.parse::<syn::LitBool>()?.value)
    } else {
        Ok(true)
    }
}

/// The two supported sources for a tool output schema.
///
/// An inline expression retains the established legacy string/content conversion.
/// Serializable types outside that conversion use JSON text. A bare type path
/// becomes the typed form only when it matches the tool's success return type;
/// this lets legacy schema constants continue to work unchanged.
#[derive(Clone, Copy)]
enum OutputSchemaSource<'a> {
    Inline(&'a syn::Expr),
    Type(&'a syn::Path),
}

fn output_schema_source<'a>(
    schema_expr: &'a syn::Expr,
    output: &syn::ReturnType,
) -> OutputSchemaSource<'a> {
    match schema_expr {
        syn::Expr::Path(path)
            if path.qself.is_none() && typed_output_schema_matches_return(&path.path, output) =>
        {
            OutputSchemaSource::Type(&path.path)
        }
        _ => OutputSchemaSource::Inline(schema_expr),
    }
}

fn output_schema_value(source: OutputSchemaSource<'_>) -> TokenStream2 {
    match source {
        OutputSchemaSource::Inline(schema_expr) => quote! { #schema_expr },
        OutputSchemaSource::Type(schema_type) => quote! { <#schema_type>::json_schema() },
    }
}

/// Returns the success value type from a direct return or `Result`-style
/// return. This lets the typed output-schema form prove that the advertised
/// schema and the handler result name the same type.
fn tool_success_type(output: &syn::ReturnType) -> Option<&Type> {
    let syn::ReturnType::Type(_, output_type) = output else {
        return None;
    };
    let Type::Path(type_path) = output_type.as_ref() else {
        return Some(output_type.as_ref());
    };
    let Some(segment) = type_path.path.segments.last() else {
        return Some(output_type.as_ref());
    };

    if segment.ident != "Result" && segment.ident != "McpResult" {
        return Some(output_type.as_ref());
    }

    let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments else {
        return None;
    };

    arguments.args.first().and_then(|argument| match argument {
        syn::GenericArgument::Type(success_type) => Some(success_type),
        _ => None,
    })
}

fn typed_output_schema_matches_return(schema_type: &syn::Path, output: &syn::ReturnType) -> bool {
    tool_success_type(output).is_some_and(|success_type| {
        quote! { #schema_type }.to_string() == quote! { #success_type }.to_string()
    })
}

/// Rejects the boolean-schema form before emitting a tool definition.
///
/// MCP tool `outputSchema` must be a JSON object. Arbitrary expressions still
/// preserve legacy ergonomics and are checked by the schema admission layer;
/// the macro can prove and reject only literal boolean schemas here.
fn validate_output_schema_expr(schema_expr: &syn::Expr) -> syn::Result<()> {
    let is_boolean_schema = match schema_expr {
        syn::Expr::Lit(syn::ExprLit {
            lit: Lit::Bool(_), ..
        }) => true,
        syn::Expr::Macro(expr_macro)
            if expr_macro
                .mac
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "json") =>
        {
            syn::parse2::<syn::LitBool>(expr_macro.mac.tokens.clone()).is_ok()
        }
        _ => false,
    };

    if is_boolean_schema {
        return Err(syn::Error::new_spanned(
            schema_expr,
            "output_schema must be a JSON object; boolean schemas are not supported",
        ));
    }

    Ok(())
}

/// Rejects input roots whose literal form cannot be a JSON object. Expressions
/// that compute a schema are admitted by the router, including its separate
/// requirement that an input schema declare `type: "object"`.
fn validate_input_schema_expr(schema_expr: &syn::Expr) -> syn::Result<()> {
    fn non_object_literal(expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::Lit(_) | syn::Expr::Array(_) => true,
            syn::Expr::Paren(paren) => non_object_literal(&paren.expr),
            syn::Expr::Group(group) => non_object_literal(&group.expr),
            syn::Expr::Unary(unary) => non_object_literal(&unary.expr),
            _ => false,
        }
    }

    let mut root = schema_expr;
    loop {
        match root {
            syn::Expr::Paren(paren) => root = &paren.expr,
            syn::Expr::Group(group) => root = &group.expr,
            _ => break,
        }
    }
    let invalid = if let syn::Expr::Macro(expr_macro) = root
        && expr_macro
            .mac
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "json")
    {
        syn::parse2::<syn::Expr>(expr_macro.mac.tokens.clone()).is_ok_and(|expr| {
            non_object_literal(&expr)
                || matches!(&expr, syn::Expr::Path(path) if path.path.is_ident("null"))
        })
    } else {
        non_object_literal(root)
    };
    if invalid {
        return Err(syn::Error::new_spanned(
            schema_expr,
            "input_schema must be a JSON object; use a schema with type \"object\"",
        ));
    }
    Ok(())
}

type ToolSchemaParameter<'a> = (&'a Ident, &'a Type, Option<String>, Option<Lit>);

fn generate_tool_input_schema_override(
    fn_name: &Ident,
    schema_expr: &syn::Expr,
    serde_json: &TokenStream2,
) -> (TokenStream2, TokenStream2) {
    // Relative paths belong to the declaration site, not the generated child
    // module. Keep the exact value for admission by the existing router.
    let helper = format_ident!("__fastmcp_tool_input_schema_{}", unraw_schema_name(fn_name));
    (
        quote! {
            #[doc(hidden)]
            fn #helper() -> #serde_json::Value {
                #schema_expr
            }
        },
        quote! { super::#helper() },
    )
}

/// Builds the definition's input schema. An explicit document bypasses Rust
/// type inference entirely and retains its own root references and annotations.
/// The existing router admission validates that document before publication.
fn generate_tool_input_schema(
    fn_name: &Ident,
    override_expr: Option<&syn::Expr>,
    params: &[ToolSchemaParameter<'_>],
    required_params: &[String],
    serde_json: &TokenStream2,
) -> (TokenStream2, TokenStream2) {
    if let Some(schema_expr) = override_expr {
        return generate_tool_input_schema_override(fn_name, schema_expr, serde_json);
    }

    let property_entries: Vec<TokenStream2> = params
        .iter()
        .map(|(name, ty, doc, default_expr)| {
            let name_str = unraw_schema_name(name);
            // Handler parameters name concrete types rather than generic
            // parameters belonging to a deriving item.
            let schema = type_to_json_schema(ty, &[]);
            let default_insert = default_expr.as_ref().map_or_else(
                || quote! {},
                |lit| {
                    quote! {
                        obj.insert("default".to_string(), serde_json::json!(#lit));
                    }
                },
            );
            match (doc.as_ref(), default_expr.as_ref()) {
                (None, None) => quote! {
                    (#name_str.to_string(), #schema)
                },
                (Some(desc), _) => quote! {
                    (#name_str.to_string(), {
                        let mut s = #schema;
                        if let Some(obj) = s.as_object_mut() {
                            obj.insert("description".to_string(), serde_json::json!(#desc));
                            #default_insert
                        }
                        s
                    })
                },
                (None, Some(_)) => quote! {
                    (#name_str.to_string(), {
                        let mut s = #schema;
                        if let Some(obj) = s.as_object_mut() {
                            #default_insert
                        }
                        s
                    })
                },
            }
        })
        .collect();
    (
        TokenStream2::new(),
        quote! {
            {
                let mut schema_context = fastmcp_protocol::schema::SchemaGenerator::new();
                let properties: std::collections::BTreeMap<String, serde_json::Value> = {
                    let __fastmcp_schema_context = &mut schema_context;
                    vec![#(#property_entries),*].into_iter().collect()
                };
                let required: Vec<String> = vec![#(#required_params.to_string()),*];
                schema_context.finish(serde_json::json!({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "type": "object",
                    "properties": properties,
                    "required": required,
                })).expect("FastMCP tool input schema exceeds generation limits")
            }
        },
    )
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod mrtr_resume_expansion_tests {
    use super::{
        contains_mrtr_completed_inputs, generate_final_mrtr_declaration,
        generate_prompt_mrtr_outcome_methods, generate_resource_mrtr_outcome_methods,
        generate_tool_mrtr_resume_method, invalid_mrtr_resume_parameter_error,
        is_mrtr_completed_inputs_option_ref,
    };
    use quote::{format_ident, quote};

    #[test]
    fn resumable_mrtr_macros_deliver_completed_inputs_to_all_handler_kinds() {
        let resume = format_ident!("completed_inputs");
        let resume_type: syn::Type = syn::parse_quote!(Option<&MrtrCompletedInputs>);
        let handler = format_ident!("resumable");
        let extraction = quote! { let argument = "admitted"; };

        let tool = generate_tool_mrtr_resume_method(
            true,
            true,
            &handler,
            &[&resume],
            std::slice::from_ref(&extraction),
            &resume,
            &resume_type,
            &quote! { Ok(result) },
        )
        .to_string();
        assert!(
            tool.contains("call_final_outcome_async_resuming_in_request"),
            "{tool}"
        );
        assert!(
            tool.contains("completed_inputs : Option < & MrtrCompletedInputs > = resume_inputs"),
            "{tool}"
        );
        assert!(!tool.contains("fn declares_final_mrtr"), "{tool}");

        let call_args = quote! { ctx, completed_inputs };
        let resource = generate_resource_mrtr_outcome_methods(
            false,
            &handler,
            &call_args,
            std::slice::from_ref(&extraction),
            &resume,
            &resume_type,
            &quote! { Ok(result) },
        )
        .to_string();
        assert!(
            resource.contains("read_final_outcome_async_with_uri_resuming_in_request"),
            "{resource}"
        );
        assert!(resource.contains("= resume_inputs"), "{resource}");
        assert!(
            resource.contains("completed_inputs : Option < & MrtrCompletedInputs > = None"),
            "{resource}"
        );
        assert!(!resource.contains("fn declares_final_mrtr"), "{resource}");
        assert!(
            resource.contains("FinalResourceReadCacheHintProvenance :: Explicit"),
            "{resource}"
        );

        let prompt = generate_prompt_mrtr_outcome_methods(
            true,
            true,
            &handler,
            std::slice::from_ref(&resume),
            &[extraction],
            &resume,
            &resume_type,
            &quote! { Ok(result) },
        )
        .to_string();
        assert!(
            prompt.contains("get_final_outcome_async_resuming_in_request"),
            "{prompt}"
        );
        assert!(prompt.contains("= resume_inputs"), "{prompt}");
        assert!(
            prompt.contains("completed_inputs : Option < & MrtrCompletedInputs > = None"),
            "{prompt}"
        );
        assert!(!prompt.contains("fn declares_final_mrtr"), "{prompt}");

        let declaration = generate_final_mrtr_declaration(true).to_string();
        assert!(
            declaration.contains("fn declares_final_mrtr (& self) -> bool { true }"),
            "{declaration}"
        );
        assert!(generate_final_mrtr_declaration(false).is_empty());
    }

    #[test]
    fn resumable_mrtr_rejects_the_one_variable_non_optional_form() {
        let invalid: syn::Type = syn::parse_quote!(&MrtrCompletedInputs);
        assert!(contains_mrtr_completed_inputs(&invalid));
        assert!(!is_mrtr_completed_inputs_option_ref(&invalid));
        assert_eq!(
            invalid_mrtr_resume_parameter_error(&invalid).to_string(),
            "MRTR resume input must be Option<&MrtrCompletedInputs>",
        );
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod schema_bound_tool_expansion_tests {
    use super::{
        OutputSchemaSource, ToolAttrs, generate_tool_result_conversion, output_schema_source,
        output_schema_value, typed_output_schema_matches_return, validate_output_schema_expr,
    };

    #[test]
    fn schema_bound_tool_error_mapper_requires_output_schema() {
        let attrs = syn::parse_str::<ToolAttrs>(
            "output_schema = Response, error_mapper = responses::map_error",
        )
        .expect("a mapper path with an output schema is valid");
        assert!(attrs.error_mapper.is_some());

        let error = syn::parse_str::<ToolAttrs>("error_mapper = responses::map_error")
            .expect_err("a mapper without a schema cannot be used");
        assert_eq!(error.to_string(), "error_mapper requires output_schema");
    }

    #[test]
    fn schema_bound_tool_error_mapper_rejects_duplicate_declarations() {
        let error = syn::parse_str::<ToolAttrs>(
            "output_schema = Response, error_mapper = first, error_mapper = second",
        )
        .expect_err("duplicate mappers must not silently replace one another");
        assert_eq!(error.to_string(), "duplicate error_mapper");
    }

    #[test]
    fn sch_02_a_unit_positive() {
        let inline_schema: syn::Expr = syn::parse_quote!(serde_json::json!({ "type": "object" }));
        validate_output_schema_expr(&inline_schema).expect("object schemas are accepted");

        let output_type: syn::Expr = syn::parse_quote!(FinalToolResult);
        let return_type: syn::ReturnType = syn::parse_quote!(-> McpResult<FinalToolResult>);
        let OutputSchemaSource::Type(_) = output_schema_source(&output_type, &return_type) else {
            panic!("a bare output type must generate its final schema");
        };
        let schema =
            output_schema_value(output_schema_source(&output_type, &return_type)).to_string();
        assert!(schema.contains("FinalToolResult"), "{schema}");
        assert!(schema.contains("json_schema"), "{schema}");

        let legacy_schema: syn::Expr = syn::parse_quote!(LEGACY_SCHEMA);
        let legacy_return: syn::ReturnType = syn::parse_quote!(-> String);
        assert!(matches!(
            output_schema_source(&legacy_schema, &legacy_return),
            OutputSchemaSource::Inline(_),
        ));

        let OutputSchemaSource::Type(schema_type) =
            output_schema_source(&output_type, &return_type)
        else {
            unreachable!("the schema source was checked above");
        };
        assert!(typed_output_schema_matches_return(
            schema_type,
            &return_type
        ));
        let conversion = generate_tool_result_conversion(&return_type, true).to_string();
        assert!(
            conversion.contains("schema :: encode_tool_output"),
            "{conversion}"
        );
        assert!(conversion.contains("result ?"), "{conversion}");
    }

    #[test]
    fn sch_02_a_unit_planted_negative() {
        let inline_schema: syn::Expr = syn::parse_quote!(serde_json::json!(true));
        let error = validate_output_schema_expr(&inline_schema)
            .expect_err("the paired boolean schema must fail macro expansion");

        assert_eq!(
            error.to_string(),
            "output_schema must be a JSON object; boolean schemas are not supported",
        );
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tool_input_schema_override_tests {
    use super::{ToolAttrs, generate_tool_input_schema, validate_input_schema_expr};
    use quote::quote;

    #[test]
    fn tool_input_schema_parsing_preserves_defaults_and_output_metadata() {
        let attrs = syn::parse_str::<ToolAttrs>(
            r"input_schema = self::arguments_schema(), defaults(limit = 3), output_schema = Response, error_mapper = errors::map",
        )
        .expect("input and output overrides are independent");
        assert!(attrs.input_schema.is_some());
        assert!(attrs.output_schema.is_some());
        assert!(attrs.error_mapper.is_some());
        assert!(attrs.defaults.contains_key("limit"));
        assert!(
            syn::parse_str::<ToolAttrs>("input_schema = first(), input_schema = second()")
                .unwrap_err()
                .to_string()
                .contains("duplicate input_schema")
        );
        for malformed in ["input_schema", "input_schema =", "input_schema()"] {
            assert!(
                syn::parse_str::<ToolAttrs>(malformed).is_err(),
                "{malformed}"
            );
        }
    }

    #[test]
    fn tool_input_schema_literal_non_object_roots_fail_during_expansion() {
        for source in [
            "true",
            "false",
            "serde_json::json!(true)",
            "(serde_json::json!(false))",
            "serde_json::json!(null)",
            "serde_json::json!(3)",
            "serde_json::json!(-3)",
            "serde_json::json!(\"object\")",
            "serde_json::json!([])",
        ] {
            let expr: syn::Expr = syn::parse_str(source).unwrap();
            let error = validate_input_schema_expr(&expr)
                .expect_err("a literal non-object cannot be an MCP input schema");
            assert_eq!(
                error.to_string(),
                "input_schema must be a JSON object; use a schema with type \"object\"",
                "{source}",
            );
        }
    }

    #[test]
    fn tool_input_schema_dynamic_documents_are_left_for_registration() {
        for source in [
            r##"serde_json::json!({"type": "object", "$defs": {"n": {"type": "integer"}}, "properties": {"n": {"$ref": "#/$defs/n"}}})"##,
            "self::arguments_schema()",
            "super::arguments_schema()",
            "CUSTOM_SCHEMA.clone()",
            "serde_json::Value::Bool(false)",
        ] {
            let expr: syn::Expr = syn::parse_str(source).unwrap();
            validate_input_schema_expr(&expr).expect("registration admits the computed value");
        }
    }

    #[test]
    fn tool_input_schema_override_bypasses_foreign_type_inference_at_caller_scope() {
        let function = syn::parse_quote!(lookup);
        let parameter = syn::parse_quote!(address);
        let ty = syn::parse_quote!(std::net::IpAddr);
        let expr = syn::parse_quote!(self::arguments_schema());
        let (helper, definition) = generate_tool_input_schema(
            &function,
            Some(&expr),
            &[(&parameter, &ty, None, None)],
            &["address".to_owned()],
            &quote!(::serde_json),
        );
        let helper: syn::ItemFn = syn::parse2(helper).expect("caller helper is valid Rust");
        let definition: syn::Expr =
            syn::parse2(definition).expect("definition expression is valid");
        let helper_body = &helper.block;
        assert_eq!(
            quote!(#helper_body).to_string(),
            quote!({ self::arguments_schema() }).to_string(),
        );
        assert_eq!(
            quote!(#definition).to_string(),
            quote!(super::__fastmcp_tool_input_schema_lookup()).to_string(),
        );
        let emitted = quote!(#helper #definition).to_string();
        assert!(!emitted.contains("IpAddr"), "{emitted}");
        assert!(!emitted.contains("JsonSchema"), "{emitted}");
        assert!(!emitted.contains("SchemaGenerator"), "{emitted}");
    }

    #[test]
    fn tool_input_schema_inference_keeps_existing_metadata_without_override() {
        let function = syn::parse_quote!(lookup);
        let parameter = syn::parse_quote!(limit);
        let ty = syn::parse_quote!(u16);
        let default = syn::parse_quote!(3);
        let (helper, definition) = generate_tool_input_schema(
            &function,
            None,
            &[(
                &parameter,
                &ty,
                Some("Requested count".to_owned()),
                Some(default),
            )],
            &[],
            &quote!(::serde_json),
        );
        assert!(helper.is_empty());
        syn::parse2::<syn::Expr>(definition.clone()).expect("inferred schema remains a Rust block");
        let emitted = definition.to_string();
        for preserved in [
            "SchemaGenerator",
            "schema_body",
            "u16",
            "Requested count",
            "default",
            "required",
            "draft/2020-12/schema",
        ] {
            assert!(
                emitted.contains(preserved),
                "missing {preserved}: {emitted}"
            );
        }
    }

    #[test]
    fn raw_identifier_defaults_and_input_schema_strip_raw_prefix() {
        let attrs = syn::parse_str::<ToolAttrs>(r#"defaults(type = "json", r#match = "exact")"#)
            .expect("keyword and raw-identifier default names parse");
        assert!(attrs.defaults.contains_key("type"));
        assert!(attrs.defaults.contains_key("match"));

        let dup_err = syn::parse_str::<ToolAttrs>(r#"defaults(type = "a", r#type = "b")"#)
            .expect_err("duplicate normalized default name must be rejected");
        assert!(
            dup_err
                .to_string()
                .contains("duplicate default for parameter `type`")
        );

        let prompt_attrs =
            syn::parse_str::<super::PromptAttrs>(r#"defaults(type = "short", r#ref = "main")"#)
                .expect("prompt keyword and raw-identifier default names parse");
        assert!(prompt_attrs.defaults.contains_key("type"));
        assert!(prompt_attrs.defaults.contains_key("ref"));

        let prompt_dup_err =
            syn::parse_str::<super::PromptAttrs>(r#"defaults(type = "a", r#type = "b")"#)
                .expect_err("duplicate prompt default name must be rejected");
        assert!(
            prompt_dup_err
                .to_string()
                .contains("duplicate default for parameter `type`")
        );

        let function: syn::Ident = syn::parse_quote!(r#type);
        let parameter: syn::Ident = syn::parse_quote!(r#type);
        let ty: syn::Type = syn::parse_quote!(String);
        let expr: syn::Expr = syn::parse_quote!(self::arguments_schema());
        let (helper, definition) = generate_tool_input_schema(
            &function,
            Some(&expr),
            &[(&parameter, &ty, None, None)],
            &["type".to_owned()],
            &quote!(::serde_json),
        );
        let helper_str = helper.to_string();
        assert!(helper_str.contains("__fastmcp_tool_input_schema_type"));
        assert!(!helper_str.contains("r#type"));
        assert_eq!(
            definition.to_string(),
            quote!(super::__fastmcp_tool_input_schema_type()).to_string(),
        );

        let (_, inferred) = generate_tool_input_schema(
            &function,
            None,
            &[(&parameter, &ty, None, None)],
            &["type".to_owned()],
            &quote!(::serde_json),
        );
        let inferred_str = inferred.to_string();
        assert!(inferred_str.contains("\"type\""));
        assert!(!inferred_str.contains("r#type"));
    }
}

/// Defines a tool handler.
///
/// The function signature should be:
/// ```ignore
/// async fn tool_name(ctx: &McpContext, args...) -> Result
/// ```
///
/// # Attributes
///
/// - `name` - Override the tool name (default: function name)
/// - `description` - Tool description (default: doc comment)
/// - `tags` - List of tool tags for filtering (`tags = ["api", "read"]`)
/// - `icon` - Icon source URL or data URI (`icon = "https://example.com/icon.png"`)
/// - `input_schema` - A `serde_json::Value` expression supplying the complete
///   argument schema. It must be an object schema with `type: "object"`.
///   Registration validates its references, limits, and header annotations.
///   The expression resolves beside the original function and replaces inferred
///   properties, descriptions, and defaults; Rust argument decoding and declared
///   parameter defaults still apply. No `JsonSchema` provider is required for
///   parameter types when this override is present.
/// - `output_schema` - An inline JSON object, or a bare return type path with
///   `json_schema()`. Ordinary return values must implement `Serialize` and
///   become final `structuredContent` with a matching JSON text block. Explicit
///   `CompleteResult<FinalCallToolResult>` and `FinalToolOutcome` remain exact.
/// - `error_mapper` - A function path with signature
///   `fn(ToolErrorKind) -> Option<serde_json::Value>`, required to register a
///   local tool with `output_schema`. The router calls it once for each of
///   `InputValidation` and `Handler` during registration, validates both values
///   against the output schema, and reuses them for non-terminal tool errors.
///   `None` or an invalid value rejects registration. This option requires
///   `output_schema`.
/// - `tasks` - With the `fastmcp-derive/tasks` feature enabled, opt a
///   canonical `FinalToolOutcome` return into final Tasks creation;
///   incompatible return types are rejected at compile time
///
/// # Parameter Defaults
///
/// Rust has no default function arguments. For feature parity with Python FastMCP,
/// `#[tool]` supports per-parameter defaults via `defaults(...)`:
///
/// ```ignore
/// #[tool(defaults(title = "World"))]
/// fn greet(name: String, title: String) -> String {
///     format!("Hello {title} {name}")
/// }
/// ```
///
/// If the argument is omitted in the JSON-RPC call, the default value is used.
///
/// # Schema-bound Tool Errors
///
/// A modern schema-bound handler returning `Result<T, E>` maps application
/// errors into the registered `Handler` error shape and uses `E`'s display text
/// as the error diagnostic. `McpResult<T>` and
/// `Result<T, McpError>` preserve their error codes, so cancellation and internal
/// framework errors remain terminal. Serialization failures are also terminal.
/// The mapper supplies the structured value; the router supplies `isError` and
/// the diagnostic text. To author per-call error values or result metadata,
/// return an explicit final result instead.
///
/// ```ignore
/// #[derive(serde::Serialize, JsonSchema)]
/// struct Response {
///     value: Option<String>,
///     error: Option<String>,
/// }
///
/// fn response_error(kind: ToolErrorKind) -> Option<serde_json::Value> {
///     let message = match kind {
///         ToolErrorKind::InputValidation => "invalid arguments",
///         ToolErrorKind::Handler => "operation failed",
///     };
///     Some(serde_json::json!({ "value": null, "error": message }))
/// }
///
/// #[tool(output_schema = Response, error_mapper = response_error)]
/// fn lookup(name: String) -> McpResult<Response> {
///     Ok(Response { value: Some(name), error: None })
/// }
/// ```
#[proc_macro_attribute]
#[allow(clippy::too_many_lines)]
pub fn tool(attr: TokenStream, item: TokenStream) -> TokenStream {
    let attrs = parse_macro_input!(attr as ToolAttrs);
    let input_fn = parse_macro_input!(item as ItemFn);
    let ToolCratePaths {
        handler:
            HandlerCratePaths {
                core,
                protocol,
                server,
            },
        serde_json,
    } = match tool_crate_paths() {
        Ok(paths) => paths,
        Err(error) => return error.to_compile_error().into(),
    };

    if attrs.tasks
        && let Err(error) = validate_tool_tasks_return(&input_fn.sig.output)
    {
        return syn::Error::new_spanned(&input_fn.sig.ident, error.to_string())
            .to_compile_error()
            .into();
    }

    if let Err(error) = validate_final_handler_return(
        &input_fn.sig.output,
        "tool",
        "FinalCallToolResult",
        None,
        "Vec<Content>",
    ) {
        return syn::Error::new_spanned(&input_fn.sig.ident, error.to_string())
            .to_compile_error()
            .into();
    }

    let typed_output_schema = if let Some(schema_expr) = attrs.output_schema.as_ref() {
        if let Err(error) = validate_output_schema_expr(schema_expr) {
            return error.to_compile_error().into();
        }

        match output_schema_source(schema_expr, &input_fn.sig.output) {
            OutputSchemaSource::Type(_) => true,
            OutputSchemaSource::Inline(_) => false,
        }
    } else {
        false
    };

    let fn_name = &input_fn.sig.ident;
    let fn_name_str = unraw_schema_name(fn_name);

    // Generate handler struct name (PascalCase)
    let handler_name = format_ident!("{}", to_pascal_case(&fn_name_str));
    let impl_module = format_ident!("__fastmcp_tool_{}", fn_name_str);

    // Get tool name (from attr or function name)
    let tool_name = attrs.name.unwrap_or_else(|| fn_name_str.clone());

    // Get description (from attr or doc comments)
    let description = attrs
        .description
        .or_else(|| extract_doc_comments(&input_fn.attrs));
    let description_tokens = description.as_ref().map_or_else(
        || quote! { None },
        |desc| quote! { Some(#desc.to_string()) },
    );

    // Parse timeout attribute
    let timeout_tokens = if let Some(ref timeout_str) = attrs.timeout {
        match parse_duration_to_millis(timeout_str) {
            Ok(millis) => {
                quote! {
                    fn timeout(&self) -> Option<std::time::Duration> {
                        Some(std::time::Duration::from_millis(#millis))
                    }
                }
            }
            Err(e) => {
                return syn::Error::new_spanned(
                    &input_fn.sig.ident,
                    format!("invalid timeout: {e}"),
                )
                .to_compile_error()
                .into();
            }
        }
    } else {
        quote! {}
    };

    // Parse output_schema attribute beside the user's function so relative
    // `self::` and `super::` paths resolve at the declaration site rather than
    // inside the generated implementation module.
    let (output_schema_helper, output_schema_field, output_schema_method) =
        if let Some(ref schema_expr) = attrs.output_schema {
            let schema_value =
                output_schema_value(output_schema_source(schema_expr, &input_fn.sig.output));
            let helper = format_ident!("__fastmcp_tool_output_schema_{}", fn_name_str);
            (
                quote! {
                    #[doc(hidden)]
                    fn #helper() -> #serde_json::Value {
                        #[allow(unused_imports)]
                        use #serde_json as serde_json;
                        #schema_value
                    }
                },
                quote! { Some(super::#helper()) },
                quote! {
                    fn output_schema(&self) -> Option<serde_json::Value> {
                        Some(super::#helper())
                    }
                },
            )
        } else {
            (TokenStream2::new(), quote! { None }, quote! {})
        };

    // Resolve relative mapper paths beside the user's function, before entering
    // the generated implementation module where `self` and `super` differ.
    let (error_mapper_helper, error_mapper_method) = attrs.error_mapper.as_ref().map_or_else(
        || (TokenStream2::new(), TokenStream2::new()),
        |mapper| {
            let helper = format_ident!("__fastmcp_tool_error_mapper_{}", fn_name_str);
            (
                quote! {
                    #[doc(hidden)]
                    fn #helper(kind: #server::ToolErrorKind) -> Option<#serde_json::Value> {
                        (#mapper)(kind)
                    }
                },
                quote! {
                    fn final_tool_error_structured_content(
                        &self,
                        kind: fastmcp_server::ToolErrorKind,
                    ) -> Option<serde_json::Value> {
                        super::#helper(kind)
                    }
                },
            )
        },
    );

    let tag_entries: Vec<TokenStream2> = attrs
        .tags
        .iter()
        .map(|tag| quote! { #tag.to_string() })
        .collect();

    // Generate version token
    let version_tokens = attrs
        .version
        .as_ref()
        .map_or_else(|| quote! { None }, |v| quote! { Some(#v.to_string()) });
    let icon_tokens = generated_icon_field(attrs.icon.as_deref());
    let icon_hooks = generated_icon_hooks(attrs.icon.as_deref());

    // Generate annotations token
    let has_annotations = attrs.annotations_read_only.is_some()
        || attrs.annotations_idempotent.is_some()
        || attrs.annotations_destructive.is_some()
        || attrs.annotations_open_world_hint.is_some();

    let annotations_tokens = if has_annotations {
        let ro = attrs
            .annotations_read_only
            .map_or_else(|| quote! { None }, |v| quote! { Some(#v) });
        let idem = attrs
            .annotations_idempotent
            .map_or_else(|| quote! { None }, |v| quote! { Some(#v) });
        let destr = attrs
            .annotations_destructive
            .map_or_else(|| quote! { None }, |v| quote! { Some(#v) });
        let owh = attrs
            .annotations_open_world_hint
            .map_or_else(|| quote! { None }, |v| quote! { Some(#v) });
        quote! {
            Some(fastmcp_protocol::ToolAnnotations {
                read_only: #ro,
                idempotent: #idem,
                destructive: #destr,
                open_world_hint: #owh,
            })
        }
    } else {
        quote! { None }
    };

    // Parse parameters (skip first if it's &McpContext)
    let mut params: Vec<(&Ident, &Type, Option<String>, Option<Lit>)> = Vec::new();
    let mut call_param_names: Vec<Ident> = Vec::new();
    let mrtr_binding = format_ident!("__fastmcp_tool_resume_inputs", span = Span::mixed_site());
    let mut mrtr_resume_param: Option<(&Ident, &Type)> = None;
    let mut required_params: Vec<String> = Vec::new();
    let mut expects_context = false;

    for (i, arg) in input_fn.sig.inputs.iter().enumerate() {
        let FnArg::Typed(pat_type) = arg else {
            return syn::Error::new_spanned(arg, "#[tool] handlers cannot have a self receiver")
                .to_compile_error()
                .into();
        };
        // Skip the first parameter if it looks like a context
        if i == 0 && is_mcp_context_ref(pat_type.ty.as_ref()) {
            expects_context = true;
            continue;
        }

        if is_mrtr_completed_inputs_option_ref(pat_type.ty.as_ref()) {
            let Pat::Ident(pat_ident) = pat_type.pat.as_ref() else {
                return syn::Error::new_spanned(
                    &pat_type.pat,
                    "MRTR resume input must use an identifier pattern",
                )
                .to_compile_error()
                .into();
            };
            if mrtr_resume_param.is_some() {
                return syn::Error::new_spanned(
                    &pat_type.ty,
                    "a handler may have only one MRTR resume input",
                )
                .to_compile_error()
                .into();
            }
            let param_name = &pat_ident.ident;
            mrtr_resume_param = Some((param_name, pat_type.ty.as_ref()));
            call_param_names.push(mrtr_binding.clone());
            continue;
        }
        if contains_mrtr_completed_inputs(pat_type.ty.as_ref()) {
            return invalid_mrtr_resume_parameter_error(pat_type.ty.as_ref())
                .to_compile_error()
                .into();
        }

        let Pat::Ident(pat_ident) = pat_type.pat.as_ref() else {
            return syn::Error::new_spanned(
                &pat_type.pat,
                "#[tool] parameters must use simple identifier patterns",
            )
            .to_compile_error()
            .into();
        };
        let param_name = &pat_ident.ident;
        let param_name_str = unraw_schema_name(param_name);
        let param_type = pat_type.ty.as_ref();
        let param_doc = extract_doc_comments(&pat_type.attrs);
        let param_default = attrs.defaults.get(&param_name_str).cloned();

        // Check if parameter is required (not Option<T> and no default)
        let is_optional = is_option_type(param_type);

        if !is_optional && param_default.is_none() {
            required_params.push(param_name_str);
        }

        call_param_names.push(format_ident!(
            "__fastmcp_tool_arg_{}",
            params.len(),
            span = Span::mixed_site()
        ));
        params.push((param_name, param_type, param_doc, param_default));
    }

    let (input_schema_helper, input_schema_value) = generate_tool_input_schema(
        fn_name,
        attrs.input_schema.as_ref(),
        &params,
        &required_params,
        &serde_json,
    );

    // Keep wire names separate from generated locals: names such as
    // `arguments` and `ctx` must not replace the source map or request context.
    let mut param_extractions: Vec<TokenStream2> = Vec::new();
    for (index, (name, ty, _, default_lit)) in params.iter().enumerate() {
        let name_str = unraw_schema_name(name);
        let binding = format_ident!("__fastmcp_tool_arg_{index}", span = Span::mixed_site());
        let is_optional = is_option_type(ty);

        if is_optional {
            if let Some(default_lit) = default_lit {
                let default_expr = match default_lit_expr_for_type(default_lit, ty) {
                    Ok(v) => v,
                    Err(e) => return e.to_compile_error().into(),
                };
                param_extractions.push(quote! {
                    let #binding: #ty = match arguments.get(#name_str) {
                        // Explicit JSON null on an Option parameter is the
                        // wire spelling of "omitted": fall through to the
                        // default exactly as if the field were absent.
                        Some(value) if !value.is_null() => Some(
                            serde_json::from_value(value.clone()).map_err(|e| {
                                fastmcp_core::McpError::invalid_params(e.to_string())
                            })?,
                        ),
                        _ => #default_expr,
                    };
                });
            } else {
                param_extractions.push(quote! {
                    let #binding: #ty = match arguments.get(#name_str) {
                        // Explicit JSON null on an Option parameter is the
                        // wire spelling of "omitted" (Python parity): both
                        // deserialize to None.
                        Some(value) if !value.is_null() => Some(
                            serde_json::from_value(value.clone()).map_err(|e| {
                                fastmcp_core::McpError::invalid_params(e.to_string())
                            })?,
                        ),
                        _ => None,
                    };
                });
            }
        } else if let Some(default_lit) = default_lit {
            let default_expr = match default_lit_expr_for_type(default_lit, ty) {
                Ok(v) => v,
                Err(e) => return e.to_compile_error().into(),
            };
            param_extractions.push(quote! {
                let #binding: #ty = match arguments.get(#name_str) {
                    Some(v) => serde_json::from_value(v.clone())
                        .map_err(|e| fastmcp_core::McpError::invalid_params(e.to_string()))?,
                    None => #default_expr,
                };
            });
        } else {
            param_extractions.push(quote! {
                let #binding: #ty = arguments.get(#name_str)
                    .ok_or_else(|| fastmcp_core::McpError::invalid_params(
                        format!("missing required parameter: {}", #name_str)
                    ))
                    .and_then(|v| serde_json::from_value(v.clone())
                        .map_err(|e| fastmcp_core::McpError::invalid_params(e.to_string())))?;
            });
        }
    }

    let mrtr_param_extractions = param_extractions.clone();
    if let Some((_, ty)) = mrtr_resume_param {
        param_extractions.push(quote! {
            let #mrtr_binding: #ty = None;
        });
    }

    // Generate parameter names for function call
    let param_names: Vec<&Ident> = call_param_names.iter().collect();

    // Check if function is async
    let is_async = input_fn.sig.asyncness.is_some();
    let execution_mode = if is_async {
        quote! {
            fn execution_mode(&self) -> fastmcp_server::ToolExecutionMode {
                fastmcp_server::ToolExecutionMode::Async
            }
        }
    } else {
        TokenStream2::new()
    };

    // Analyze return type to determine conversion strategy
    let return_type = &input_fn.sig.output;
    let serialize_legacy_result = typed_output_schema
        || (attrs.output_schema.is_some()
            && matches!(analyze_return_type(return_type), ReturnTypeKind::Other));
    let result_conversion = generate_tool_result_conversion(return_type, serialize_legacy_result);
    let final_outcome_conversion = generate_final_tool_outcome_conversion(return_type);
    let final_result_conversion =
        generate_final_tool_result_conversion(return_type).or_else(|| {
            (attrs.output_schema.is_some() && final_outcome_conversion.is_none())
                .then(|| generate_schema_bound_result_conversion(return_type, true))
        });
    if mrtr_resume_param.is_some() && final_outcome_conversion.is_none() {
        return syn::Error::new_spanned(
            &input_fn.sig.output,
            "MRTR resume input requires a canonical FinalToolOutcome return type",
        )
        .to_compile_error()
        .into();
    }
    let tasks_declaration = generate_tool_tasks_declaration(attrs.tasks);
    let mrtr_declaration = generate_final_mrtr_declaration(final_outcome_conversion.is_some());
    #[cfg(feature = "apps")]
    let apps_metadata = generate_tool_apps_metadata(attrs.apps_ui.as_ref());
    #[cfg(not(feature = "apps"))]
    let apps_metadata = TokenStream2::new();

    let execution_methods = generate_tool_execution_methods(
        is_async,
        expects_context,
        fn_name,
        &param_names,
        &param_extractions,
        &result_conversion,
        final_result_conversion.as_ref(),
        final_outcome_conversion.as_ref(),
    );
    let mrtr_resume_method = match (mrtr_resume_param, final_outcome_conversion.as_ref()) {
        (Some((_, ty)), Some(conversion)) => generate_tool_mrtr_resume_method(
            is_async,
            expects_context,
            fn_name,
            &param_names,
            &mrtr_param_extractions,
            &mrtr_binding,
            ty,
            conversion,
        ),
        (None, _) => TokenStream2::new(),
        (Some(_), None) => unreachable!("MRTR return validation above rejects this form"),
    };

    // Generate the handler implementation
    let expanded = quote! {
        // Keep the original function
        #input_fn

        #input_schema_helper

        #output_schema_helper

        #error_mapper_helper

        /// Handler for the #fn_name tool.
        #[derive(Clone)]
        pub struct #handler_name;

        #[doc(hidden)]
        mod #impl_module {
            use super::*;
            use #core as fastmcp_core;
            use #protocol as fastmcp_protocol;
            use #server as fastmcp_server;
            use #serde_json as serde_json;

            impl fastmcp_server::ToolHandler for #handler_name {
                fn definition(&self) -> fastmcp_protocol::Tool {
                    let input_schema = #input_schema_value;

                    fastmcp_protocol::Tool {
                        name: #tool_name.to_string(),
                        description: #description_tokens,
                        input_schema,
                        output_schema: #output_schema_field,
                        icon: #icon_tokens,
                        version: #version_tokens,
                        tags: vec![#(#tag_entries),*],
                        annotations: #annotations_tokens,
                    }
                }

                #timeout_tokens

                #icon_hooks

                #output_schema_method

                #error_mapper_method

                #apps_metadata

                #tasks_declaration

                #mrtr_declaration

                #execution_mode

                #execution_methods

                #mrtr_resume_method
            }
        }
    };

    TokenStream::from(expanded)
}

// ============================================================================
// Resource Macro
// ============================================================================

/// Parsed attributes for #[resource].
struct ResourceAttrs {
    uri: Option<String>,
    name: Option<String>,
    description: Option<String>,
    mime_type: Option<String>,
    timeout: Option<String>,
    version: Option<String>,
    icon: Option<String>,
    tags: Vec<String>,
}

impl Parse for ResourceAttrs {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let mut uri = None;
        let mut name = None;
        let mut description = None;
        let mut mime_type = None;
        let mut timeout = None;
        let mut version = None;
        let mut icon = None;
        let mut tags = Vec::new();

        while !input.is_empty() {
            let ident: Ident = input.parse()?;

            match ident.to_string().as_str() {
                "tags" => {
                    input.parse::<Token![=]>()?;
                    let expr_array: syn::ExprArray = input.parse()?;
                    for expr in expr_array.elems {
                        match expr {
                            syn::Expr::Lit(syn::ExprLit {
                                lit: Lit::Str(tag), ..
                            }) => tags.push(tag.value()),
                            other => {
                                return Err(syn::Error::new_spanned(
                                    other,
                                    "tags entries must be string literals",
                                ));
                            }
                        }
                    }
                }
                _ => {
                    input.parse::<Token![=]>()?;
                    match ident.to_string().as_str() {
                        "uri" => {
                            let lit: LitStr = input.parse()?;
                            uri = Some(lit.value());
                        }
                        "name" => {
                            let lit: LitStr = input.parse()?;
                            name = Some(lit.value());
                        }
                        "description" => {
                            let lit: LitStr = input.parse()?;
                            description = Some(lit.value());
                        }
                        "mime_type" => {
                            let lit: LitStr = input.parse()?;
                            mime_type = Some(lit.value());
                        }
                        "timeout" => {
                            let lit: LitStr = input.parse()?;
                            timeout = Some(lit.value());
                        }
                        "version" => {
                            let lit: LitStr = input.parse()?;
                            version = Some(lit.value());
                        }
                        "icon" => {
                            icon = Some(parse_icon_src(input)?);
                        }
                        _ => {
                            return Err(syn::Error::new(ident.span(), "unknown attribute"));
                        }
                    }
                }
            }

            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }

        Ok(Self {
            uri,
            name,
            description,
            mime_type,
            timeout,
            version,
            icon,
            tags,
        })
    }
}

/// Defines a resource handler.
///
/// # Attributes
///
/// - `uri` - The resource URI (required)
/// - `name` - Display name (default: function name)
/// - `description` - Resource description (default: doc comment)
/// - `mime_type` - MIME type (default: "text/plain")
/// - `icon` - Icon source URL or data URI (`icon = "https://example.com/icon.png"`)
#[proc_macro_attribute]
#[allow(clippy::too_many_lines)]
pub fn resource(attr: TokenStream, item: TokenStream) -> TokenStream {
    let attrs = parse_macro_input!(attr as ResourceAttrs);
    let input_fn = parse_macro_input!(item as ItemFn);
    let HandlerCratePaths {
        core,
        protocol,
        server,
    } = match handler_crate_paths() {
        Ok(paths) => paths,
        Err(error) => return error.to_compile_error().into(),
    };

    if let Err(error) = validate_final_handler_return(
        &input_fn.sig.output,
        "resource",
        "ReadResourceResult",
        Some("FinalReadResourceResult"),
        "Vec<ResourceContent>",
    ) {
        return syn::Error::new_spanned(&input_fn.sig.ident, error.to_string())
            .to_compile_error()
            .into();
    }

    let fn_name = &input_fn.sig.ident;
    let fn_name_str = unraw_schema_name(fn_name);

    // Generate handler struct name
    let handler_name = format_ident!("{}Resource", to_pascal_case(&fn_name_str));
    let impl_module = format_ident!("__fastmcp_resource_{}", fn_name_str);

    // Get resource URI (required)
    let Some(uri) = attrs.uri else {
        return syn::Error::new_spanned(&input_fn.sig.ident, "resource requires uri attribute")
            .to_compile_error()
            .into();
    };

    // Get name and description
    let resource_name = attrs.name.unwrap_or_else(|| fn_name_str.clone());
    let description = attrs
        .description
        .or_else(|| extract_doc_comments(&input_fn.attrs));
    let mime_type = attrs.mime_type.unwrap_or_else(|| "text/plain".to_string());

    let description_tokens = description.as_ref().map_or_else(
        || quote! { None },
        |desc| quote! { Some(#desc.to_string()) },
    );

    // Parse timeout attribute
    let timeout_tokens = if let Some(ref timeout_str) = attrs.timeout {
        match parse_duration_to_millis(timeout_str) {
            Ok(millis) => {
                quote! {
                    fn timeout(&self) -> Option<std::time::Duration> {
                        Some(std::time::Duration::from_millis(#millis))
                    }
                }
            }
            Err(e) => {
                return syn::Error::new_spanned(
                    &input_fn.sig.ident,
                    format!("invalid timeout: {e}"),
                )
                .to_compile_error()
                .into();
            }
        }
    } else {
        quote! {}
    };

    // Generate version token
    let version_tokens = attrs
        .version
        .as_ref()
        .map_or_else(|| quote! { None }, |v| quote! { Some(#v.to_string()) });
    let icon_tokens = generated_icon_field(attrs.icon.as_deref());
    let icon_hooks = generated_resource_icon_hooks(attrs.icon.as_deref());

    // Generate tags
    let tag_entries: Vec<TokenStream2> = attrs
        .tags
        .iter()
        .map(|tag| quote! { #tag.to_string() })
        .collect();

    let template_params = match extract_template_params(&uri) {
        Ok(params) => params,
        Err(error) => {
            return syn::Error::new_spanned(
                &input_fn.sig.ident,
                format!("invalid resource URI template: {error}"),
            )
            .to_compile_error()
            .into();
        }
    };

    // Parse parameters (skip first if it's &McpContext)
    let mut params: Vec<(&Ident, &Type)> = Vec::new();
    let mut call_param_names: Vec<Ident> = Vec::new();
    let mrtr_binding = format_ident!(
        "__fastmcp_resource_resume_inputs",
        span = Span::mixed_site()
    );
    let mut mrtr_resume_param: Option<(&Ident, &Type)> = None;
    let mut expects_context = false;

    for (i, arg) in input_fn.sig.inputs.iter().enumerate() {
        let FnArg::Typed(pat_type) = arg else {
            return syn::Error::new_spanned(
                arg,
                "#[resource] handlers cannot have a self receiver",
            )
            .to_compile_error()
            .into();
        };
        if i == 0 && is_mcp_context_ref(pat_type.ty.as_ref()) {
            expects_context = true;
            continue;
        }

        if is_mrtr_completed_inputs_option_ref(pat_type.ty.as_ref()) {
            let Pat::Ident(pat_ident) = pat_type.pat.as_ref() else {
                return syn::Error::new_spanned(
                    &pat_type.pat,
                    "MRTR resume input must use an identifier pattern",
                )
                .to_compile_error()
                .into();
            };
            if mrtr_resume_param.is_some() {
                return syn::Error::new_spanned(
                    &pat_type.ty,
                    "a handler may have only one MRTR resume input",
                )
                .to_compile_error()
                .into();
            }
            let param_name = &pat_ident.ident;
            mrtr_resume_param = Some((param_name, pat_type.ty.as_ref()));
            call_param_names.push(mrtr_binding.clone());
            continue;
        }
        if contains_mrtr_completed_inputs(pat_type.ty.as_ref()) {
            return invalid_mrtr_resume_parameter_error(pat_type.ty.as_ref())
                .to_compile_error()
                .into();
        }

        let Pat::Ident(pat_ident) = pat_type.pat.as_ref() else {
            return syn::Error::new_spanned(
                &pat_type.pat,
                "#[resource] parameters must use simple identifier patterns",
            )
            .to_compile_error()
            .into();
        };
        let param_name = &pat_ident.ident;
        let param_type = pat_type.ty.as_ref();
        call_param_names.push(format_ident!(
            "__fastmcp_resource_arg_{}",
            params.len(),
            span = Span::mixed_site()
        ));
        params.push((param_name, param_type));
    }

    if template_params.is_empty() && !params.is_empty() {
        return syn::Error::new_spanned(
            &input_fn.sig.ident,
            "resource parameters require a URI template with matching {params}",
        )
        .to_compile_error()
        .into();
    }

    let missing_params: Vec<String> = params
        .iter()
        .map(|(name, _)| unraw_schema_name(name))
        .filter(|name| !template_params.contains(name))
        .collect();

    if !missing_params.is_empty() {
        return syn::Error::new_spanned(
            &input_fn.sig.ident,
            format!(
                "resource parameters missing from uri template: {}",
                missing_params.join(", ")
            ),
        )
        .to_compile_error()
        .into();
    }

    let is_template = !template_params.is_empty();

    let mut param_extractions: Vec<TokenStream2> = params
        .iter()
        .enumerate()
        .map(|(index, (name, ty))| {
            let name_str = unraw_schema_name(name);
            // A template variable named `uri` must not replace the full routed
            // URI used by result conversion; `uri_params` and `ctx` are owners.
            let binding =
                format_ident!("__fastmcp_resource_arg_{index}", span = Span::mixed_site());
            if let Some(inner_ty) = option_inner_type(ty) {
                if is_string_type(inner_ty) {
                    quote! {
                        let #binding: #ty = uri_params.get(#name_str).cloned();
                    }
                } else {
                    quote! {
                        let #binding: #ty = match uri_params.get(#name_str) {
                            Some(value) => Some(value.parse().map_err(|_| {
                                fastmcp_core::McpError::invalid_params(
                                    format!("invalid uri parameter: {}", #name_str)
                                )
                            })?),
                            None => None,
                        };
                    }
                }
            } else if is_string_type(ty) {
                quote! {
                    let #binding: #ty = uri_params
                        .get(#name_str)
                        .ok_or_else(|| fastmcp_core::McpError::invalid_params(
                            format!("missing uri parameter: {}", #name_str)
                        ))?
                        .clone();
                }
            } else {
                quote! {
                    let #binding: #ty = uri_params
                        .get(#name_str)
                        .ok_or_else(|| fastmcp_core::McpError::invalid_params(
                            format!("missing uri parameter: {}", #name_str)
                        ))?
                        .parse()
                        .map_err(|_| fastmcp_core::McpError::invalid_params(
                            format!("invalid uri parameter: {}", #name_str)
                        ))?;
                }
            }
        })
        .collect();

    let mrtr_param_extractions = param_extractions.clone();
    if let Some((_, ty)) = mrtr_resume_param {
        param_extractions.push(quote! {
            let #mrtr_binding: #ty = None;
        });
    }

    let param_names = call_param_names;
    let call_args = if expects_context {
        quote! { ctx, #(#param_names),* }
    } else {
        quote! { #(#param_names),* }
    };

    let is_async = input_fn.sig.asyncness.is_some();

    let template_tokens = if is_template {
        quote! {
            Some(fastmcp_protocol::ResourceTemplate {
                uri_template: #uri.to_string(),
                name: #resource_name.to_string(),
                description: #description_tokens,
                mime_type: Some(#mime_type.to_string()),
                icon: #icon_tokens,
                version: #version_tokens,
                tags: vec![#(#tag_entries),*],
            })
        }
    } else {
        quote! { None }
    };

    // Generate result conversion based on return type (supports Result<String, E>)
    let return_type = &input_fn.sig.output;
    let final_result_conversion = generate_final_resource_result_conversion(return_type);
    let final_outcome_conversion = generate_final_resource_outcome_conversion(return_type);
    if mrtr_resume_param.is_some() && final_outcome_conversion.is_none() {
        return syn::Error::new_spanned(
            &input_fn.sig.output,
            "MRTR resume input requires FinalMethodOutcome<FinalReadResourceResult>",
        )
        .to_compile_error()
        .into();
    }
    let mrtr_declaration = generate_final_mrtr_declaration(final_outcome_conversion.is_some());
    let resource_result_conversion =
        if final_result_conversion.is_some() || final_outcome_conversion.is_some() {
            generate_final_legacy_rejection("resource", "ResourceHandler::read_final")
        } else {
            generate_resource_result_conversion(return_type, &mime_type)
        };
    let execution_methods = generate_resource_execution_methods(
        is_async,
        fn_name,
        &call_args,
        &uri,
        &param_extractions,
        &resource_result_conversion,
        final_result_conversion.as_ref(),
        mrtr_resume_param
            .is_none()
            .then_some(final_outcome_conversion.as_ref())
            .flatten(),
        is_async
            && mrtr_resume_param.is_none()
            && final_result_conversion.is_none()
            && final_outcome_conversion.is_none(),
    );
    let mrtr_outcome_methods = match (mrtr_resume_param, final_outcome_conversion.as_ref()) {
        (Some((_, ty)), Some(conversion)) => generate_resource_mrtr_outcome_methods(
            is_async,
            fn_name,
            &call_args,
            &mrtr_param_extractions,
            &mrtr_binding,
            ty,
            conversion,
        ),
        (None, _) => TokenStream2::new(),
        (Some(_), None) => unreachable!("MRTR return validation above rejects this form"),
    };

    let expanded = quote! {
        // Keep the original function
        #input_fn

        /// Handler for the #fn_name resource.
        #[derive(Clone)]
        pub struct #handler_name;

        #[doc(hidden)]
        mod #impl_module {
            use super::*;
            use #core as fastmcp_core;
            use #protocol as fastmcp_protocol;
            use #server as fastmcp_server;

            impl fastmcp_server::ResourceHandler for #handler_name {
                fn definition(&self) -> fastmcp_protocol::Resource {
                    fastmcp_protocol::Resource {
                        uri: #uri.to_string(),
                        name: #resource_name.to_string(),
                        description: #description_tokens,
                        mime_type: Some(#mime_type.to_string()),
                        icon: #icon_tokens,
                        version: #version_tokens,
                        tags: vec![#(#tag_entries),*],
                    }
                }

                fn template(&self) -> Option<fastmcp_protocol::ResourceTemplate> {
                    #template_tokens
                }

                #timeout_tokens

                #icon_hooks

                #mrtr_declaration

                #execution_methods

                #mrtr_outcome_methods
            }
        }
    };

    TokenStream::from(expanded)
}

// ============================================================================
// Prompt Macro
// ============================================================================

/// Parsed attributes for #[prompt].
#[derive(Debug)]
struct PromptAttrs {
    name: Option<String>,
    description: Option<String>,
    timeout: Option<String>,
    defaults: HashMap<String, Lit>,
    version: Option<String>,
    icon: Option<String>,
    tags: Vec<String>,
}

impl Parse for PromptAttrs {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let mut name = None;
        let mut description = None;
        let mut timeout = None;
        let mut defaults: HashMap<String, Lit> = HashMap::new();
        let mut version = None;
        let mut icon = None;
        let mut tags = Vec::new();

        while !input.is_empty() {
            let ident: Ident = input.parse()?;

            match ident.to_string().as_str() {
                "name" => {
                    input.parse::<Token![=]>()?;
                    let lit: LitStr = input.parse()?;
                    name = Some(lit.value());
                }
                "description" => {
                    input.parse::<Token![=]>()?;
                    let lit: LitStr = input.parse()?;
                    description = Some(lit.value());
                }
                "timeout" => {
                    input.parse::<Token![=]>()?;
                    let lit: LitStr = input.parse()?;
                    timeout = Some(lit.value());
                }
                "version" => {
                    input.parse::<Token![=]>()?;
                    let lit: LitStr = input.parse()?;
                    version = Some(lit.value());
                }
                "icon" => {
                    input.parse::<Token![=]>()?;
                    icon = Some(parse_icon_src(input)?);
                }
                "tags" => {
                    input.parse::<Token![=]>()?;
                    let expr_array: syn::ExprArray = input.parse()?;
                    for expr in expr_array.elems {
                        match expr {
                            syn::Expr::Lit(syn::ExprLit {
                                lit: Lit::Str(tag), ..
                            }) => tags.push(tag.value()),
                            other => {
                                return Err(syn::Error::new_spanned(
                                    other,
                                    "tags entries must be string literals",
                                ));
                            }
                        }
                    }
                }
                "defaults" => {
                    let content;
                    syn::parenthesized!(content in input);
                    while !content.is_empty() {
                        let key = content.call(Ident::parse_any)?;
                        let key_name = unraw_schema_name(&key);
                        if defaults.contains_key(&key_name) {
                            return Err(syn::Error::new(
                                key.span(),
                                format!("duplicate default for parameter `{key_name}`"),
                            ));
                        }
                        content.parse::<Token![=]>()?;
                        let lit: Lit = content.parse()?;
                        defaults.insert(key_name, lit);
                        if !content.is_empty() {
                            content.parse::<Token![,]>()?;
                        }
                    }
                }
                _ => {
                    return Err(syn::Error::new(ident.span(), "unknown attribute"));
                }
            }

            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }

        Ok(Self {
            name,
            description,
            timeout,
            defaults,
            version,
            icon,
            tags,
        })
    }
}

/// Defines a prompt handler.
///
/// # Attributes
///
/// - `name` - Override the prompt name (default: function name)
/// - `description` - Prompt description (default: doc comment)
/// - `icon` - Icon source URL or data URI (`icon = "https://example.com/icon.png"`)
///
/// # Argument Defaults
///
/// MCP sends prompt arguments as strings. Handler parameters can receive the
/// string directly or parse it through `FromStr`, including inside `Option<T>`.
/// Missing arguments can receive a typed default through `defaults(...)`.
/// A supplied value that fails to parse produces an invalid-params error.
///
/// ```ignore
/// #[prompt(defaults(greeting = "Hi"))]
/// fn greet(name: String, greeting: String) -> Vec<PromptMessage> {
///     vec![PromptMessage::user(format!("{greeting} {name}"))]
/// }
/// ```
#[proc_macro_attribute]
#[allow(clippy::too_many_lines)]
pub fn prompt(attr: TokenStream, item: TokenStream) -> TokenStream {
    let attrs = parse_macro_input!(attr as PromptAttrs);
    let input_fn = parse_macro_input!(item as ItemFn);
    let HandlerCratePaths {
        core,
        protocol,
        server,
    } = match handler_crate_paths() {
        Ok(paths) => paths,
        Err(error) => return error.to_compile_error().into(),
    };

    if let Err(error) = validate_final_handler_return(
        &input_fn.sig.output,
        "prompt",
        "GetPromptResult",
        Some("FinalGetPromptResult"),
        "Vec<PromptMessage>",
    ) {
        return syn::Error::new_spanned(&input_fn.sig.ident, error.to_string())
            .to_compile_error()
            .into();
    }

    let fn_name = &input_fn.sig.ident;
    let fn_name_str = unraw_schema_name(fn_name);

    // Generate handler struct name
    let handler_name = format_ident!("{}Prompt", to_pascal_case(&fn_name_str));
    let impl_module = format_ident!("__fastmcp_prompt_{}", fn_name_str);

    // Get prompt name
    let prompt_name = attrs.name.unwrap_or_else(|| fn_name_str.clone());

    // Get description
    let description = attrs
        .description
        .or_else(|| extract_doc_comments(&input_fn.attrs));
    let description_tokens = description.as_ref().map_or_else(
        || quote! { None },
        |desc| quote! { Some(#desc.to_string()) },
    );

    // Parse timeout attribute
    let timeout_tokens = if let Some(ref timeout_str) = attrs.timeout {
        match parse_duration_to_millis(timeout_str) {
            Ok(millis) => {
                quote! {
                    fn timeout(&self) -> Option<std::time::Duration> {
                        Some(std::time::Duration::from_millis(#millis))
                    }
                }
            }
            Err(e) => {
                return syn::Error::new_spanned(
                    &input_fn.sig.ident,
                    format!("invalid timeout: {e}"),
                )
                .to_compile_error()
                .into();
            }
        }
    } else {
        quote! {}
    };

    // Parse parameters for prompt arguments (skip first if it's &McpContext)
    let mut prompt_args: Vec<TokenStream2> = Vec::new();
    let mut expects_context = false;
    let mut mrtr_resume_param: Option<(&Ident, &Type)> = None;

    for (i, arg) in input_fn.sig.inputs.iter().enumerate() {
        let FnArg::Typed(pat_type) = arg else {
            return syn::Error::new_spanned(arg, "#[prompt] handlers cannot have a self receiver")
                .to_compile_error()
                .into();
        };
        // Skip the context parameter
        if i == 0 && is_mcp_context_ref(pat_type.ty.as_ref()) {
            expects_context = true;
            continue;
        }

        if is_mrtr_completed_inputs_option_ref(pat_type.ty.as_ref()) {
            let Pat::Ident(pat_ident) = pat_type.pat.as_ref() else {
                return syn::Error::new_spanned(
                    &pat_type.pat,
                    "MRTR resume input must use an identifier pattern",
                )
                .to_compile_error()
                .into();
            };
            if mrtr_resume_param.is_some() {
                return syn::Error::new_spanned(
                    &pat_type.ty,
                    "a handler may have only one MRTR resume input",
                )
                .to_compile_error()
                .into();
            }
            mrtr_resume_param = Some((&pat_ident.ident, pat_type.ty.as_ref()));
            continue;
        }
        if contains_mrtr_completed_inputs(pat_type.ty.as_ref()) {
            return invalid_mrtr_resume_parameter_error(pat_type.ty.as_ref())
                .to_compile_error()
                .into();
        }

        let Pat::Ident(pat_ident) = pat_type.pat.as_ref() else {
            return syn::Error::new_spanned(
                &pat_type.pat,
                "#[prompt] parameters must use simple identifier patterns",
            )
            .to_compile_error()
            .into();
        };
        let param_name = unraw_schema_name(&pat_ident.ident);
        let param_doc = extract_doc_comments(&pat_type.attrs);
        let is_optional = is_option_type(pat_type.ty.as_ref());
        let has_default = attrs.defaults.contains_key(&param_name);
        let required = !(is_optional || has_default);

        let desc_tokens = param_doc
            .as_ref()
            .map_or_else(|| quote! { None }, |d| quote! { Some(#d.to_string()) });

        prompt_args.push(quote! {
            fastmcp_protocol::PromptArgument {
                name: #param_name.to_string(),
                description: #desc_tokens,
                required: #required,
            }
        });
    }

    // Generate parameter extraction for the get method
    let mut param_extractions: Vec<TokenStream2> = Vec::new();
    let mut param_names: Vec<Ident> = Vec::new();
    let mrtr_binding = format_ident!("__fastmcp_prompt_resume_inputs", span = Span::mixed_site());

    for (i, arg) in input_fn.sig.inputs.iter().enumerate() {
        let FnArg::Typed(pat_type) = arg else {
            unreachable!("the first prompt parameter pass validated typed arguments");
        };
        // Skip context
        if i == 0 && is_mcp_context_ref(pat_type.ty.as_ref()) {
            continue;
        }

        if is_mrtr_completed_inputs_option_ref(pat_type.ty.as_ref()) {
            let Pat::Ident(_) = pat_type.pat.as_ref() else {
                unreachable!("the first prompt parameter pass validated the pattern")
            };
            param_names.push(mrtr_binding.clone());
            continue;
        }

        let Pat::Ident(pat_ident) = pat_type.pat.as_ref() else {
            unreachable!("the first prompt parameter pass validated the pattern");
        };
        let param_name = &pat_ident.ident;
        let param_name_str = unraw_schema_name(param_name);
        let param_ty = pat_type.ty.as_ref();
        let inner_ty = option_inner_type(param_ty);
        let default_lit = attrs.defaults.get(&param_name_str).cloned();

        let ty = inner_ty.unwrap_or(param_ty);
        let parsed = quote! {
            value.parse::<#ty>().map_err(|_| fastmcp_core::McpError::invalid_params(
                format!("invalid prompt argument: {}", #param_name_str)
            ))?
        };
        let supplied = if inner_ty.is_some() {
            quote! { Some(#parsed) }
        } else {
            parsed
        };
        let missing = match default_lit {
            Some(lit) => match default_lit_expr_for_type(&lit, param_ty) {
                Ok(default) => default,
                Err(error) => return error.to_compile_error().into(),
            },
            None if inner_ty.is_some() => quote! { None },
            None => quote! {
                return Err(fastmcp_core::McpError::invalid_params(
                    format!("missing required argument: {}", #param_name_str)
                ))
            },
        };
        // Keep wire names such as "arguments" and "ctx" from shadowing
        // the map or the request context while binding later parameters.
        let binding = format_ident!("__fastmcp_prompt_arg_{i}", span = Span::mixed_site());
        param_extractions.push(quote! {
            let #binding: #param_ty = match arguments.get(#param_name_str) {
                Some(value) => #supplied,
                None => #missing,
            };
        });
        param_names.push(binding);
    }

    let mrtr_param_extractions = param_extractions.clone();
    if let Some((_, ty)) = mrtr_resume_param {
        param_extractions.push(quote! {
            let #mrtr_binding: #ty = None;
        });
    }

    let is_async = input_fn.sig.asyncness.is_some();

    // Generate result conversion based on return type (supports Result<Vec<PromptMessage>, E>)
    let return_type = &input_fn.sig.output;
    let final_result_conversion = generate_final_prompt_result_conversion(return_type);
    let final_outcome_conversion = generate_final_prompt_outcome_conversion(return_type);
    if mrtr_resume_param.is_some() && final_outcome_conversion.is_none() {
        return syn::Error::new_spanned(
            &input_fn.sig.output,
            "MRTR resume input requires FinalMethodOutcome<FinalGetPromptResult>",
        )
        .to_compile_error()
        .into();
    }
    let mrtr_declaration = generate_final_mrtr_declaration(final_outcome_conversion.is_some());
    let prompt_result_conversion =
        if final_result_conversion.is_some() || final_outcome_conversion.is_some() {
            generate_final_legacy_rejection("prompt", "PromptHandler::get_final")
        } else {
            generate_prompt_result_conversion(return_type)
        };
    let execution_methods = generate_prompt_execution_methods(
        is_async,
        expects_context,
        fn_name,
        &param_names,
        &param_extractions,
        &prompt_result_conversion,
        final_result_conversion.as_ref(),
        is_async && mrtr_resume_param.is_none(),
    );
    let mrtr_outcome_methods = match (mrtr_resume_param, final_outcome_conversion.as_ref()) {
        (Some((_, ty)), Some(conversion)) => generate_prompt_mrtr_outcome_methods(
            is_async,
            expects_context,
            fn_name,
            &param_names,
            &mrtr_param_extractions,
            &mrtr_binding,
            ty,
            conversion,
        ),
        (None, _) => TokenStream2::new(),
        (Some(_), None) => unreachable!("MRTR return validation above rejects this form"),
    };

    // Generate version token
    let version_tokens = attrs
        .version
        .as_ref()
        .map_or_else(|| quote! { None }, |v| quote! { Some(#v.to_string()) });
    let icon_tokens = generated_icon_field(attrs.icon.as_deref());
    let icon_hooks = generated_icon_hooks(attrs.icon.as_deref());

    // Generate tags
    let tag_entries: Vec<TokenStream2> = attrs
        .tags
        .iter()
        .map(|tag| quote! { #tag.to_string() })
        .collect();

    let expanded = quote! {
        // Keep the original function
        #input_fn

        /// Handler for the #fn_name prompt.
        #[derive(Clone)]
        pub struct #handler_name;

        #[doc(hidden)]
        mod #impl_module {
            use super::*;
            use #core as fastmcp_core;
            use #protocol as fastmcp_protocol;
            use #server as fastmcp_server;

            impl fastmcp_server::PromptHandler for #handler_name {
                fn definition(&self) -> fastmcp_protocol::Prompt {
                    fastmcp_protocol::Prompt {
                        name: #prompt_name.to_string(),
                        description: #description_tokens,
                        arguments: vec![#(#prompt_args),*],
                        icon: #icon_tokens,
                        version: #version_tokens,
                        tags: vec![#(#tag_entries),*],
                    }
                }

                #timeout_tokens

                #icon_hooks

                #mrtr_declaration

                #execution_methods

                #mrtr_outcome_methods
            }
        }
    };

    TokenStream::from(expanded)
}

/// Derives JSON Schema for a type.
///
/// Used for generating input schemas for tools. Generates a `json_schema()` method
/// that returns the JSON Schema representation of the type.
///
/// # Example
///
/// ```ignore
/// use fastmcp_rust::JsonSchema;
///
/// #[derive(JsonSchema)]
/// struct MyToolInput {
///     /// The name of the person
///     name: String,
///     /// Optional age
///     age: Option<u32>,
///     /// List of tags
///     tags: Vec<String>,
/// }
///
/// // Generated schema:
/// // {
/// //   "type": "object",
/// //   "properties": {
/// //     "name": { "type": "string", "description": "The name of the person" },
/// //     "age": { "type": ["integer", "null"], "minimum": 0, "maximum": 4294967295, "description": "Optional age" },
/// //     "tags": { "type": "array", "items": { "type": "string" }, "description": "List of tags" }
/// //   },
/// //   "required": ["name", "tags"]
/// // }
/// ```
///
/// # Supported Types
///
/// - `String` → `"string"`; `char` → a string of exactly one codepoint
/// - Integer types → `"integer"`, with native bounds through 32 bits; wider signed
///   integers omit bounds and wider unsigned integers retain only `minimum: 0`
///   for JavaScript JSON interoperability. `isize`/`usize` follow the target width.
///   Rust deserialization still enforces each type's full native range.
/// - `f32`, `f64` → `"number"`
/// - `bool` → `"boolean"`
/// - `Option<T>` → nullable schema; built-ins keep compact type unions while
///   custom schemas retain their constraints inside `anyOf`; field not required
///   and explicit JSON `null` is treated as omitted
/// - `Vec<T>` → `"array"` with items schema
/// - `[T; N]` → `"array"` with exactly `N` items
/// - Nonempty tuples → positional arrays; `()` → `"null"`
/// - `HashMap<String, T>` → `"object"` with additionalProperties
/// - Custom types call their derived or manually implemented `json_schema()`
///
/// # Attributes
///
/// - `#[json_schema(rename = "...")]` - Rename the field in the schema
/// - `#[json_schema(skip)]` - Skip this field
/// - `#[json_schema(schema = expression)]` - Replace one field's schema with a
///   `serde_json::Value` expression evaluated in the type's module and generic
///   scope. This supports custom field wire conversions without requiring the
///   Rust field type to implement a schema provider.
///
/// Symmetric Serde `rename`, `rename_all`, `rename_all_fields`, and `skip`
/// attributes are also honored. Serde field/container defaults permit omitted
/// fields without running default functions during schema generation.
/// `deny_unknown_fields` closes named object schemas. An explicit
/// `json_schema(rename)` takes precedence over Serde names; the caller owns
/// wire parity when deliberately overriding them. Direction-specific names
/// or skips that disagree require an explicit `json_schema()` implementation.
/// Enum schemas follow Serde's external, internal (`tag`), adjacent (`tag` and
/// `content`), and `untagged` representations. Internal tagging supports named
/// and unit variants, plus newtypes containing a derived named object or a
/// String-keyed map. Key aliases and generic instantiations resolve to their
/// actual Rust type. Closed object payloads retain their unknown-field policy.
/// Map and catch-all payloads validate every additional member using the map's
/// value schema. The discriminator is reserved. Root resources, applicators,
/// and unsupported payload shapes require an explicit schema or adjacent
/// tagging. Adjacent tagging supports every payload form. Untagged
/// enums and trailing `#[serde(untagged)]` variants use `anyOf` so overlapping
/// alternatives remain valid. Enum aliases, catch-all variants, flattened
/// fields, and container/variant wire conversions require an explicit schema
/// and produce diagnostics instead of silently advertising the Rust layout.
/// Serde transparent structs preserve their one payload's schema, including
/// named wrappers, skipped local fields, and `PhantomData` markers. The same
/// field must be the payload in both wire directions. Named structs support
/// `serde(flatten)` for derived named-object fields and one final flattened
/// `HashMap<String, V>` or `BTreeMap<String, V>`. Ordinary nested references,
/// renamed fields, defaults, and nullable child fields retain their constraints.
/// Nested object flattening is supported without a following catch-all map.
/// Optional flattened fields, closed flattened objects, collisions, recursive
/// flatten expansion, and nested catch-all maps require an explicit schema.
/// Field `serde(with)`, `serialize_with`, and `deserialize_with` conversions
/// require a field schema override. The supplied schema owns all value
/// constraints, including nullability; field names, documentation, and whether
/// a property is required are still derived separately. A named `Option` field
/// with a custom deserializer is required unless Serde supplies a field or
/// container default. Overrides cannot be combined with skipped/flattened
/// fields or internally tagged newtype payloads, and are not accepted on
/// containers or variants. Object and boolean overrides use the same bounded
/// schema validation and resource/reference admission as handwritten providers.
///
/// Named-field presence follows the actual schema type through generic
/// parameters, aliases, and transparent wrappers. Accepting JSON null alone
/// never makes a field optional. Custom field deserializers still require a
/// default to permit omission. Transparent wrappers with custom converters
/// conservatively remain required unless their enclosing field has a default.
/// Conditional generic/alias skips retain the explicit-default requirement.
///
/// Recursive and repeated derived types share bounded local `$defs` in each
/// generated document. `Box`, `Rc`, `Arc`, and `Cow` retain their payload's
/// schema. Generation uses an explicit context and never global state.
/// `try_json_schema()` reports generation limits without panicking; the
/// convenience `json_schema()` method panics if those limits are exceeded.
/// Schema generation requires a `'static` type instantiation so distinct Rust
/// types are tracked by exact `TypeId`. A type with borrowed fields can use
/// `Borrowed::<'static>::json_schema()` without constructing a borrowed value.
#[proc_macro_derive(JsonSchema, attributes(json_schema, serde))]
pub fn derive_json_schema(input: TokenStream) -> TokenStream {
    let mut input = parse_macro_input!(input as syn::DeriveInput);
    let serde_json = match serde_json_crate_path() {
        Ok(path) => path,
        Err(error) => return error.to_compile_error().into(),
    };
    let protocol = match schema_protocol_crate_path() {
        Ok(path) => path,
        Err(error) => return error.to_compile_error().into(),
    };
    let schema_overrides = match lift_schema_override_expressions(&mut input) {
        Ok(overrides) => overrides,
        Err(error) => return error.to_compile_error().into(),
    };

    let name = &input.ident;
    let impl_module = format_ident!("__fastmcp_json_schema_{}", name);
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let mut schema_generics = input.generics.clone();
    schema_generics
        .make_where_clause()
        .predicates
        .push(syn::parse_quote!(Self: 'static));
    let (schema_impl_generics, _, schema_where_clause) = schema_generics.split_for_impl();
    let override_helpers = if schema_overrides.is_empty() {
        quote! {}
    } else {
        let methods = schema_overrides.iter().map(|(method, expression)| {
            quote! {
                #[doc(hidden)]
                fn #method() -> #serde_json::Value
                where
                    Self: 'static,
                {
                    #expression
                }
            }
        });
        quote! {
            // Keep expressions beside the caller type: self:: and super:: must
            // retain their original module meaning, including generic scopes.
            impl #impl_generics #name #ty_generics #where_clause {
                #(#methods)*
            }
        }
    };

    // Extract type-level doc comments for schema description
    let type_description = extract_doc_comments(&input.attrs);
    let type_desc_tokens = type_description
        .as_ref()
        .map_or_else(|| quote! { None::<&str> }, |desc| quote! { Some(#desc) });

    let serde_attrs = match SchemaSerdeAttrs::parse(&input.attrs) {
        Ok(attrs) => attrs,
        Err(error) => return error.to_compile_error().into(),
    };

    // A field type that is one of these parameters resolves through the
    // context hook rather than the inherent-provider fallback. Lifetimes and
    // const parameters never occupy a schema position.
    let generic_params: Vec<Ident> = input
        .generics
        .type_params()
        .map(|param| param.ident.clone())
        .collect();

    // Process fields based on data type
    let schema_impl = match &input.data {
        syn::Data::Struct(data_struct) => validate_struct_schema_attributes(&input.attrs, true)
            .and_then(|()| {
                generate_struct_schema(
                    data_struct,
                    &type_desc_tokens,
                    &serde_attrs,
                    &generic_params,
                )
            }),
        syn::Data::Enum(data_enum) => {
            validate_enum_schema_attributes(&input.attrs).and_then(|()| {
                generate_enum_schema(data_enum, &type_desc_tokens, &serde_attrs, &generic_params)
            })
        }
        syn::Data::Union(_) => {
            return syn::Error::new_spanned(input, "JsonSchema cannot be derived for unions")
                .to_compile_error()
                .into();
        }
    };
    let schema_impl = match schema_impl {
        Ok(schema) => schema,
        Err(error) => return error.to_compile_error().into(),
    };

    let accepts_missing_impl = if let syn::Data::Struct(data) = &input.data
        && serde_attrs.transparent
    {
        let payload = match transparent_schema_payload(data) {
            Ok(payload) => payload,
            Err(error) => return error.to_compile_error().into(),
        };
        let attrs = match SchemaSerdeAttrs::parse_with_directional_skips(&payload.attrs, true) {
            Ok(attrs) => attrs,
            Err(error) => return error.to_compile_error().into(),
        };
        // A custom converter can choose any Deserializer entry point. Its
        // missing-input behavior cannot be inferred from the output schema.
        let accepts_missing = if attrs.custom_deserializer {
            quote! { false }
        } else {
            type_accepts_missing(&payload.ty, &generic_params)
        };
        quote! {
            fn accepts_missing(
                __fastmcp_schema_context: &mut fastmcp_protocol::schema::SchemaGenerator,
            ) -> bool {
                #accepts_missing
            }
        }
    } else {
        quote! {}
    };

    let flatten_marker = if let syn::Data::Struct(data) = &input.data
        && matches!(data.fields, syn::Fields::Named(_))
        && !serde_attrs.transparent
    {
        let deny_unknown_fields = serde_attrs.deny_unknown_fields;
        let has_flatten_fields = data.fields.iter().any(|field| {
            SchemaSerdeAttrs::parse(&field.attrs).is_ok_and(|attrs| {
                attrs.flatten && !attrs.skip && !has_json_schema_attr(&field.attrs, "skip")
            })
        });
        quote! {
            impl #schema_impl_generics fastmcp_protocol::schema::FlattenableSchemaObject
                for #name #ty_generics #schema_where_clause
            {
                const DENY_UNKNOWN_FIELDS: bool = #deny_unknown_fields;
                const HAS_FLATTEN_FIELDS: bool = #has_flatten_fields;
            }
        }
    } else {
        quote! {}
    };

    let expanded = quote! {
        #override_helpers

        #[doc(hidden)]
        #[allow(non_snake_case)]
        mod #impl_module {
            use super::*;
            use #serde_json as serde_json;
            use #protocol as fastmcp_protocol;

            impl #schema_impl_generics fastmcp_protocol::schema::JsonSchemaType
                for #name #ty_generics #schema_where_clause
            {
                fn schema_body(
                    __fastmcp_schema_context: &mut fastmcp_protocol::schema::SchemaGenerator,
                ) -> serde_json::Value {
                    #schema_impl
                }

                #accepts_missing_impl
            }

            #flatten_marker

            impl #impl_generics #name #ty_generics #where_clause {
                /// Returns the JSON Schema for this type.
                ///
                /// # Panics
                ///
                /// Panics if generation exceeds the bounded schema limits.
                /// Use `try_json_schema()` to handle those errors explicitly.
                pub fn json_schema() -> serde_json::Value
                where
                    Self: 'static,
                {
                    Self::try_json_schema()
                        .expect("FastMCP JSON Schema generation exceeds generation limits")
                }

                /// Generates a standalone schema with bounded local definitions.
                pub fn try_json_schema() -> std::result::Result<
                    serde_json::Value,
                    fastmcp_protocol::schema::SchemaGenerationError,
                >
                where
                    Self: 'static,
                {
                    let mut context = fastmcp_protocol::schema::SchemaGenerator::new();
                    let root = context.subschema_for::<Self>();
                    context.finish(root)
                }
            }
        }
    };

    TokenStream::from(expanded)
}

/// Serde applies different case rules to Rust field names and enum variants.
/// In particular, acronyms are split one capital at a time in enum snake case,
/// while field snake case retains the original identifier.
#[derive(Clone, Copy)]
enum SchemaRenameRule {
    Lower,
    Upper,
    Pascal,
    Camel,
    Snake,
    ScreamingSnake,
    Kebab,
    ScreamingKebab,
}

impl SchemaRenameRule {
    fn parse(value: &str, span: Span) -> syn::Result<Self> {
        match value {
            "lowercase" => Ok(Self::Lower),
            "UPPERCASE" => Ok(Self::Upper),
            "PascalCase" => Ok(Self::Pascal),
            "camelCase" => Ok(Self::Camel),
            "snake_case" => Ok(Self::Snake),
            "SCREAMING_SNAKE_CASE" => Ok(Self::ScreamingSnake),
            "kebab-case" => Ok(Self::Kebab),
            "SCREAMING-KEBAB-CASE" => Ok(Self::ScreamingKebab),
            _ => Err(syn::Error::new(span, "unsupported serde rename case")),
        }
    }

    fn field_name(self, name: &str) -> String {
        match self {
            Self::Lower | Self::Snake => name.to_owned(),
            Self::Upper | Self::ScreamingSnake => name.to_ascii_uppercase(),
            Self::Kebab => name.replace('_', "-"),
            Self::ScreamingKebab => name.to_ascii_uppercase().replace('_', "-"),
            Self::Pascal | Self::Camel => {
                let mut result = String::new();
                let mut capitalize = true;
                for character in name.chars() {
                    if character == '_' {
                        capitalize = true;
                    } else {
                        result.push(if capitalize {
                            character.to_ascii_uppercase()
                        } else {
                            character
                        });
                        capitalize = false;
                    }
                }
                if matches!(self, Self::Camel) {
                    lowercase_schema_initial(&result)
                } else {
                    result
                }
            }
        }
    }

    fn variant_name(self, name: &str) -> String {
        match self {
            Self::Pascal => name.to_owned(),
            Self::Lower => name.to_ascii_lowercase(),
            Self::Upper => name.to_ascii_uppercase(),
            Self::Camel => lowercase_schema_initial(name),
            Self::Snake | Self::ScreamingSnake | Self::Kebab | Self::ScreamingKebab => {
                let separator = if matches!(self, Self::Kebab | Self::ScreamingKebab) {
                    '-'
                } else {
                    '_'
                };
                let uppercase = matches!(self, Self::ScreamingSnake | Self::ScreamingKebab);
                let mut result = String::new();
                for (index, character) in name.chars().enumerate() {
                    if index != 0 && character.is_uppercase() {
                        result.push(separator);
                    }
                    result.push(if character == '_' {
                        separator
                    } else if uppercase {
                        character.to_ascii_uppercase()
                    } else {
                        character.to_ascii_lowercase()
                    });
                }
                result
            }
        }
    }
}

fn lowercase_schema_initial(name: &str) -> String {
    let mut characters = name.chars();
    characters.next().map_or_else(String::new, |first| {
        let mut result = String::new();
        result.push(first.to_ascii_lowercase());
        result.push_str(characters.as_str());
        result
    })
}

fn unraw_schema_name(name: &Ident) -> String {
    let name = name.to_string();
    name.strip_prefix("r#").unwrap_or(&name).to_owned()
}

#[derive(Default)]
struct SchemaSerdeAttrs {
    rename: Option<String>,
    rename_all: Option<SchemaRenameRule>,
    rename_all_fields: Option<SchemaRenameRule>,
    default: bool,
    skip: bool,
    skip_serializing: bool,
    skip_deserializing: bool,
    skip_serializing_if: bool,
    custom_deserializer: bool,
    deny_unknown_fields: bool,
    tag: Option<String>,
    content: Option<String>,
    untagged: bool,
    transparent: bool,
    flatten: bool,
}

impl SchemaSerdeAttrs {
    fn parse(attrs: &[Attribute]) -> syn::Result<Self> {
        Self::parse_with_directional_skips(attrs, false)
    }

    fn parse_with_directional_skips(
        attrs: &[Attribute],
        allow_directional_skips: bool,
    ) -> syn::Result<Self> {
        let mut result = Self::default();
        let mut skip_serializing = false;
        let mut skip_deserializing = false;
        for attr in attrs.iter().filter(|attr| attr.path().is_ident("serde")) {
            let entries = attr.parse_args_with(
                syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated,
            )?;
            for entry in entries {
                if entry.path().is_ident("rename") {
                    result.rename = Some(symmetric_schema_serde_name(&entry)?);
                } else if entry.path().is_ident("rename_all") {
                    result.rename_all = Some(SchemaRenameRule::parse(
                        &symmetric_schema_serde_name(&entry)?,
                        entry.span(),
                    )?);
                } else if entry.path().is_ident("rename_all_fields") {
                    result.rename_all_fields = Some(SchemaRenameRule::parse(
                        &symmetric_schema_serde_name(&entry)?,
                        entry.span(),
                    )?);
                } else if entry.path().is_ident("default") {
                    result.default = true;
                } else if entry.path().is_ident("skip") {
                    result.skip = true;
                } else if entry.path().is_ident("skip_serializing") {
                    skip_serializing = true;
                } else if entry.path().is_ident("skip_deserializing") {
                    skip_deserializing = true;
                } else if entry.path().is_ident("skip_serializing_if") {
                    result.skip_serializing_if = true;
                } else if entry.path().is_ident("with") || entry.path().is_ident("deserialize_with")
                {
                    result.custom_deserializer = true;
                } else if entry.path().is_ident("deny_unknown_fields") {
                    result.deny_unknown_fields = true;
                } else if entry.path().is_ident("tag") {
                    if result.tag.is_some() {
                        return Err(syn::Error::new_spanned(entry, "duplicate serde tag"));
                    }
                    result.tag = Some(schema_serde_string(&entry)?);
                } else if entry.path().is_ident("content") {
                    if result.content.is_some() {
                        return Err(syn::Error::new_spanned(entry, "duplicate serde content"));
                    }
                    result.content = Some(schema_serde_string(&entry)?);
                } else if entry.path().is_ident("untagged") {
                    if !matches!(entry, Meta::Path(_)) || result.untagged {
                        return Err(syn::Error::new_spanned(
                            entry,
                            "expected one bare serde(untagged) attribute",
                        ));
                    }
                    result.untagged = true;
                } else if entry.path().is_ident("transparent") {
                    if !matches!(entry, Meta::Path(_)) || result.transparent {
                        return Err(syn::Error::new_spanned(
                            entry,
                            "expected one bare serde(transparent) attribute",
                        ));
                    }
                    result.transparent = true;
                } else if entry.path().is_ident("flatten") {
                    if !matches!(entry, Meta::Path(_)) || result.flatten {
                        return Err(syn::Error::new_spanned(
                            entry,
                            "expected one bare serde(flatten) attribute",
                        ));
                    }
                    result.flatten = true;
                }
            }
        }
        if !allow_directional_skips && !result.skip && skip_serializing != skip_deserializing {
            return Err(syn::Error::new_spanned(
                quote! { #(#attrs)* },
                "JsonSchema needs the same skipped fields and variants in both directions; use serde(skip) or implement json_schema() explicitly",
            ));
        }
        result.skip_serializing = result.skip || skip_serializing;
        result.skip_deserializing = result.skip || skip_deserializing;
        result.skip |= skip_serializing && skip_deserializing;
        Ok(result)
    }
}

fn schema_serde_string(meta: &Meta) -> syn::Result<String> {
    if let Meta::NameValue(value) = meta
        && let syn::Expr::Lit(value) = &value.value
        && let Lit::Str(value) = &value.lit
    {
        return Ok(value.value());
    }
    Err(syn::Error::new_spanned(
        meta,
        "expected a serde string literal",
    ))
}

/// Enum payloads must not silently keep their Rust shape when Serde replaces
/// or flattens it. These forms need an explicit schema until their wire
/// representation can be inferred without weakening validation.
fn validate_enum_schema_attributes(attrs: &[Attribute]) -> syn::Result<()> {
    validate_enum_schema_attributes_at(attrs, false)
}

fn validate_enum_schema_attributes_at(attrs: &[Attribute], field: bool) -> syn::Result<()> {
    let json_attrs = validate_schema_override_attributes(attrs, field)?;
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("serde")) {
        let entries =
            attr.parse_args_with(syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated)?;
        for entry in entries {
            if field && json_attrs.schema.is_some() && is_schema_field_converter(&entry) {
                continue;
            }
            if [
                "flatten",
                "other",
                "alias",
                "with",
                "serialize_with",
                "deserialize_with",
                "from",
                "try_from",
                "into",
                "field_identifier",
                "variant_identifier",
            ]
            .iter()
            .any(|name| entry.path().is_ident(name))
            {
                return Err(syn::Error::new_spanned(
                    entry,
                    "JsonSchema cannot infer this Serde enum representation; implement json_schema() explicitly",
                ));
            }
        }
    }
    if has_json_schema_attr(attrs, "flatten") {
        return Err(syn::Error::new_spanned(
            quote! { #(#attrs)* },
            "JsonSchema cannot infer flattened enum fields; implement json_schema() explicitly",
        ));
    }
    Ok(())
}

/// A struct schema must describe the Serde value, not an unrelated Rust
/// layout. These conversions need an explicit provider until their wire
/// shape can be inferred without losing constraints or changing acceptance.
fn validate_struct_schema_attributes(attrs: &[Attribute], container: bool) -> syn::Result<()> {
    let json_attrs = validate_schema_override_attributes(attrs, !container)?;
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("serde")) {
        let entries =
            attr.parse_args_with(syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated)?;
        for entry in entries {
            if !container && json_attrs.schema.is_some() && is_schema_field_converter(&entry) {
                continue;
            }
            if let Some(name) = [
                "alias",
                "with",
                "serialize_with",
                "deserialize_with",
                "from",
                "try_from",
                "into",
                "remote",
                "getter",
                "other",
                "field_identifier",
                "variant_identifier",
            ]
            .into_iter()
            .find(|name| entry.path().is_ident(name))
            {
                return Err(syn::Error::new_spanned(
                    entry,
                    format!(
                        "JsonSchema cannot infer serde({name}) for a struct; implement json_schema() explicitly"
                    ),
                ));
            }
            if container && entry.path().is_ident("flatten") {
                return Err(syn::Error::new_spanned(
                    entry,
                    "serde flatten belongs on a named struct field, not its container",
                ));
            }
            if !container && entry.path().is_ident("transparent") {
                return Err(syn::Error::new_spanned(
                    entry,
                    "serde transparent belongs on a struct, not its fields",
                ));
            }
        }
    }
    if has_json_schema_attr(attrs, "flatten") {
        return Err(syn::Error::new_spanned(
            quote! { #(#attrs)* },
            "JsonSchema cannot infer flattened struct fields; implement json_schema() explicitly",
        ));
    }
    Ok(())
}

/// One schema is used for both tool inputs and structured outputs. Choosing
/// either half of an asymmetric rename would reject valid values in the other.
fn symmetric_schema_serde_name(meta: &Meta) -> syn::Result<String> {
    if let Meta::NameValue(value) = meta {
        if let syn::Expr::Lit(value) = &value.value {
            if let Lit::Str(value) = &value.lit {
                return Ok(value.value());
            }
        }
    } else if let Meta::List(list) = meta {
        let entries =
            list.parse_args_with(syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated)?;
        let mut serialize = None;
        let mut deserialize = None;
        for entry in entries {
            if entry.path().is_ident("serialize") {
                serialize = Some(symmetric_schema_serde_name(&entry)?);
            } else if entry.path().is_ident("deserialize") {
                deserialize = Some(symmetric_schema_serde_name(&entry)?);
            } else {
                return Err(syn::Error::new_spanned(
                    entry,
                    "expected serialize or deserialize",
                ));
            }
        }
        if let (Some(serialize), Some(deserialize)) = (serialize, deserialize) {
            if serialize == deserialize {
                return Ok(serialize);
            }
        }
        return Err(syn::Error::new_spanned(
            meta,
            "JsonSchema needs identical serialize and deserialize names; use a shared serde rename or implement json_schema() explicitly",
        ));
    }
    Err(syn::Error::new_spanned(
        meta,
        "expected a serde name string",
    ))
}

/// Generates JSON Schema for a struct.
fn generate_struct_schema(
    data: &syn::DataStruct,
    type_desc_tokens: &TokenStream2,
    serde_attrs: &SchemaSerdeAttrs,
    generic_params: &[Ident],
) -> syn::Result<TokenStream2> {
    if serde_attrs.tag.is_some() || serde_attrs.content.is_some() || serde_attrs.untagged {
        return Err(syn::Error::new_spanned(
            data.struct_token,
            "JsonSchema supports serde tagging attributes on enums; implement json_schema() explicitly for a tagged struct",
        ));
    }
    if serde_attrs.transparent {
        return generate_transparent_struct_schema(data, type_desc_tokens, generic_params);
    }
    for field in &data.fields {
        validate_schema_override_attributes(&field.attrs, true)?;
        let attrs = SchemaSerdeAttrs::parse(&field.attrs)?;
        if !attrs.skip && !has_json_schema_attr(&field.attrs, "skip") {
            validate_struct_schema_attributes(&field.attrs, false)?;
            if attrs.flatten && !matches!(data.fields, syn::Fields::Named(_)) {
                return Err(syn::Error::new_spanned(
                    field,
                    "JsonSchema supports serde(flatten) only on named struct fields",
                ));
            }
        }
    }
    generate_fields_schema(&data.fields, type_desc_tokens, serde_attrs, generic_params)
}

fn transparent_schema_payload(data: &syn::DataStruct) -> syn::Result<&syn::Field> {
    let mut serialized = None;
    let mut deserialized = None;
    for (index, field) in data.fields.iter().enumerate() {
        let json_attrs = validate_schema_override_attributes(&field.attrs, true)?;
        let attrs = SchemaSerdeAttrs::parse_with_directional_skips(&field.attrs, true)?;
        // Match Serde's transparent field election: PhantomData never carries
        // the wire value, even without an explicit skip. Parentheses/groups do
        // not turn that marker into a payload.
        let mut ty = &field.ty;
        loop {
            match ty {
                Type::Paren(paren) => ty = &paren.elem,
                Type::Group(group) => ty = &group.elem,
                _ => break,
            }
        }
        if type_last_segment(ty).is_some_and(|segment| segment.ident == "PhantomData") {
            if json_attrs.schema.is_some() {
                return Err(syn::Error::new_spanned(
                    field,
                    "json_schema(schema) cannot be applied to a non-payload PhantomData field of a transparent struct",
                ));
            }
            continue;
        }
        let in_serialized = !attrs.skip_serializing;
        let in_deserialized = !attrs.skip_deserializing && !attrs.default;
        if !in_serialized && !in_deserialized {
            continue;
        }
        if attrs.flatten {
            return Err(syn::Error::new_spanned(
                field,
                "serde(flatten) cannot be combined with a transparent struct",
            ));
        }
        validate_struct_schema_attributes(&field.attrs, false)?;
        if has_json_schema_attr(&field.attrs, "skip") {
            return Err(syn::Error::new_spanned(
                field,
                "JsonSchema cannot skip a Serde transparent payload; use serde(skip) for local fields or implement json_schema() explicitly",
            ));
        }
        if in_serialized && serialized.replace((index, field)).is_some()
            || in_deserialized && deserialized.replace((index, field)).is_some()
        {
            return Err(syn::Error::new_spanned(
                field,
                "JsonSchema serde(transparent) requires exactly one payload in each wire direction",
            ));
        }
    }
    let (Some((serialized_index, payload)), Some((deserialized_index, _))) =
        (serialized, deserialized)
    else {
        return Err(syn::Error::new_spanned(
            data.struct_token,
            "JsonSchema serde(transparent) requires one non-skipped payload without a serde default",
        ));
    };
    if serialized_index != deserialized_index {
        return Err(syn::Error::new_spanned(
            data.struct_token,
            "JsonSchema serde(transparent) requires the same payload in both wire directions; implement json_schema() explicitly",
        ));
    }
    Ok(payload)
}

fn generate_transparent_struct_schema(
    data: &syn::DataStruct,
    type_desc_tokens: &TokenStream2,
    generic_params: &[Ident],
) -> syn::Result<TokenStream2> {
    let payload = transparent_schema_payload(data)?;
    let payload_schema = field_to_json_schema(payload, generic_params)?;
    Ok(quote! {
        {
            let mut schema = #payload_schema;
            if let Some(desc) = #type_desc_tokens {
                if let Some(obj) = schema.as_object_mut() {
                    obj.insert("description".to_string(), serde_json::json!(desc));
                }
            }
            schema
        }
    })
}

fn schema_field_name(
    field: &syn::Field,
    attrs: &SchemaSerdeAttrs,
    parent: &SchemaSerdeAttrs,
) -> String {
    let field_name = field.ident.as_ref().expect("named schema field");
    get_json_schema_rename(&field.attrs).unwrap_or_else(|| {
        attrs.rename.clone().unwrap_or_else(|| {
            parent.rename_all.map_or_else(
                || unraw_schema_name(field_name),
                |rule| rule.field_name(&unraw_schema_name(field_name)),
            )
        })
    })
}

enum SchemaFlattenType<'a> {
    Object(&'a Type),
    Map { key: &'a Type, value: &'a Type },
}

/// The catch-all profile is deliberately syntactic: a named alias is an object
/// only when its resolved type implements the derived object-shape marker.
fn schema_flatten_type(ty: &Type) -> syn::Result<SchemaFlattenType<'_>> {
    match ty {
        Type::Paren(paren) => return schema_flatten_type(&paren.elem),
        Type::Group(group) => return schema_flatten_type(&group.elem),
        _ => {}
    }
    let Type::Path(path) = ty else {
        return Err(syn::Error::new_spanned(
            ty,
            "serde(flatten) requires a derived named object or a String-keyed map",
        ));
    };
    if !is_builtin_schema_path(path) {
        return Ok(SchemaFlattenType::Object(ty));
    }
    let segment = path.path.segments.last().expect("nonempty type path");
    match segment.ident.to_string().as_str() {
        "Box" | "Rc" | "Arc" | "Cow" => {
            if let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments
                && let Some(inner) = arguments.args.iter().find_map(|argument| match argument {
                    syn::GenericArgument::Type(inner) => Some(inner),
                    _ => None,
                })
            {
                return schema_flatten_type(inner);
            }
            Err(syn::Error::new_spanned(
                ty,
                "flattened wrappers require a payload type",
            ))
        }
        "Option" => Err(syn::Error::new_spanned(
            ty,
            "optional serde(flatten) fields require an explicit schema; implement json_schema() explicitly (optional fields inside a flattened object are supported)",
        )),
        "HashMap" | "BTreeMap" => {
            if let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments {
                let mut types = arguments.args.iter().filter_map(|argument| match argument {
                    syn::GenericArgument::Type(inner) => Some(inner),
                    _ => None,
                });
                if let (Some(key), Some(value)) = (types.next(), types.next()) {
                    return Ok(SchemaFlattenType::Map { key, value });
                }
            }
            Err(syn::Error::new_spanned(
                ty,
                "flattened HashMap and BTreeMap fields require String keys and a value type",
            ))
        }
        "String" | "str" | "char" | "bool" | "i8" | "i16" | "i32" | "i64" | "i128" | "isize"
        | "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "f32" | "f64" | "Vec" | "HashSet"
        | "BTreeSet" | "Value" => Err(syn::Error::new_spanned(
            ty,
            "serde(flatten) requires a derived named object or a String-keyed map",
        )),
        _ => Ok(SchemaFlattenType::Object(ty)),
    }
}

/// Shares field constraints between structs and enum payloads.
fn generate_fields_schema(
    fields: &syn::Fields,
    type_desc_tokens: &TokenStream2,
    serde_attrs: &SchemaSerdeAttrs,
    generic_params: &[Ident],
) -> syn::Result<TokenStream2> {
    let schema = match fields {
        syn::Fields::Named(fields) => {
            let mut property_entries = Vec::new();
            let mut required_fields = Vec::new();
            let mut composed_properties = Vec::new();
            let mut flattened_fields = Vec::new();
            let mut catch_all_seen = false;

            for field in &fields.named {
                validate_schema_override_attributes(&field.attrs, true)?;
                let field_attrs = SchemaSerdeAttrs::parse(&field.attrs)?;
                // Check for skip attribute
                if has_json_schema_attr(&field.attrs, "skip") || field_attrs.skip {
                    continue;
                }

                if field_attrs.flatten {
                    if serde_attrs.deny_unknown_fields {
                        return Err(syn::Error::new_spanned(
                            field,
                            "serde(flatten) cannot be combined with deny_unknown_fields; use an explicit schema",
                        ));
                    }
                    if field_attrs.default || field_attrs.skip_serializing_if {
                        return Err(syn::Error::new_spanned(
                            field,
                            "defaulted or conditionally skipped serde(flatten) fields require an explicit schema",
                        ));
                    }
                    if field_attrs.rename.is_some()
                        || get_json_schema_rename(&field.attrs).is_some()
                    {
                        return Err(syn::Error::new_spanned(
                            field,
                            "a flattened field has no property name to rename; rename its inner fields instead",
                        ));
                    }
                    if catch_all_seen {
                        return Err(syn::Error::new_spanned(
                            field,
                            "only one catch-all map is supported and it must be the final serde(flatten) field",
                        ));
                    }
                    match schema_flatten_type(&field.ty)? {
                        SchemaFlattenType::Object(ty) => flattened_fields.push(quote! {
                            object.flatten::<#ty>(__fastmcp_schema_context);
                        }),
                        SchemaFlattenType::Map { key, value } => {
                            catch_all_seen = true;
                            let schema = type_to_json_schema(value, generic_params);
                            flattened_fields.push(quote! {
                                let value_schema = __fastmcp_schema_context.string_map_value_schema::<#key>(
                                    |__fastmcp_schema_context| #schema,
                                );
                                object.catch_all(__fastmcp_schema_context, value_schema);
                            });
                        }
                    }
                    continue;
                }

                // Check for rename attribute
                let schema_name = schema_field_name(field, &field_attrs, serde_attrs);

                // Get field doc comment
                let field_doc = extract_doc_comments(&field.attrs);

                // Generate schema for this field's type
                let field_type = &field.ty;
                let statically_optional = (is_option_type(field_type)
                    && !field_attrs.custom_deserializer)
                    || field_attrs.default
                    || serde_attrs.default;
                // Keep the existing compile-time boundary for arbitrary skip
                // predicates: generic/aliased conditional skips still need an
                // explicit default or an authored schema.
                if field_attrs.skip_serializing_if && !statically_optional {
                    return Err(syn::Error::new_spanned(
                        field,
                        "JsonSchema cannot represent skip_serializing_if on a required field; add a matching serde default or implement json_schema() explicitly",
                    ));
                }

                // Generate the base schema
                let field_schema = field_to_json_schema(field, generic_params)?;

                // Add description if available
                let property_value = if let Some(desc) = &field_doc {
                    quote! {
                        {
                            let mut schema = #field_schema;
                            if let Some(obj) = schema.as_object_mut() {
                                obj.insert("description".to_string(), serde_json::json!(#desc));
                            }
                            schema
                        }
                    }
                } else {
                    field_schema
                };

                property_entries.push(quote! {
                    (#schema_name.to_string(), #property_value)
                });
                let required = if field_attrs.default || serde_attrs.default {
                    quote! { false }
                } else if field_attrs.custom_deserializer {
                    quote! { true }
                } else {
                    let accepts_missing = type_accepts_missing(field_type, generic_params);
                    quote! { !(#accepts_missing) }
                };
                composed_properties.push(quote! {
                    let property_schema = #property_value;
                    let required = #required;
                    object.property(__fastmcp_schema_context, #schema_name, property_schema, required);
                });
                required_fields.push(quote! { (#schema_name, #required) });
            }

            if !flattened_fields.is_empty() {
                return Ok(quote! {
                    {
                        let mut object = fastmcp_protocol::schema::FlattenedObjectSchema::new();
                        #(#composed_properties)*
                        #(#flattened_fields)*
                        let mut schema = object.finish();
                        if let Some(desc) = #type_desc_tokens {
                            schema["description"] = serde_json::json!(desc);
                        }
                        schema
                    }
                });
            }

            let deny_unknown_fields = serde_attrs.deny_unknown_fields;
            quote! {
                {
                    let properties: std::collections::BTreeMap<std::string::String, serde_json::Value> = vec![
                        #(#property_entries),*
                    ].into_iter().collect();

                    let required: std::vec::Vec<(&str, bool)> = vec![#(#required_fields),*];
                    let required: std::vec::Vec<std::string::String> = required
                        .into_iter()
                        .filter(|(_, required)| *required)
                        .map(|(name, _)| name.to_string())
                        .collect();

                    let mut schema = serde_json::json!({
                        "type": "object",
                        "properties": properties,
                        "required": required,
                    });

                    if #deny_unknown_fields {
                        schema["additionalProperties"] = serde_json::json!(false);
                    }

                    // Add description if available
                    if let Some(desc) = #type_desc_tokens {
                        if let Some(obj) = schema.as_object_mut() {
                            obj.insert("description".to_string(), serde_json::json!(desc));
                        }
                    }

                    schema
                }
            }
        }
        syn::Fields::Unnamed(fields) => {
            let mut item_schemas = Vec::new();
            let mut min_items = 0;
            for field in &fields.unnamed {
                validate_schema_override_attributes(&field.attrs, true)?;
                let field_attrs = SchemaSerdeAttrs::parse(&field.attrs)?;
                if field_attrs.skip || has_json_schema_attr(&field.attrs, "skip") {
                    if fields.unnamed.len() == 1 {
                        return Err(syn::Error::new_spanned(
                            field,
                            "JsonSchema cannot infer a skipped newtype payload; implement json_schema() explicitly",
                        ));
                    }
                    continue;
                }
                if field_attrs.skip_serializing_if {
                    return Err(syn::Error::new_spanned(
                        field,
                        "JsonSchema cannot represent conditional tuple positions; implement json_schema() explicitly",
                    ));
                }
                item_schemas.push(field_to_json_schema(field, generic_params)?);
                if !field_attrs.default && !serde_attrs.default {
                    min_items = item_schemas.len();
                }
            }
            if item_schemas.is_empty() {
                // Draft 2020-12 requires a nonempty prefixItems array when
                // present; an empty tuple is bounded without that keyword.
                quote! { serde_json::json!({ "type": "array", "maxItems": 0 }) }
            } else if fields.unnamed.len() == 1 {
                // Newtype pattern - just use inner type's schema
                let inner_schema = &item_schemas[0];
                quote! { #inner_schema }
            } else {
                // Multiple fields - tuple represented as array with prefixItems
                let num_items = item_schemas.len();
                quote! {
                    {
                        let items: std::vec::Vec<serde_json::Value> = vec![#(#item_schemas),*];
                        serde_json::json!({
                            "type": "array",
                            "prefixItems": items,
                            "minItems": #min_items,
                            "maxItems": #num_items,
                        })
                    }
                }
            }
        }
        syn::Fields::Unit => {
            // Unit struct - null type
            quote! { serde_json::json!({ "type": "null" }) }
        }
    };
    Ok(schema)
}

#[derive(Clone, Copy)]
enum SchemaEnumRepresentation<'a> {
    External,
    Internal { tag: &'a str },
    Adjacent { tag: &'a str, content: &'a str },
    Untagged,
}

/// Generates JSON Schema for an enum using its actual Serde representation.
fn generate_enum_schema(
    data: &syn::DataEnum,
    type_desc_tokens: &TokenStream2,
    serde_attrs: &SchemaSerdeAttrs,
    generic_params: &[Ident],
) -> syn::Result<TokenStream2> {
    if serde_attrs.transparent {
        return Err(syn::Error::new_spanned(
            data.enum_token,
            "serde transparent is supported on structs, not enums",
        ));
    }
    let representation = match (
        serde_attrs.tag.as_deref(),
        serde_attrs.content.as_deref(),
        serde_attrs.untagged,
    ) {
        (None, None, false) => SchemaEnumRepresentation::External,
        (None, None, true) => SchemaEnumRepresentation::Untagged,
        (Some(tag), None, false) => SchemaEnumRepresentation::Internal { tag },
        (Some(tag), Some(content), false) if tag != content => {
            SchemaEnumRepresentation::Adjacent { tag, content }
        }
        (Some(_), Some(_), false) => {
            return Err(syn::Error::new_spanned(
                data.enum_token,
                "serde tag and content keys must differ",
            ));
        }
        (None, Some(_), false) => {
            return Err(syn::Error::new_spanned(
                data.enum_token,
                "serde content requires a tag key",
            ));
        }
        (_, _, true) => {
            return Err(syn::Error::new_spanned(
                data.enum_token,
                "serde untagged cannot be combined with tag or content",
            ));
        }
    };
    let variants = data
        .variants
        .iter()
        .map(|variant| {
            let json_attrs = validate_schema_override_attributes(&variant.attrs, false)?;
            let serde_attrs = SchemaSerdeAttrs::parse(&variant.attrs)?;
            for field in &variant.fields {
                let field_attrs = validate_schema_override_attributes(&field.attrs, true)?;
                if (json_attrs.skip || serde_attrs.skip) && field_attrs.schema.is_some() {
                    return Err(syn::Error::new_spanned(
                        field,
                        "json_schema(schema) cannot be applied to a field of a skipped variant",
                    ));
                }
            }
            Ok((variant, serde_attrs))
        })
        .collect::<syn::Result<Vec<_>>>()?;
    let variants: Vec<_> = variants
        .into_iter()
        .filter(|(variant, attrs)| !attrs.skip && !has_json_schema_attr(&variant.attrs, "skip"))
        .collect();
    if variants.is_empty() {
        return Ok(quote! { serde_json::json!({ "not": {} }) });
    }
    let variant_name = |variant: &syn::Variant, attrs: &SchemaSerdeAttrs| {
        get_json_schema_rename(&variant.attrs).unwrap_or_else(|| {
            attrs.rename.clone().unwrap_or_else(|| {
                serde_attrs.rename_all.map_or_else(
                    || unraw_schema_name(&variant.ident),
                    |rule| rule.variant_name(&unraw_schema_name(&variant.ident)),
                )
            })
        })
    };
    let mut untagged_seen = false;
    let mut tagged_names = std::collections::BTreeSet::new();
    for (variant, attrs) in &variants {
        validate_enum_schema_attributes(&variant.attrs)?;
        if attrs.tag.is_some() || attrs.content.is_some() {
            return Err(syn::Error::new_spanned(
                variant,
                "serde tag and content belong on the enum, not its variants",
            ));
        }
        if !serde_attrs.untagged {
            if !attrs.untagged && untagged_seen {
                return Err(syn::Error::new_spanned(
                    variant,
                    "serde untagged variants must appear after all tagged variants",
                ));
            }
            untagged_seen |= attrs.untagged;
            if !attrs.untagged && !tagged_names.insert(variant_name(variant, attrs)) {
                return Err(syn::Error::new_spanned(
                    variant,
                    "JsonSchema requires distinct tagged variant names; implement json_schema() explicitly for ambiguous tags",
                ));
            }
        }
        for field in &variant.fields {
            let field_attrs = SchemaSerdeAttrs::parse(&field.attrs)?;
            if !field_attrs.skip && !has_json_schema_attr(&field.attrs, "skip") {
                validate_enum_schema_attributes_at(&field.attrs, true)?;
                if field_attrs.tag.is_some()
                    || field_attrs.content.is_some()
                    || field_attrs.untagged
                {
                    return Err(syn::Error::new_spanned(
                        field,
                        "serde enum representation attributes cannot be applied to fields",
                    ));
                }
            }
        }
    }

    // Only ordinary external unit variants use Serde's string enum encoding.
    let all_unit = variants
        .iter()
        .all(|(variant, _)| matches!(variant.fields, syn::Fields::Unit));

    let schema = if all_unit
        && matches!(representation, SchemaEnumRepresentation::External)
        && !untagged_seen
    {
        // Simple string enum
        let variant_names: Vec<String> = variants
            .iter()
            .map(|(variant, attrs)| variant_name(variant, attrs))
            .collect();

        quote! {
            {
                let mut schema = serde_json::json!({
                    "type": "string",
                    "enum": [#(#variant_names),*]
                });

                if let Some(desc) = #type_desc_tokens {
                    if let Some(obj) = schema.as_object_mut() {
                        obj.insert("description".to_string(), serde_json::json!(desc));
                    }
                }

                schema
            }
        }
    } else {
        let variant_schemas = variants
            .iter()
            .map(|(variant, attrs)| {
                let variant_name = variant_name(variant, attrs);
                let payload_attrs = SchemaSerdeAttrs {
                    rename_all: attrs.rename_all.or(serde_attrs.rename_all_fields),
                    deny_unknown_fields: serde_attrs.deny_unknown_fields,
                    ..SchemaSerdeAttrs::default()
                };
                let representation = if attrs.untagged {
                    SchemaEnumRepresentation::Untagged
                } else {
                    representation
                };
                generate_enum_variant_schema(
                    variant,
                    &variant_name,
                    &payload_attrs,
                    representation,
                    generic_params,
                )
            })
            .collect::<syn::Result<Vec<_>>>()?;

        // Untagged alternatives may overlap: Serde accepts the first matching
        // variant, so requiring exactly one matching schema would reject valid
        // values (including overlapping numeric and unit variants).
        let combination = if serde_attrs.untagged || untagged_seen {
            "anyOf"
        } else {
            "oneOf"
        };
        quote! {
            {
                let variants: std::vec::Vec<serde_json::Value> = vec![#(#variant_schemas),*];
                let mut schema = serde_json::json!({
                    #combination: variants
                });

                if let Some(desc) = #type_desc_tokens {
                    if let Some(obj) = schema.as_object_mut() {
                        obj.insert("description".to_string(), serde_json::json!(desc));
                    }
                }

                schema
            }
        }
    };
    Ok(schema)
}

fn generate_enum_variant_schema(
    variant: &syn::Variant,
    name: &str,
    payload_attrs: &SchemaSerdeAttrs,
    representation: SchemaEnumRepresentation<'_>,
    generic_params: &[Ident],
) -> syn::Result<TokenStream2> {
    let fields = &variant.fields;
    if let SchemaEnumRepresentation::Internal { tag } = representation {
        return match fields {
            syn::Fields::Unnamed(fields) if fields.unnamed.len() == 1 => {
                let field = &fields.unnamed[0];
                let attrs = SchemaSerdeAttrs::parse(&field.attrs)?;
                if SchemaJsonAttrs::parse(&field.attrs)?.schema.is_some() {
                    return Err(syn::Error::new_spanned(
                        field,
                        "json_schema(schema) cannot replace an internally tagged newtype payload; use adjacent tagging or implement json_schema() explicitly",
                    ));
                }
                if payload_attrs.deny_unknown_fields {
                    return Err(syn::Error::new_spanned(
                        variant,
                        "internally tagged newtype enums with deny_unknown_fields require an explicit schema; implement json_schema() explicitly",
                    ));
                }
                if attrs.skip
                    || attrs.default
                    || attrs.skip_serializing_if
                    || has_json_schema_attr(&field.attrs, "skip")
                {
                    return Err(syn::Error::new_spanned(
                        field,
                        "internally tagged newtype payloads cannot be skipped, defaulted, or conditionally omitted; implement json_schema() explicitly",
                    ));
                }
                match schema_flatten_type(&field.ty) {
                    Ok(SchemaFlattenType::Object(payload)) => Ok(quote! {
                        fastmcp_protocol::schema::FlattenedObjectSchema::internally_tagged::<#payload>(
                            __fastmcp_schema_context, #tag, #name,
                        )
                    }),
                    Ok(SchemaFlattenType::Map { key, value }) => {
                        let schema = type_to_json_schema(value, generic_params);
                        Ok(quote! {{
                            let value_schema = __fastmcp_schema_context.string_map_value_schema::<#key>(
                                |__fastmcp_schema_context| #schema,
                            );
                            fastmcp_protocol::schema::FlattenedObjectSchema::internally_tagged_map(
                                __fastmcp_schema_context, #tag, #name, value_schema,
                            )
                        }})
                    }
                    Err(_) => Err(syn::Error::new_spanned(
                        field,
                        "internally tagged newtype schemas require a derived named-object payload or a String-keyed map; use adjacent tagging or implement json_schema() explicitly",
                    )),
                }
            }
            syn::Fields::Unnamed(_) => Err(syn::Error::new_spanned(
                variant,
                "internally tagged tuple variants require adjacent tagging or an explicit schema; implement json_schema() explicitly",
            )),
            syn::Fields::Unit => Ok(quote! {
                // Serde's internally tagged unit visitor ignores extra members,
                // including when deny_unknown_fields closes named variants.
                serde_json::json!({
                    "type": "object",
                    "properties": { #tag: { "type": "string", "const": #name } },
                    "required": [#tag]
                })
            }),
            syn::Fields::Named(named) => {
                for field in &named.named {
                    let attrs = SchemaSerdeAttrs::parse(&field.attrs)?;
                    if !attrs.skip
                        && !has_json_schema_attr(&field.attrs, "skip")
                        && schema_field_name(field, &attrs, payload_attrs) == tag
                    {
                        return Err(syn::Error::new_spanned(
                            field,
                            "an internally tagged field name conflicts with the serde tag key",
                        ));
                    }
                }
                let payload = generate_fields_schema(
                    fields,
                    &quote! { None::<&str> },
                    payload_attrs,
                    generic_params,
                )?;
                Ok(quote! {
                    {
                        let mut schema = #payload;
                        schema["properties"][#tag] = serde_json::json!({
                            "type": "string", "const": #name
                        });
                        schema["required"].as_array_mut()
                            .expect("named variant schema has required fields")
                            .push(serde_json::json!(#tag));
                        schema
                    }
                })
            }
        };
    }

    let payload = generate_fields_schema(
        fields,
        &quote! { None::<&str> },
        payload_attrs,
        generic_params,
    )?;
    match representation {
        SchemaEnumRepresentation::Untagged => Ok(payload),
        SchemaEnumRepresentation::External => {
            if matches!(fields, syn::Fields::Unit) {
                Ok(quote! { serde_json::json!({ "type": "string", "const": #name }) })
            } else {
                Ok(quote! {
                    serde_json::json!({
                        "type": "object",
                        "properties": { #name: (#payload) },
                        "required": [#name],
                        "additionalProperties": false
                    })
                })
            }
        }
        SchemaEnumRepresentation::Adjacent { tag, content } => {
            // Serde uses missing_field on an adjacent newtype's actual
            // payload, including aliases and transparent wrappers. Field
            // converters apply only when the content member is present.
            let content_optional = match fields {
                syn::Fields::Unit => quote! { true },
                syn::Fields::Unnamed(fields) if fields.unnamed.len() == 1 => {
                    type_accepts_missing(&fields.unnamed[0].ty, generic_params)
                }
                _ => quote! { false },
            };
            let deny_unknown_fields = payload_attrs.deny_unknown_fields;
            Ok(quote! {
                {
                    let required = if #content_optional {
                        vec![#tag]
                    } else {
                        vec![#tag, #content]
                    };
                    let mut schema = serde_json::json!({
                        "type": "object",
                        "properties": {
                            #tag: { "type": "string", "const": #name },
                            #content: (#payload)
                        },
                        "required": required
                    });
                    if #deny_unknown_fields {
                        schema["additionalProperties"] = serde_json::json!(false);
                    }
                    schema
                }
            })
        }
        SchemaEnumRepresentation::Internal { .. } => {
            unreachable!("handled before payload generation")
        }
    }
}

#[derive(Default)]
struct SchemaJsonAttrs {
    rename: Option<String>,
    skip: bool,
    flatten: bool,
    schema: Option<syn::Expr>,
}

impl SchemaJsonAttrs {
    fn parse(attrs: &[Attribute]) -> syn::Result<Self> {
        let mut result = Self::default();
        for attr in attrs
            .iter()
            .filter(|attr| attr.path().is_ident("json_schema"))
        {
            let entries = attr.parse_args_with(
                syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated,
            )?;
            if entries.is_empty() {
                return Err(syn::Error::new_spanned(
                    attr,
                    "expected a json_schema attribute argument",
                ));
            }
            for entry in entries {
                if entry.path().is_ident("schema") {
                    if result.schema.is_some() {
                        return Err(syn::Error::new_spanned(
                            entry,
                            "duplicate json_schema(schema) override",
                        ));
                    }
                    let Meta::NameValue(value) = entry else {
                        return Err(syn::Error::new_spanned(
                            entry,
                            "expected json_schema(schema = <serde_json::Value expression>)",
                        ));
                    };
                    result.schema = Some(value.value);
                } else if entry.path().is_ident("rename") {
                    if result.rename.is_some() {
                        return Err(syn::Error::new_spanned(
                            entry,
                            "duplicate json_schema(rename) attribute",
                        ));
                    }
                    if let Meta::NameValue(value) = &entry
                        && let syn::Expr::Lit(value) = &value.value
                        && let Lit::Str(value) = &value.lit
                    {
                        result.rename = Some(value.value());
                    } else {
                        return Err(syn::Error::new_spanned(
                            entry,
                            "expected json_schema(rename = \"name\")",
                        ));
                    }
                } else if entry.path().is_ident("skip") {
                    if !matches!(entry, Meta::Path(_)) || result.skip {
                        return Err(syn::Error::new_spanned(
                            entry,
                            "expected one bare json_schema(skip) attribute",
                        ));
                    }
                    result.skip = true;
                } else if entry.path().is_ident("flatten") {
                    // Retain the existing actionable unsupported-flatten
                    // diagnostic instead of treating it as an unknown option.
                    if !matches!(entry, Meta::Path(_)) || result.flatten {
                        return Err(syn::Error::new_spanned(
                            entry,
                            "expected one bare json_schema(flatten) attribute",
                        ));
                    }
                    result.flatten = true;
                } else {
                    return Err(syn::Error::new_spanned(
                        entry,
                        "unsupported json_schema attribute; expected rename, skip, or schema",
                    ));
                }
            }
        }
        Ok(result)
    }
}

fn is_schema_field_converter(entry: &Meta) -> bool {
    ["with", "serialize_with", "deserialize_with"]
        .iter()
        .any(|name| entry.path().is_ident(name))
}

/// An override replaces one wire value, never field election or object
/// composition. Reject combinations that would otherwise ignore the value.
fn validate_schema_override_attributes(
    attrs: &[Attribute],
    field: bool,
) -> syn::Result<SchemaJsonAttrs> {
    let json_attrs = SchemaJsonAttrs::parse(attrs)?;
    let Some(schema) = &json_attrs.schema else {
        return Ok(json_attrs);
    };
    if !field {
        return Err(syn::Error::new_spanned(
            schema,
            "json_schema(schema) overrides are supported only on fields, not containers or variants",
        ));
    }
    if json_attrs.skip {
        return Err(syn::Error::new_spanned(
            schema,
            "json_schema(schema) cannot be combined with a skipped field",
        ));
    }
    if json_attrs.flatten {
        return Err(syn::Error::new_spanned(
            schema,
            "json_schema(schema) cannot be combined with a flattened field",
        ));
    }
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("serde")) {
        let entries =
            attr.parse_args_with(syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated)?;
        for entry in entries {
            if ["skip", "skip_serializing", "skip_deserializing"]
                .iter()
                .any(|name| entry.path().is_ident(name))
            {
                return Err(syn::Error::new_spanned(
                    entry,
                    "json_schema(schema) cannot be combined with a skipped field",
                ));
            }
            if entry.path().is_ident("flatten") {
                return Err(syn::Error::new_spanned(
                    entry,
                    "json_schema(schema) cannot be combined with a flattened field",
                ));
            }
        }
    }
    Ok(json_attrs)
}

/// Move user expressions into caller-scope inherent methods. Generated schema
/// bodies live in a child module, where a raw self:: or super:: path would refer
/// to a different module. Rewriting only the parsed helper attribute leaves
/// Serde's original field definition and deserialization untouched.
fn lift_schema_override_expressions(
    input: &mut syn::DeriveInput,
) -> syn::Result<Vec<(Ident, syn::Expr)>> {
    validate_schema_override_attributes(&input.attrs, false)?;
    let mut overrides = Vec::new();
    match &mut input.data {
        syn::Data::Struct(data) => {
            for field in &mut data.fields {
                lift_field_schema_override(field, &mut overrides)?;
            }
        }
        syn::Data::Enum(data) => {
            for variant in &mut data.variants {
                let json_attrs = validate_schema_override_attributes(&variant.attrs, false)?;
                let serde_attrs = SchemaSerdeAttrs::parse(&variant.attrs)?;
                for field in &mut variant.fields {
                    if (json_attrs.skip || serde_attrs.skip)
                        && SchemaJsonAttrs::parse(&field.attrs)?.schema.is_some()
                    {
                        return Err(syn::Error::new_spanned(
                            field,
                            "json_schema(schema) cannot be applied to a field of a skipped variant",
                        ));
                    }
                    lift_field_schema_override(field, &mut overrides)?;
                }
            }
        }
        syn::Data::Union(_) => {}
    }
    Ok(overrides)
}

fn lift_field_schema_override(
    field: &mut syn::Field,
    overrides: &mut Vec<(Ident, syn::Expr)>,
) -> syn::Result<()> {
    if validate_schema_override_attributes(&field.attrs, true)?
        .schema
        .is_none()
    {
        return Ok(());
    }
    let method = format_ident!("__fastmcp_schema_override_{}", overrides.len());
    for attr in field
        .attrs
        .iter_mut()
        .filter(|attr| attr.path().is_ident("json_schema"))
    {
        let mut entries =
            attr.parse_args_with(syn::punctuated::Punctuated::<Meta, Token![,]>::parse_terminated)?;
        for entry in &mut entries {
            if let Meta::NameValue(value) = entry
                && value.path.is_ident("schema")
            {
                let expression =
                    std::mem::replace(&mut value.value, syn::parse_quote! { Self::#method() });
                overrides.push((method.clone(), expression));
            }
        }
        if let Meta::List(list) = &mut attr.meta {
            list.tokens = quote! { #entries };
        }
    }
    Ok(())
}

fn field_to_json_schema(field: &syn::Field, generic_params: &[Ident]) -> syn::Result<TokenStream2> {
    let attrs = SchemaJsonAttrs::parse(&field.attrs)?;
    Ok(if let Some(schema) = attrs.schema {
        quote! { __fastmcp_schema_context.inline_schema(#schema) }
    } else {
        type_to_json_schema(&field.ty, generic_params)
    })
}

/// Attribute syntax and placement are checked before these read-only lookups.
fn has_json_schema_attr(attrs: &[Attribute], attr_name: &str) -> bool {
    SchemaJsonAttrs::parse(attrs).is_ok_and(|attrs| match attr_name {
        "skip" => attrs.skip,
        "flatten" => attrs.flatten,
        _ => false,
    })
}

fn get_json_schema_rename(attrs: &[Attribute]) -> Option<String> {
    SchemaJsonAttrs::parse(attrs).ok()?.rename
}

#[cfg(test)]
mod serde_schema_tests {
    use super::{
        SchemaJsonAttrs, SchemaRenameRule, SchemaSerdeAttrs, generate_enum_schema,
        generate_struct_schema, validate_enum_schema_attributes, validate_struct_schema_attributes,
    };

    #[test]
    fn schema_override_attributes_reject_malformed_and_duplicate_arguments() {
        for attributes in [
            vec![syn::parse_quote! { #[json_schema] }],
            vec![syn::parse_quote! { #[json_schema()] }],
            vec![syn::parse_quote! { #[json_schema(schema)] }],
            vec![syn::parse_quote! { #[json_schema(schema(value))] }],
            vec![syn::parse_quote! { #[json_schema(schema =)] }],
            vec![syn::parse_quote! { #[json_schema(schema = first(), schema = second())] }],
            vec![
                syn::parse_quote! { #[json_schema(schema = first())] },
                syn::parse_quote! { #[json_schema(schema = second())] },
            ],
            vec![syn::parse_quote! { #[json_schema(scehma = value())] }],
            vec![syn::parse_quote! { #[json_schema(rename = 7, schema = value())] }],
            vec![syn::parse_quote! { #[json_schema(skip = true, schema = value())] }],
        ] {
            assert!(
                SchemaJsonAttrs::parse(&attributes).is_err(),
                "malformed schema attributes must not be ignored"
            );
        }
        let attributes: Vec<syn::Attribute> = vec![syn::parse_quote! {
            #[json_schema(rename = "wire_name", schema = self::provider::<T, N>())]
        }];
        let parsed = SchemaJsonAttrs::parse(&attributes).expect("expression and rename supported");
        assert_eq!(parsed.rename.as_deref(), Some("wire_name"));
        assert!(parsed.schema.is_some());
    }

    #[test]
    fn schema_override_struct_placement_and_composition_are_explicit() {
        for (input, expected) in [
            (
                syn::parse_quote! {
                    #[json_schema(schema = supplied())] struct Invalid { value: u64 }
                },
                "only on fields, not containers or variants",
            ),
            (
                syn::parse_quote! {
                    struct Invalid { #[json_schema(skip, schema = supplied())] value: u64 }
                },
                "cannot be combined with a skipped field",
            ),
            (
                syn::parse_quote! {
                    struct Invalid {
                        #[serde(skip)] #[json_schema(schema = supplied())] value: u64
                    }
                },
                "cannot be combined with a skipped field",
            ),
            (
                syn::parse_quote! {
                    struct Invalid {
                        #[serde(flatten)] #[json_schema(schema = supplied())] value: Payload
                    }
                },
                "cannot be combined with a flattened field",
            ),
            (
                syn::parse_quote! {
                    #[serde(transparent)] struct Invalid {
                        value: String,
                        #[json_schema(schema = supplied())] marker: std::marker::PhantomData<u8>,
                    }
                },
                "non-payload PhantomData field",
            ),
            (
                syn::parse_quote! {
                    struct Invalid {
                        #[serde(alias = "alternate")] #[json_schema(schema = supplied())] value: u64
                    }
                },
                "cannot infer serde(alias)",
            ),
            (
                syn::parse_quote! {
                    struct Invalid {
                        #[serde(rename(serialize = "out", deserialize = "in"))]
                        #[json_schema(schema = supplied())] value: u64
                    }
                },
                "identical serialize and deserialize names",
            ),
        ] {
            let error = struct_representation_error(input);
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn schema_override_enum_placement_and_composition_are_explicit() {
        for (input, expected) in [
            (
                syn::parse_quote! {
                    #[json_schema(schema = supplied())] enum Invalid { Value(u64) }
                },
                "only on fields, not containers or variants",
            ),
            (
                syn::parse_quote! {
                    enum Invalid { #[json_schema(schema = supplied())] Value(u64) }
                },
                "only on fields, not containers or variants",
            ),
            (
                syn::parse_quote! {
                    enum Invalid {
                        #[serde(skip)] #[json_schema(schema = supplied())] Hidden(u64),
                        Visible,
                    }
                },
                "only on fields, not containers or variants",
            ),
            (
                syn::parse_quote! {
                    enum Invalid {
                        #[serde(skip)] Hidden(#[json_schema(schema = supplied())] u64),
                        Visible,
                    }
                },
                "field of a skipped variant",
            ),
            (
                syn::parse_quote! {
                    enum Invalid {
                        Value(#[serde(skip)] #[json_schema(schema = supplied())] u64),
                    }
                },
                "cannot be combined with a skipped field",
            ),
            (
                syn::parse_quote! {
                    enum Invalid {
                        Value {
                            #[serde(flatten)] #[json_schema(schema = supplied())] value: Payload,
                        },
                    }
                },
                "cannot be combined with a flattened field",
            ),
            (
                syn::parse_quote! {
                    #[serde(tag = "kind")]
                    enum Invalid { Value(#[json_schema(schema = supplied())] Payload) }
                },
                "cannot replace an internally tagged newtype payload",
            ),
        ] {
            let error = enum_representation_error(input);
            assert!(error.contains(expected), "{error}");
        }
    }

    fn struct_representation_error(input: syn::DeriveInput) -> String {
        let attrs = SchemaSerdeAttrs::parse(&input.attrs).expect("valid attribute syntax");
        let syn::Data::Struct(data) = &input.data else {
            panic!("struct fixture required");
        };
        let generic_params: Vec<syn::Ident> = input
            .generics
            .type_params()
            .map(|param| param.ident.clone())
            .collect();
        validate_struct_schema_attributes(&input.attrs, true)
            .and_then(|()| {
                generate_struct_schema(
                    data,
                    &quote::quote! { None::<&str> },
                    &attrs,
                    &generic_params,
                )
            })
            .expect_err("unmodeled struct representation must produce a diagnostic")
            .to_string()
    }

    #[test]
    fn serde_schema_transparent_requires_one_shared_wire_payload() {
        for (input, expected) in [
            (
                syn::parse_quote! { #[serde(transparent)] struct Invalid; },
                "one non-skipped payload without a serde default",
            ),
            (
                syn::parse_quote! {
                    #[serde(transparent)] struct Invalid(#[serde(skip)] String);
                },
                "one non-skipped payload without a serde default",
            ),
            (
                syn::parse_quote! {
                    #[serde(transparent)] struct Invalid { first: String, second: u8 }
                },
                "exactly one payload in each wire direction",
            ),
            (
                syn::parse_quote! {
                    #[serde(transparent)] struct Invalid(#[serde(default)] String);
                },
                "one non-skipped payload without a serde default",
            ),
            (
                syn::parse_quote! {
                    #[serde(transparent)]
                    struct Invalid {
                        #[serde(skip_deserializing)] output: String,
                        #[serde(skip_serializing)] input: u8,
                    }
                },
                "the same payload in both wire directions",
            ),
            (
                syn::parse_quote! {
                    #[serde(transparent)] struct Invalid(#[json_schema(skip)] String);
                },
                "cannot skip a Serde transparent payload",
            ),
        ] {
            let error = struct_representation_error(input);
            assert!(error.contains(expected), "{error}");
        }
        for attribute in [
            syn::parse_quote! { #[serde(transparent = true)] },
            syn::parse_quote! { #[serde(transparent, transparent)] },
        ] {
            let error = SchemaSerdeAttrs::parse(&[attribute]).err().unwrap();
            assert_eq!(
                error.to_string(),
                "expected one bare serde(transparent) attribute"
            );
        }
    }

    #[test]
    fn serde_schema_struct_wire_conversions_require_explicit_schemas() {
        for (input, name) in [
            (
                syn::parse_quote! { #[serde(from = "String")] struct Invalid { value: u8 } },
                "from",
            ),
            (
                syn::parse_quote! { #[serde(try_from = "String")] struct Invalid { value: u8 } },
                "try_from",
            ),
            (
                syn::parse_quote! { #[serde(into = "String")] struct Invalid { value: u8 } },
                "into",
            ),
            (
                syn::parse_quote! { #[serde(remote = "Remote")] struct Invalid { value: u8 } },
                "remote",
            ),
            (
                syn::parse_quote! { struct Invalid { #[serde(flatten)] value: Option<Payload> } },
                "flatten",
            ),
            (
                syn::parse_quote! { struct Invalid { #[serde(alias = "other")] value: u8 } },
                "alias",
            ),
            (
                syn::parse_quote! { struct Invalid { #[serde(with = "custom")] value: u8 } },
                "with",
            ),
            (
                syn::parse_quote! { struct Invalid(#[serde(serialize_with = "custom")] u8); },
                "serialize_with",
            ),
            (
                syn::parse_quote! { struct Invalid(#[serde(deserialize_with = "custom")] u8); },
                "deserialize_with",
            ),
            (
                syn::parse_quote! { #[serde(transparent)] struct Invalid { #[serde(with = "custom")] value: u8 } },
                "with",
            ),
        ] {
            let error = struct_representation_error(input);
            assert!(error.contains(&format!("serde({name})")), "{error}");
            assert!(
                error.contains("implement json_schema() explicitly"),
                "{error}"
            );
        }
        assert!(
            struct_representation_error(syn::parse_quote! {
                struct Invalid { #[json_schema(flatten)] value: Payload }
            })
            .contains("flattened struct fields")
        );
    }

    #[test]
    fn serde_schema_flatten_refuses_unmodeled_field_profiles() {
        for (input, expected) in [
            (
                syn::parse_quote! { #[serde(flatten)] struct Invalid { value: u8 } },
                "belongs on a named struct field",
            ),
            (
                syn::parse_quote! { struct Invalid(#[serde(flatten)] Payload); },
                "only on named struct fields",
            ),
            (
                syn::parse_quote! { #[serde(transparent)] struct Invalid { #[serde(flatten)] value: Payload } },
                "cannot be combined with a transparent struct",
            ),
            (
                syn::parse_quote! { #[serde(deny_unknown_fields)] struct Invalid { #[serde(flatten)] value: Payload } },
                "cannot be combined with deny_unknown_fields",
            ),
            (
                syn::parse_quote! { struct Invalid { #[serde(flatten)] value: Option<Payload> } },
                "optional serde(flatten) fields require an explicit schema",
            ),
            (
                syn::parse_quote! { struct Invalid { #[serde(flatten, default)] value: Payload } },
                "defaulted or conditionally skipped",
            ),
            (
                syn::parse_quote! { struct Invalid { #[serde(flatten, skip_serializing_if = "empty")] value: Payload } },
                "defaulted or conditionally skipped",
            ),
            (
                syn::parse_quote! { struct Invalid { #[serde(flatten, rename = "unused")] value: Payload } },
                "no property name to rename",
            ),
            (
                syn::parse_quote! { struct Invalid { #[serde(flatten)] value: BTreeMap<String> } },
                "require String keys",
            ),
            (
                syn::parse_quote! { struct Invalid { #[serde(flatten)] value: Vec<String> } },
                "requires a derived named object or a String-keyed map",
            ),
            (
                syn::parse_quote! {
                    struct Invalid {
                        #[serde(flatten)] extra: BTreeMap<String, bool>,
                        #[serde(flatten)] data: Payload,
                    }
                },
                "must be the final serde(flatten) field",
            ),
            (
                syn::parse_quote! {
                    struct Invalid {
                        #[serde(flatten)] first: BTreeMap<String, bool>,
                        #[serde(flatten)] second: HashMap<String, bool>,
                    }
                },
                "only one catch-all map",
            ),
        ] {
            let error = struct_representation_error(input);
            assert!(error.contains(expected), "{error}");
        }
        for attribute in [
            syn::parse_quote! { #[serde(flatten = true)] },
            syn::parse_quote! { #[serde(flatten, flatten)] },
        ] {
            let error = SchemaSerdeAttrs::parse(&[attribute]).err().unwrap();
            assert_eq!(
                error.to_string(),
                "expected one bare serde(flatten) attribute"
            );
        }
    }

    fn enum_representation_error(input: syn::DeriveInput) -> String {
        let attrs = SchemaSerdeAttrs::parse(&input.attrs).expect("valid attribute syntax");
        let syn::Data::Enum(data) = &input.data else {
            panic!("enum fixture required");
        };
        let generic_params: Vec<syn::Ident> = input
            .generics
            .type_params()
            .map(|param| param.ident.clone())
            .collect();
        validate_enum_schema_attributes(&input.attrs)
            .and_then(|()| {
                generate_enum_schema(
                    data,
                    &quote::quote! { None::<&str> },
                    &attrs,
                    &generic_params,
                )
            })
            .expect_err("unsupported enum representation must produce a diagnostic")
            .to_string()
    }

    #[test]
    fn serde_schema_enum_tag_configuration_has_actionable_diagnostics() {
        for (input, expected) in [
            (
                syn::parse_quote! { #[serde(content = "data")] enum Invalid { Unit } },
                "serde content requires a tag key",
            ),
            (
                syn::parse_quote! { #[serde(tag = "kind", content = "kind")] enum Invalid { Unit } },
                "serde tag and content keys must differ",
            ),
            (
                syn::parse_quote! { #[serde(tag = "kind", untagged)] enum Invalid { Unit } },
                "serde untagged cannot be combined with tag or content",
            ),
            (
                syn::parse_quote! { #[serde(transparent)] enum Invalid { Unit } },
                "serde transparent is supported on structs, not enums",
            ),
            (
                syn::parse_quote! {
                    enum Invalid { #[serde(untagged)] Fallback(String), Tagged }
                },
                "serde untagged variants must appear after all tagged variants",
            ),
            (
                syn::parse_quote! {
                    #[serde(tag = "kind")]
                    enum Invalid { Fields { #[serde(rename = "kind")] field: String } }
                },
                "an internally tagged field name conflicts with the serde tag key",
            ),
        ] {
            assert_eq!(enum_representation_error(input), expected);
        }
        for attribute in [
            syn::parse_quote! { #[serde(tag = "a", tag = "b")] },
            syn::parse_quote! { #[serde(content = "a", content = "b")] },
            syn::parse_quote! { #[serde(untagged = true)] },
        ] {
            assert!(SchemaSerdeAttrs::parse(&[attribute]).is_err());
        }
    }

    #[test]
    fn serde_schema_unmodeled_enum_payloads_require_explicit_schemas() {
        for input in [
            syn::parse_quote! { #[serde(tag = "kind")] enum Invalid { Newtype(String) } },
            syn::parse_quote! { #[serde(tag = "kind")] enum Invalid { Tuple(String, u32) } },
            syn::parse_quote! {
                #[serde(tag = "kind")] enum Invalid { Known, #[serde(other)] Other }
            },
            syn::parse_quote! {
                #[serde(untagged)] enum Invalid { Fields { #[serde(flatten)] extra: Payload } }
            },
            syn::parse_quote! {
                #[serde(tag = "kind", content = "data")]
                enum Invalid { Value(#[serde(with = "custom")] String) }
            },
            syn::parse_quote! { enum Invalid { #[serde(alias = "other")] Value(String) } },
            syn::parse_quote! {
                enum Invalid { #[serde(rename = "same")] First, #[serde(rename = "same")] Second }
            },
        ] {
            assert!(
                enum_representation_error(input).contains("implement json_schema() explicitly")
            );
        }
    }

    #[test]
    fn serde_schema_internal_newtypes_have_actionable_payload_diagnostics() {
        for (input, expected) in [
            (
                syn::parse_quote! { #[serde(tag = "kind")] enum Invalid { Value(Option<Payload>) } },
                "require a derived named-object payload",
            ),
            (
                syn::parse_quote! { #[serde(tag = "kind")] enum Invalid { Value(BTreeMap<String>) } },
                "require a derived named-object payload",
            ),
            (
                syn::parse_quote! { #[serde(tag = "kind")] enum Invalid { Value(Vec<Payload>) } },
                "require a derived named-object payload",
            ),
            (
                syn::parse_quote! { #[serde(tag = "kind")] enum Invalid { Value(#[serde(default)] Payload) } },
                "cannot be skipped, defaulted, or conditionally omitted",
            ),
            (
                syn::parse_quote! { #[serde(tag = "kind")] enum Invalid { Value(#[serde(skip)] Payload) } },
                "cannot be skipped, defaulted, or conditionally omitted",
            ),
            (
                syn::parse_quote! { #[serde(tag = "kind")] enum Invalid { Value(#[serde(skip_serializing_if = "empty")] Payload) } },
                "cannot be skipped, defaulted, or conditionally omitted",
            ),
            (
                syn::parse_quote! { #[serde(tag = "kind", deny_unknown_fields)] enum Invalid { Value(Payload) } },
                "newtype enums with deny_unknown_fields require an explicit schema",
            ),
        ] {
            let error = enum_representation_error(input);
            assert!(error.contains(expected), "{error}");
            assert!(
                error.contains("implement json_schema() explicitly"),
                "{error}"
            );
        }
    }

    #[test]
    fn serde_schema_rename_rules_cover_field_and_variant_cases() {
        for (rule, field, variant) in [
            ("lowercase", "my_http2_id", "http2ready"),
            ("UPPERCASE", "MY_HTTP2_ID", "HTTP2READY"),
            ("PascalCase", "MyHttp2Id", "HTTP2Ready"),
            ("camelCase", "myHttp2Id", "hTTP2Ready"),
            ("snake_case", "my_http2_id", "h_t_t_p2_ready"),
            ("SCREAMING_SNAKE_CASE", "MY_HTTP2_ID", "H_T_T_P2_READY"),
            ("kebab-case", "my-http2-id", "h-t-t-p2-ready"),
            ("SCREAMING-KEBAB-CASE", "MY-HTTP2-ID", "H-T-T-P2-READY"),
        ] {
            let parsed = SchemaRenameRule::parse(rule, proc_macro2::Span::call_site()).unwrap();
            assert_eq!(parsed.field_name("my_http2_id"), field, "{rule}");
            assert_eq!(parsed.variant_name("HTTP2Ready"), variant, "{rule}");
        }
        assert_eq!(SchemaRenameRule::Kebab.variant_name("Foo_Bar"), "foo--bar");
        assert_eq!(
            SchemaRenameRule::ScreamingKebab.variant_name("Foo_Bar"),
            "FOO--BAR"
        );
        assert!(SchemaRenameRule::parse("Title Case", proc_macro2::Span::call_site()).is_err());
    }

    #[test]
    fn serde_schema_attributes_reject_asymmetric_wire_names() {
        let same: syn::Attribute = syn::parse_quote! {
            #[serde(rename(serialize = "wire", deserialize = "wire"))]
        };
        assert_eq!(
            SchemaSerdeAttrs::parse(&[same]).unwrap().rename.as_deref(),
            Some("wire")
        );
        for attr in [
            syn::parse_quote! { #[serde(rename(serialize = "wire", deserialize = "other"))] },
            syn::parse_quote! { #[serde(rename(serialize = "wire"))] },
            syn::parse_quote! { #[serde(rename_all(serialize = "camelCase", deserialize = "snake_case"))] },
            syn::parse_quote! { #[serde(skip_serializing)] },
            syn::parse_quote! { #[serde(skip_deserializing)] },
        ] {
            let error = SchemaSerdeAttrs::parse(&[attr])
                .err()
                .expect("asymmetric attributes need explicit schema generation");
            assert!(
                error
                    .to_string()
                    .contains("implement json_schema() explicitly")
            );
        }
        let skipped: syn::Attribute = syn::parse_quote! {
            #[serde(skip_serializing, skip_deserializing)]
        };
        assert!(SchemaSerdeAttrs::parse(&[skipped]).unwrap().skip);
    }
}
