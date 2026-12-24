/*
 * This file is part of strat9-os.
 *
 * strat9-os is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * strat9-os is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with strat9-os. If not, see <https://www.gnu.org/licenses/>.
 *
 * Website: https://www.strat9-os.org
 * Repository: https://github.com/strat9-os/strat9-os
 *
 * Copyright (C) 2023-26 Guillaume Gielly
 */

//! Procedural macros for the component initialization system.
//!
//! Provides `#[init_component]` for registering kernel component init functions
//! and `parse_components_toml!` for compile-time access to `Components.toml`.

use proc_macro::TokenStream;
use proc_macro2::Span;
use quote::quote;
use syn::{
    parse::{Parse, ParseStream},
    punctuated::Punctuated,
    Ident, ItemFn, LitInt, Token,
};

// =================================================================================
// Argument parser
// =================================================================================

/// Parsed arguments for `#[init_component(stage, priority = N, depends_on = fn_or_list)]`.
struct InitComponentArgs {
    /// "Bootstrap" | "Kthread" | "Process"  (PascalCase ready for quote!)
    stage: String,
    /// Init priority: lower = earlier within the same topological level.
    priority: u32,
    /// Names of functions (same stage) that must run before this one.
    depends_on: Vec<String>,
}

impl Parse for InitComponentArgs {
    /// Performs the parse operation.
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let mut stage = "Bootstrap".to_string();
        let mut priority = 0u32;
        let mut depends_on = Vec::new();
        let mut seen_priority = false;
        let mut seen_depends_on = false;

        if input.is_empty() {
            return Ok(Self {
                stage,
                priority,
                depends_on,
            });
        }

        // First token: optional stage ident NOT followed by `=`.
        // e.g. `bootstrap` in `(bootstrap, priority = 1)`.
        if input.peek(Ident) && !input.peek2(Token![=]) {
            let ident: Ident = input.parse()?;
            stage = match ident.to_string().as_str() {
                "bootstrap" => "Bootstrap",
                "kthread" => "Kthread",
                "hardware" => "Hardware",
                "process" => "Process",
                other => {
                    return Err(syn::Error::new(
                        ident.span(),
                        format!(
                            "unknown stage '{other}'. \
                             Expected: bootstrap, kthread, hardware, or process"
                        ),
                    ));
                }
            }
            .to_string();

            // Consume comma before key=value pairs (if any).
            if input.peek(Token![,]) {
                let _: Token![,] = input.parse()?;
            } else {
                return Ok(Self {
                    stage,
                    priority,
                    depends_on,
                });
            }
        }

        // Parse remaining `key = value` pairs.
        loop {
            if input.is_empty() {
                break;
            }

            let key: Ident = input.parse()?;
            let _: Token![=] = input.parse()?;

            match key.to_string().as_str() {
                "priority" => {
                    if seen_priority {
                        return Err(syn::Error::new(key.span(), "duplicate priority argument"));
                    }
                    seen_priority = true;
                    let lit: LitInt = input.parse()?;
                    priority = lit.base10_parse()?;
                }
                "depends_on" => {
                    if seen_depends_on {
                        return Err(syn::Error::new(
                            key.span(),
                            "duplicate depends_on argument",
                        ));
                    }
                    seen_depends_on = true;
                    depends_on = parse_depends_on(input)?;
                }
                other => {
                    return Err(syn::Error::new(
                        key.span(),
                        format!(
                            "unknown argument '{other}'. \
                             Expected: priority, depends_on"
                        ),
                    ));
                }
            }

            if input.peek(Token![,]) {
                let _: Token![,] = input.parse()?;
            } else {
                break;
            }
        }

        Ok(Self {
            stage,
            priority,
            depends_on,
        })
    }
}

/// Parse `fn_name` or `[fn1, fn2, ...]` after `depends_on =`.
fn parse_depends_on(input: ParseStream) -> syn::Result<Vec<String>> {
    if input.peek(syn::token::Bracket) {
        let content;
        syn::bracketed!(content in input);
        let names: Punctuated<Ident, Token![,]> = Punctuated::parse_terminated(&content)?;
        Ok(names.into_iter().map(|i| i.to_string()).collect())
    } else {
        let name: Ident = input.parse()?;
        Ok(vec![name.to_string()])
    }
}

/// Register a function as a kernel component initializer.
///
/// # Syntax
///
/// ```text
/// #[init_component]
/// #[init_component(bootstrap)]
/// #[init_component(bootstrap, priority = 1)]
/// #[init_component(kthread, priority = 2, depends_on = vfs_init)]
/// #[init_component(kthread, priority = 3, depends_on = [vfs_init, ipc_init])]
/// ```
///
/// | Argument     | Type             | Default     | Description                                   |
/// |--------------|------------------|-------------|-----------------------------------------------|
/// | stage        | positional ident | `bootstrap` | `bootstrap`, `kthread`, `hardware`, or `process` |
/// | `priority`   | integer          | `0`         | Lower = earlier (tiebreaker within topo level)|
/// | `depends_on` | ident or list    | `[]`        | Functions that must complete before this one  |
///
/// # Example
///
/// ```rust,ignore
/// #[init_component(bootstrap, priority = 1)]
/// fn vfs_init() -> Result<(), component::ComponentInitError> {
///     vfs::init();
///     Ok(())
/// }
///
/// #[init_component(kthread, priority = 2, depends_on = vfs_init)]
/// fn fs_ext4_init() -> Result<(), component::ComponentInitError> {
///     fs_ext4::init();
///     Ok(())
/// }
/// ```
///
/// The annotated function is emitted unchanged; a companion `#[used]` static is
/// placed in `.component_entries` so `component::init_all()` can discover,
/// topologically sort, and call all registered components at runtime.
/// Core expansion, separated from the proc-macro entry point so it can be
/// exercised with `proc_macro2::TokenStream` in unit tests.
fn expand_init_component(
    args: proc_macro2::TokenStream,
    input: proc_macro2::TokenStream,
) -> syn::Result<proc_macro2::TokenStream> {
    let component_args: InitComponentArgs = syn::parse2(args)?;
    let function: ItemFn = syn::parse2(input)?;

    let function_name = &function.sig.ident;
    let function_name_str = function_name.to_string();
    let function_vis = &function.vis;
    let function_sig = &function.sig;
    let function_block = &function.block;
    let attrs = &function.attrs;
    // `cfg` attributes must guard both the function and its companion static;
    // other attributes (docs, inline, allow) belong to the function itself.
    let cfg_attrs: Vec<_> = attrs
        .iter()
        .filter(|attr| attr.path().is_ident("cfg"))
        .collect();

    let stage = Ident::new(&component_args.stage, Span::call_site());
    let priority = component_args.priority;
    let depends_on = &component_args.depends_on; // Vec<String> : quoted as &[str_lit, ...]

    // Static name: guaranteed unique within a crate via function name.
    let static_name = quote::format_ident!("__COMPONENT_ENTRY_{}", function_name);

    Ok(quote! {
        #(#attrs)*
        #function_vis #function_sig #function_block

        #(#cfg_attrs)*
        #[doc(hidden)]
        #[allow(non_upper_case_globals)]
        #[link_section = ".component_entries"]
        #[used]
        static #static_name: component::ComponentEntry = component::ComponentEntry {
            name:       #function_name_str,
            stage:      component::InitStage::#stage,
            init_fn:    #function_name,
            path:       ::core::concat!(file!(), ":", ::core::stringify!(#function_name)),
            priority:   #priority,
            depends_on: &[#(#depends_on),*],
        };
    })
}

#[proc_macro_attribute]
pub fn init_component(args: TokenStream, input: TokenStream) -> TokenStream {
    match expand_init_component(args.into(), input.into()) {
        Ok(tokens) => tokens.into(),
        Err(error) => error.to_compile_error().into(),
    }
}

// ========== parse_components_toml ===============================================

/// Emit compile-time dependency metadata parsed from `Components.toml`.
///
/// Searches for `Components.toml` starting from the **calling crate's** manifest
/// directory and walking up to 6 levels. Returns:
///
/// ```text
/// &'static [(&'static str, &'static [&'static str])]
/// ```
///
/// Each element is `(component_name, &[dep1, dep2, ...])`.
///
/// # Example
///
/// ```rust,ignore
/// let meta = component::parse_components_toml!();
/// for (name, deps) in meta {
///     log::debug!("{} depends on {:?}", name, deps);
/// }
/// ```
#[proc_macro]
pub fn parse_components_toml(_input: TokenStream) -> TokenStream {
    // Locate Components.toml by searching up from the calling crate's dir.
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string());

    let mut search = std::path::PathBuf::from(&manifest_dir);
    let mut found_path: Option<std::path::PathBuf> = None;
    for _ in 0..6 {
        let candidate = search.join("Components.toml");
        if candidate.exists() {
            found_path = Some(candidate);
            break;
        }
        if !search.pop() {
            break;
        }
    }

    let entries = match found_path {
        Some(ref p) => {
            let content = match std::fs::read_to_string(p) {
                Ok(c) => c,
                Err(_e) => {
                    return TokenStream::from(quote! {
                        &[] as &[(&'static str, &'static [&'static str])]
                    });
                }
            };
            parse_toml_deps(&content)
        }
        None => vec![],
    };

    let items = entries.iter().map(|(name, deps)| {
        quote! { (#name, &[#(#deps),*] as &[&'static str]) }
    });

    TokenStream::from(quote! {
        &[#(#items),*] as &[(&'static str, &'static [&'static str])]
    })
}

// ========== Internal TOML parser ==========================================================

/// Minimal parser for the Components.toml format used by Strat9-OS.
///
/// TODO : improve !
///
/// Handles lines of the form (one component per line):
/// ```toml
/// name = { path = "...", deps = ["dep1", "dep2"] }
/// name = { path = "...", deps = [] }
/// ```
fn parse_toml_deps(content: &str) -> Vec<(String, Vec<String>)> {
    let mut result = Vec::new();

    for line in content.lines() {
        let line = line.trim();
        // Skip comments, section headers, blank lines.
        if line.starts_with('#') || line.starts_with('[') || line.is_empty() {
            continue;
        }

        let Some(eq_pos) = line.find('=') else {
            continue;
        };
        let name = line[..eq_pos].trim().to_string();
        let rest = line[eq_pos + 1..].trim();

        // Extract `deps = [...]`.
        let deps = if let Some(di) = rest.find("deps") {
            let after = rest[di + 4..].trim_start_matches([' ', '=']).trim_start();
            if let Some(bs) = after.find('[') {
                // Search for the closing bracket only after the opening one;
                // a stray `]` before `[` must not create a reversed slice.
                if let Some(rel_end) = after[bs + 1..].find(']') {
                    let be = bs + 1 + rel_end;
                    after[bs + 1..be]
                        .split(',')
                        .map(|s| s.trim().trim_matches('"').to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                } else {
                    vec![]
                }
            } else {
                vec![]
            }
        } else {
            vec![]
        };

        result.push((name, deps));
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_parser_handles_components_and_malformed_brackets() {
        let parsed = parse_toml_deps(
            "vfs = { path = \"vfs\", deps = [\"memory\", \"capability\"] }\n\
             serial = { path = \"serial\", deps = [] }\n",
        );
        assert_eq!(
            parsed,
            vec![
                (
                    String::from("vfs"),
                    vec![String::from("memory"), String::from("capability")]
                ),
                (String::from("serial"), vec![])
            ]
        );

        // A `]` before `[` used to make `after[bs + 1..be]` panic.
        let malformed = "broken = { deps = ] [\"a\"";
        assert_eq!(parse_toml_deps(malformed), vec![(String::from("broken"), vec![])]);
        let stray = "stray = { deps = ] [\"a\"] }";
        assert_eq!(
            parse_toml_deps(stray),
            vec![(String::from("stray"), vec![String::from("a")])]
        );
    }

    #[test]
    fn attribute_preserves_attrs_and_copies_cfg_to_static() {
        let expanded = expand_init_component(
            quote!(kthread, priority = 7),
            quote! {
                /// init docs
                #[cfg(feature = "demo")]
                #[inline]
                fn demo_init() -> Result<(), component::ComponentInitError> {
                    Ok(())
                }
            },
        )
        .expect("expansion");
        let text = expanded.to_string();
        assert!(text.contains("inline"), "{text}");
        assert!(text.contains("init docs"), "{text}");
        // The cfg must guard both the function definition and the static entry.
        assert_eq!(text.matches("cfg (feature = \"demo\")").count(), 2, "{text}");
    }

    #[test]
    fn duplicate_arguments_are_rejected() {
        let function = quote! {
            fn f() -> Result<(), component::ComponentInitError> { Ok(()) }
        };
        assert!(expand_init_component(quote!(priority = 1, priority = 2), function.clone()).is_err());
        assert!(expand_init_component(quote!(depends_on = a, depends_on = b), function).is_err());
    }
}
