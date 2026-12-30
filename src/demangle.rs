//! Demangles MSVC C++ mangled symbols and classifies signatures. See `docs/architecture.md` or `cargo doc`.

use crate::model::{Kind, Signature, Symbol};
use crate::typeparse::{self, split_sep_top, split_top, type_text};
use msvc_demangler::DemangleFlags;

const CALLCONVS: &[&str] = &[
    "__cdecl",
    "__thiscall",
    "__stdcall",
    "__fastcall",
    "__vectorcall",
    "__clrcall",
];

/// Demangle one MSVC name to a full declaration; None if not a valid mangling.
pub fn demangle(mangled: &str) -> Option<String> {
    let flags = DemangleFlags::COMPLETE | DemangleFlags::SPACE_AFTER_COMMA;
    msvc_demangler::demangle(mangled, flags)
        .ok()
        .or_else(|| undecorate(mangled))
}

/// Microsoft's own undecorator (dbghelp, in every Windows install), for the names the
/// crate above gives up on: deeply nested lambdas and templates, about one name in ten
/// in a large C++ program. Its output has the same shape as the crate's.
#[cfg(windows)]
fn undecorate(mangled: &str) -> Option<String> {
    use std::ffi::CString;
    use std::sync::Mutex;
    use windows_sys::Win32::System::Diagnostics::Debug::UnDecorateSymbolName;
    // dbghelp is single threaded.
    static DBGHELP: Mutex<()> = Mutex::new(());
    // MSVC names stay under 4 KiB decorated; their undecorated form can be several
    // times that.
    const CAPACITY: usize = 64 * 1024;
    if !mangled.starts_with('?') || mangled.len() > 8192 {
        return None;
    }
    let input = CString::new(mangled).ok()?;
    let mut buffer = vec![0u8; CAPACITY];
    let written = {
        let _guard = DBGHELP.lock().ok()?;
        // SAFETY: `input` is NUL-terminated and `buffer` is CAPACITY bytes long, which
        // is the length passed; flags 0 is UNDNAME_COMPLETE.
        unsafe {
            UnDecorateSymbolName(
                input.as_ptr().cast(),
                buffer.as_mut_ptr(),
                u32::try_from(CAPACITY).ok()?,
                0,
            )
        }
    };
    let written = usize::try_from(written).ok()?;
    if written == 0 || written >= CAPACITY {
        return None;
    }
    let text = String::from_utf8_lossy(&buffer[..written]).into_owned();
    // dbghelp hands back the input unchanged when it cannot undecorate either.
    (text != mangled && !text.starts_with('?')).then_some(text)
}

#[cfg(not(windows))]
const fn undecorate(_: &str) -> Option<String> {
    None
}

/// Structure a demangled declaration; `parse_ok=false` if not fully split.
pub fn parse_decl(decl: &str) -> Signature {
    let mut sig = Signature::default();
    let mut s = decl.trim();
    if s.is_empty() {
        return sig;
    }

    // Access specifier.
    for a in ["public", "protected", "private"] {
        let pfx = format!("{a}: ");
        if let Some(rest) = s.strip_prefix(&pfx) {
            sig.access = Some(a.to_string());
            s = rest;
            break;
        }
    }
    // Storage class.
    if let Some(rest) = s.strip_prefix("virtual ") {
        sig.storage = Some("virtual".into());
        s = rest;
    } else if let Some(rest) = s.strip_prefix("static ") {
        sig.storage = Some("static".into());
        s = rest;
    }

    // MSVC renders a method returning a function pointer as
    // `R (ret_cc * method_cc C::f(args))(callback_args)`. The method's
    // parameter list is nested inside the return declarator, so selecting the
    // final top-level parentheses would mistake callback_args for f's args.
    if parse_function_pointer_return(s, &mut sig) {
        return sig;
    }

    // Parameter list = the last top-level (...); optional trailing " const".
    let Some((open, close)) = typeparse::last_top_parens(s) else {
        return sig; // not a function decl (data/vftable/RTTI)
    };
    let head = s[..open].trim();
    let params = &s[open + 1..close];
    match s[close + 1..].trim() {
        "" => {}
        "const" => sig.is_const = true,
        _ => return sig, // unexpected trailing text, don't guess
    }

    // Split head into "<ret> <callconv> <qualified-name>".
    let Some((cc_idx, cc)) = typeparse::top_token(head, CALLCONVS) else {
        return sig; // no calling convention, flat C export / data
    };
    sig.callconv = Some(cc.to_string());
    let ret = head[..cc_idx].trim();
    if !ret.is_empty() {
        sig.ret = Some(type_text(ret));
    }
    let qual = head[cc_idx + cc.len()..].trim();

    // Qualified name -> namespace / class / method (top-level "::" split).
    if !assign_qualified_name(&mut sig, qual) {
        return sig;
    }

    // Parameters (top-level comma split; "void" = none).
    let p = params.trim();
    if !p.is_empty() && p != "void" {
        sig.params = split_top(params, ',').into_iter().map(type_text).collect();
    }

    sig.parse_ok = true;
    sig
}

fn parse_function_pointer_return(decl: &str, sig: &mut Signature) -> bool {
    let mut selected = None;
    for cc in CALLCONVS {
        let needle = format!(" {cc} ");
        for (index, _) in decl.match_indices(&needle) {
            let tail = decl[index + needle.len()..].trim_start();
            let Some(open) = tail.find('(') else { continue };
            let qual = tail[..open].trim();
            if qual.contains("::") {
                selected = Some((index, *cc, tail, open));
            }
        }
    }
    let Some((cc_index, cc, tail, open)) = selected else {
        return false;
    };
    let Some(close_rel) = tail[open..].find(')') else {
        return false;
    };
    let close = open + close_rel;
    let after = tail[close + 1..].trim_start();
    if !after.starts_with(")(") {
        return false;
    }
    let qual = tail[..open].trim();
    if !assign_qualified_name(sig, qual) {
        return false;
    }
    sig.callconv = Some(cc.to_string());
    let params = tail[open + 1..close].trim();
    if !params.is_empty() && params != "void" {
        sig.params = split_top(params, ',').into_iter().map(type_text).collect();
    }
    let return_prefix = decl[..cc_index].trim();
    let callback_suffix = after.strip_prefix(')').unwrap_or(after);
    sig.ret = Some(type_text(&format!("{return_prefix}){callback_suffix}")));
    sig.parse_ok = true;
    true
}

fn assign_qualified_name(sig: &mut Signature, qual: &str) -> bool {
    let parts = split_sep_top(qual, "::");
    match parts.len() {
        0 => false,
        1 => {
            sig.method = Some(parts[0].to_string());
            true
        }
        n => {
            sig.method = Some(parts[n - 1].to_string());
            sig.class = Some(parts[n - 2].to_string());
            if n > 2 {
                sig.namespace = Some(parts[..n - 2].join("::"));
            }
            true
        }
    }
}

/// Assign a shape by name and structure.
pub fn classify(s: &Symbol) -> Kind {
    // Non-function special names appear in the export table too.
    let m = &s.mangled;
    if m.starts_with("??_7") || m.starts_with("??_R") || m.starts_with("??_C") {
        return Kind::Operator; // vftable / RTTI / string literal (not a function)
    }
    // Flat C export: never mangled, so no signature, but the name is known.
    if !m.starts_with('?') {
        return Kind::CFunc;
    }
    if !s.sig.parse_ok {
        // Demangled but no param list => static data member (Schema::*Property).
        return if s.demangled.is_some() {
            Kind::Data
        } else {
            Kind::Unknown
        };
    }

    let name = s.sig.method.as_deref().unwrap_or("");
    let class = s.sig.class.as_deref().unwrap_or("");
    if name.starts_with('~')
        || m.starts_with("??1")
        || m.starts_with("??_G")
        || m.starts_with("??_E")
    {
        Kind::Dtor
    } else if (!class.is_empty() && name == class) || m.starts_with("??0") {
        Kind::Ctor
    } else if matches!(name, "AddRef" | "Release" | "QueryInterface") {
        Kind::Refcount
    } else if name.contains("operator") {
        Kind::Operator
    } else if is_accessor(name) {
        Kind::Accessor
    } else if class.is_empty() {
        Kind::CFunc
    } else {
        Kind::Method
    }
}

fn is_accessor(name: &str) -> bool {
    if name.ends_with("Prop") {
        return true;
    }
    for p in ["Get", "Set", "Is", "Has"] {
        if let Some(rest) = name.strip_prefix(p)
            && rest
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::parse_decl;

    /// A symbol as extraction builds it: the demangled declaration parsed, then classified.
    fn shaped(mangled: &str, demangled: &str) -> (crate::model::Signature, crate::model::Kind) {
        let mut symbol = crate::extract::blank(
            mangled.into(),
            mangled.into(),
            0,
            false,
            crate::model::Provenance::Pdb,
        );
        symbol.demangled = Some(demangled.into());
        symbol.sig = parse_decl(demangled);
        let kind = super::classify(&symbol);
        (symbol.sig, kind)
    }

    // The facts the old `verify --profile dui70` checked on one DLL, as signatures in the
    // exact shape MSVC's demangler produces, so they run on every `cargo test`.

    #[test]
    fn refcount_method_without_parameters() {
        let (sig, kind) = shaped(
            "?AddRef@Element@Ui@@QEAAKXZ",
            "public: unsigned long __cdecl Ui::Element::AddRef(void)",
        );
        assert!(sig.parse_ok);
        assert_eq!(
            sig.ret.as_ref().map(|t| t.text.as_str()),
            Some("unsigned long")
        );
        assert_eq!(sig.params.len(), 0);
        assert_eq!(kind, crate::model::Kind::Refcount);
    }

    #[test]
    fn setter_is_an_accessor_with_one_parameter() {
        let (sig, kind) = shaped(
            "?SetVisible@Element@Ui@@QEAAJ_N@Z",
            "public: long __cdecl Ui::Element::SetVisible(bool)",
        );
        assert_eq!(sig.ret.as_ref().map(|t| t.text.as_str()), Some("long"));
        assert_eq!(sig.params.len(), 1);
        assert_eq!(sig.params[0].text, "bool");
        assert_eq!(kind, crate::model::Kind::Accessor);
    }

    #[test]
    fn function_pointer_parameter_parses_to_a_fnptr() {
        let (sig, _) = shaped(
            "?Add@Element@Ui@@QEAAJPEAV12@P6AHPEBX0@Z@Z",
            "public: long __cdecl Ui::Element::Add(class Ui::Element *, int (__cdecl *)(void const *, void const *))",
        );
        assert!(sig.parse_ok);
        assert_eq!(sig.params.len(), 2);
        assert!(matches!(
            sig.params[1].ast,
            crate::model::Type::FnPtr { .. }
        ));
    }

    #[test]
    fn static_factory_keeps_storage_and_parameters() {
        let (sig, _) = shaped(
            "?Create@XProvider@Ui@@SAJPEAVElement@2@PEAUIXProviderCP@2@PEAPEAV12@@Z",
            "public: static long __cdecl Ui::XProvider::Create(class Ui::Element *, class Ui::IXProviderCP *, class Ui::XProvider * *)",
        );
        assert_eq!(sig.storage.as_deref(), Some("static"));
        assert_eq!(sig.params.len(), 3);
    }

    /// The names in a file (one per line, `WINDISSECT_UNDEMANGLED`) that the crate cannot
    /// demangle: how many the dbghelp fallback names.
    #[test]
    #[ignore = "needs a list of names"]
    #[cfg(windows)]
    fn dbghelp_names_what_the_crate_cannot() {
        let path = std::env::var("WINDISSECT_UNDEMANGLED").unwrap();
        let list = std::fs::read_to_string(path).unwrap();
        let (mut named, mut total) = (0, 0);
        for name in list.lines().filter(|l| !l.is_empty()) {
            total += 1;
            if let Some(text) = super::demangle(name) {
                named += 1;
                if named <= 2 {
                    println!("{}", &text[..text.len().min(300)]);
                }
            }
        }
        println!("named {named} of {total}");
        assert!(named > 0);
    }

    #[test]
    fn parses_method_returning_function_pointer() {
        let sig = parse_decl(
            "public: class DirectUI::Value * (__cdecl * __cdecl DirectUI::DUIXmlParser::GetGetSheetCallback(void))(unsigned short const *, void *)",
        );
        assert!(sig.parse_ok);
        assert_eq!(sig.namespace.as_deref(), Some("DirectUI"));
        assert_eq!(sig.class.as_deref(), Some("DUIXmlParser"));
        assert_eq!(sig.method.as_deref(), Some("GetGetSheetCallback"));
        assert_eq!(sig.params, Vec::new());
        assert_eq!(sig.callconv.as_deref(), Some("__cdecl"));
    }
}
