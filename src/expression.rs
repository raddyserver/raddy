use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};

use anyhow::{Result, bail};
use cel::{
    Context, Env, FunctionContext, Program, RuntimeOptions, Value,
    common::ast::{CallExpr, EntryExpr, Expr, LiteralValue},
    extractors::Arguments,
    parser::Macro,
};

const MAX_AST_DEPTH: usize = 64;
const MAX_PAREN_DEPTH: usize = 32;
const CEL_REGEX_SIZE_LIMIT: usize = 1024 * 1024;
const CEL_REGEX_DFA_SIZE_LIMIT: usize = 1024 * 1024;

pub(crate) struct Expression {
    source: String,
    program: Program,
    placeholders: Vec<(String, String)>,
    uses_method: bool,
    uses_path: bool,
    uses_matches: bool,
    compiled_paths: Arc<HashMap<String, crate::server::PathMatcher>>,
    compiled_regexes: Arc<HashMap<String, regex::Regex>>,
}

impl PartialEq for Expression {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for Expression {}

impl Expression {
    pub(crate) fn new(source: &str) -> Result<Self> {
        if source.len() > 8192 || source.is_empty() {
            bail!("CEL matcher requires 1 to 8192 bytes");
        }
        let (expanded, placeholders) = expand_placeholders(source)?;
        let program = environment().compile(&expanded)?;
        let refs = program.references();
        for name in refs.variables() {
            if !placeholders.iter().any(|(variable, _)| variable == name)
                && !matches!(
                    name,
                    "bool"
                        | "bytes"
                        | "double"
                        | "int"
                        | "list"
                        | "map"
                        | "null_type"
                        | "string"
                        | "type"
                        | "uint"
                )
            {
                bail!("unknown CEL variable {name:?}");
            }
        }
        let mut compiled_paths = HashMap::new();
        let mut compiled_regexes = HashMap::new();
        validate_ast(
            &program.expression().expr,
            &mut compiled_paths,
            &mut compiled_regexes,
            0,
        )?;
        validate_top_level_bool(&program.expression().expr)?;
        let uses_method = refs.has_function("method");
        let uses_path = refs.has_function("path");
        let uses_matches = !compiled_regexes.is_empty() || refs.has_function("__raddy_matches");
        Ok(Self {
            source: source.to_owned(),
            program,
            placeholders,
            uses_method,
            uses_path,
            uses_matches,
            compiled_paths: Arc::new(compiled_paths),
            compiled_regexes: Arc::new(compiled_regexes),
        })
    }

    pub(crate) fn matches(&self, resolve: impl Fn(&str) -> Value) -> Result<bool> {
        let mut context = Context::with_env(environment().clone());
        for (variable, name) in &self.placeholders {
            context.add_variable_from_value(variable.as_str(), resolve(name));
        }
        if self.uses_method {
            context.add_variable_from_value("__raddy_method", resolve("method"));
            context.add_function("method", method)?;
        }
        if self.uses_matches {
            let compiled = Arc::clone(&self.compiled_regexes);
            context.add_function(
                "__raddy_matches",
                move |ctx: &FunctionContext<'_, '_>, Arguments(values): Arguments| {
                    if values.len() != 2 {
                        return Err(ctx.error("matches expects 2 string arguments"));
                    }
                    let (Value::String(haystack), Value::String(pattern)) =
                        (&values[0], &values[1])
                    else {
                        return Err(ctx.error("matches expects string arguments"));
                    };
                    let Some(re) = compiled.get(pattern.as_str()) else {
                        return Err(ctx.error("CEL matches() requires a string literal regex"));
                    };
                    Ok(re.is_match(haystack.as_str()))
                },
            )?;
        }
        if self.uses_path {
            context
                .add_variable_from_value("__raddy_path", resolve("http.request.uri.path.escaped"));
            let compiled = Arc::clone(&self.compiled_paths);
            context.add_function(
                "path",
                move |ctx: &FunctionContext<'_, '_>, Arguments(values): Arguments| {
                    let Some(raw) = ctx.ptx.get_variable("__raddy_path") else {
                        return Ok(false);
                    };
                    let Some(raw) = raw.downcast_ref::<cel::common::types::CelString>() else {
                        return Ok(false);
                    };
                    let raw = raw.inner();
                    let path = crate::server::normalize_match_path(raw);
                    for value in values.iter() {
                        let Value::String(pattern) = value else {
                            return Err(ctx.error("path expects string arguments"));
                        };
                        let Some(matcher) = compiled.get(pattern.as_str()) else {
                            return Err(ctx.error("CEL path() requires string literal arguments"));
                        };
                        if matcher.matches(&path, raw) {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                },
            )?;
        }
        match self.program.execute(&context)? {
            Value::Bool(matched) => Ok(matched),
            _ => bail!("CEL matcher must return bool"),
        }
    }
}

fn expand_placeholders(source: &str) -> Result<(String, Vec<(String, String)>)> {
    let mut expanded = String::with_capacity(source.len());
    let mut placeholders = Vec::new();
    let mut names: HashMap<String, String> = HashMap::new();
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut delim_depth: usize = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            expanded.push_str(&source[start..i]);
            continue;
        }
        if let Some((prefix_len, raw, quote, triple)) = detect_cel_string(bytes, i) {
            let start = i;
            i += prefix_len + if triple { 3 } else { 1 };
            while i < bytes.len() {
                if !raw && bytes[i] == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        let ch = source[i..].chars().next().expect("valid UTF-8");
                        i += ch.len_utf8();
                    }
                    continue;
                }
                if triple {
                    if bytes.get(i..i + 3) == Some(&[quote, quote, quote]) {
                        while bytes.get(i + 3) == Some(&quote) {
                            i += 1;
                        }
                        i += 3;
                        break;
                    }
                } else if bytes[i] == quote {
                    i += 1;
                    break;
                }
                let ch = source[i..].chars().next().expect("valid UTF-8");
                i += ch.len_utf8();
            }
            expanded.push_str(&source[start..i]);
            continue;
        }
        let escaped = bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'{');
        let brace_pos = if escaped { i + 1 } else { i };
        if bytes[brace_pos] == b'{'
            && let Some((name, close_pos)) = parse_placeholder(source, brace_pos)
        {
            if escaped {
                expanded.push_str(&source[brace_pos..=close_pos]);
            } else if let Some(variable) = names.get(name) {
                expanded.push_str(variable);
            } else {
                let variable = format!("__raddy_placeholder_{}", placeholders.len());
                placeholders.push((variable.clone(), name.to_owned()));
                names.insert(name.to_owned(), variable.clone());
                expanded.push_str(&variable);
            }
            i = close_pos + 1;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => {
                delim_depth += 1;
                if delim_depth > MAX_PAREN_DEPTH {
                    bail!("CEL expression exceeds maximum nesting depth of {MAX_PAREN_DEPTH}");
                }
            }
            b')' | b']' | b'}' => {
                delim_depth = delim_depth.saturating_sub(1);
            }
            _ => {}
        }
        let ch = source[i..].chars().next().expect("valid UTF-8");
        expanded.push(ch);
        i += ch.len_utf8();
    }
    Ok((expanded, placeholders))
}

fn detect_cel_string(bytes: &[u8], i: usize) -> Option<(usize, bool, u8, bool)> {
    let prev_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
    let (prefix_len, raw) = match bytes[i] {
        b'"' | b'\'' => (0, false),
        b'r' | b'R' if !prev_ident => match bytes.get(i + 1) {
            Some(b'b' | b'B') => (2, true),
            _ => (1, true),
        },
        b'b' | b'B' if !prev_ident => match bytes.get(i + 1) {
            Some(b'r' | b'R') => (2, true),
            _ => (1, false),
        },
        _ => return None,
    };
    let quote = *bytes.get(i + prefix_len)?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let triple = bytes.get(i + prefix_len..i + prefix_len + 3) == Some(&[quote, quote, quote]);
    Some((prefix_len, raw, quote, triple))
}

fn parse_placeholder(source: &str, brace_pos: usize) -> Option<(&str, usize)> {
    let bytes = source.as_bytes();
    let start = brace_pos + 1;
    let first = *bytes.get(start)?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let mut end = start + 1;
    while let Some(&b) = bytes.get(end) {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-') {
            end += 1;
        } else {
            break;
        }
    }
    if end > start + 1 && bytes.get(end) == Some(&b'}') {
        Some((&source[start..end], end))
    } else {
        None
    }
}

fn compile_cel_regex(
    pattern: &str,
    compiled_regexes: &mut HashMap<String, regex::Regex>,
) -> Result<()> {
    if !compiled_regexes.contains_key(pattern) {
        let re = regex::RegexBuilder::new(pattern)
            .size_limit(CEL_REGEX_SIZE_LIMIT)
            .dfa_size_limit(CEL_REGEX_DFA_SIZE_LIMIT)
            .build()
            .map_err(|error| anyhow::anyhow!("invalid CEL regex {pattern:?}: {error}"))?;
        compiled_regexes.insert(pattern.to_owned(), re);
    }
    Ok(())
}

fn validate_top_level_bool(expr: &Expr) -> Result<()> {
    match expr {
        Expr::Literal(LiteralValue::Boolean(_)) => Ok(()),
        Expr::Literal(_) | Expr::Ident(_) | Expr::List(_) | Expr::Map(_) | Expr::Struct(_) => {
            bail!("CEL matcher must return bool")
        }
        Expr::Call(call) => {
            let func = call.func_name.as_str();
            if call.target.is_none()
                && matches!(
                    func,
                    "_+_"
                        | "_-_"
                        | "_*_"
                        | "_/_"
                        | "_%_"
                        | "-_"
                        | "string"
                        | "int"
                        | "uint"
                        | "double"
                        | "bytes"
                        | "size"
                        | "type"
                )
            {
                bail!("CEL matcher must return bool");
            }
            if call.target.is_some() && func == "size" {
                bail!("CEL matcher must return bool");
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_ast(
    expr: &Expr,
    compiled_paths: &mut HashMap<String, crate::server::PathMatcher>,
    compiled_regexes: &mut HashMap<String, regex::Regex>,
    depth: usize,
) -> Result<()> {
    if depth > MAX_AST_DEPTH {
        bail!("CEL expression exceeds maximum nesting depth of {MAX_AST_DEPTH}");
    }
    let next = depth + 1;
    match expr {
        Expr::Call(call) => {
            let func = call.func_name.as_str();
            if let Some(target) = &call.target {
                if !is_supported_method(func) {
                    bail!("unsupported CEL method {func:?}");
                }
                if func == "matches" {
                    if call.args.len() != 1 {
                        bail!("CEL matches() method expects exactly one regex literal");
                    }
                    let Expr::Literal(LiteralValue::String(pattern)) = &call.args[0].expr else {
                        bail!("CEL matches() requires a string literal regex");
                    };
                    compile_cel_regex(pattern, compiled_regexes)?;
                }
                validate_ast(&target.expr, compiled_paths, compiled_regexes, next)?;
            } else {
                if !is_cel_operator(func) && !is_supported_free_function(func) {
                    bail!("unsupported CEL function {func:?}");
                }
                match func {
                    "method" => {
                        if call.args.is_empty() {
                            bail!("CEL method() requires at least one argument");
                        }
                        for arg in &call.args {
                            if let Expr::Literal(lit) = &arg.expr
                                && !matches!(lit, LiteralValue::String(_))
                            {
                                bail!("CEL method() expects string arguments");
                            }
                        }
                    }
                    "path" => {
                        if call.args.is_empty() {
                            bail!("CEL path() requires at least one argument");
                        }
                        for arg in &call.args {
                            let Expr::Literal(LiteralValue::String(pattern)) = &arg.expr else {
                                bail!("CEL path() requires string literal arguments");
                            };
                            let pattern: &str = pattern;
                            crate::routes::validate_match_path(pattern)?;
                            if !compiled_paths.contains_key(pattern) {
                                compiled_paths.insert(
                                    pattern.to_owned(),
                                    crate::server::PathMatcher::new(pattern)?,
                                );
                            }
                        }
                    }
                    "matches" | "__raddy_matches" => {
                        if call.args.len() != 2 {
                            bail!("CEL matches() requires target and regex literal arguments");
                        }
                        let Expr::Literal(LiteralValue::String(pattern)) = &call.args[1].expr
                        else {
                            bail!("CEL matches() requires a string literal regex");
                        };
                        compile_cel_regex(pattern, compiled_regexes)?;
                    }
                    _ => {}
                }
            }
            for arg in &call.args {
                validate_ast(&arg.expr, compiled_paths, compiled_regexes, next)?;
            }
        }
        Expr::Select(select) => {
            validate_ast(&select.operand.expr, compiled_paths, compiled_regexes, next)?
        }
        Expr::List(list) => {
            for elem in &list.elements {
                validate_ast(&elem.expr, compiled_paths, compiled_regexes, next)?;
            }
        }
        Expr::Map(map) => {
            for entry in &map.entries {
                if let EntryExpr::MapEntry(e) = &entry.expr {
                    validate_ast(&e.key.expr, compiled_paths, compiled_regexes, next)?;
                    validate_ast(&e.value.expr, compiled_paths, compiled_regexes, next)?;
                }
            }
        }
        Expr::Struct(s) => {
            for entry in &s.entries {
                if let EntryExpr::StructField(f) = &entry.expr {
                    validate_ast(&f.value.expr, compiled_paths, compiled_regexes, next)?;
                }
            }
        }
        Expr::Comprehension(comp) => {
            validate_ast(
                &comp.iter_range.expr,
                compiled_paths,
                compiled_regexes,
                next,
            )?;
            validate_ast(&comp.accu_init.expr, compiled_paths, compiled_regexes, next)?;
            validate_ast(&comp.loop_cond.expr, compiled_paths, compiled_regexes, next)?;
            validate_ast(&comp.loop_step.expr, compiled_paths, compiled_regexes, next)?;
            validate_ast(&comp.result.expr, compiled_paths, compiled_regexes, next)?;
        }
        Expr::Literal(_) | Expr::Ident(_) | Expr::Unspecified => {}
    }
    Ok(())
}

fn is_cel_operator(name: &str) -> bool {
    matches!(
        name,
        "_?_:_"
            | "_&&_"
            | "_||_"
            | "!_"
            | "_-_"
            | "_+_"
            | "_*_"
            | "_/_"
            | "_%_"
            | "_==_"
            | "_!=_"
            | "_>=_"
            | "_<=_"
            | "_>_"
            | "_<_"
            | "-_"
            | "_[_]"
            | "_[?_]"
            | "_?._"
            | "@not_strictly_false"
            | "@in"
            | "__raddy_matches"
    )
}

fn is_supported_method(name: &str) -> bool {
    matches!(
        name,
        "startsWith" | "endsWith" | "contains" | "matches" | "size"
    )
}

fn is_supported_free_function(name: &str) -> bool {
    matches!(
        name,
        "method"
            | "path"
            | "bool"
            | "bytes"
            | "double"
            | "dyn"
            | "int"
            | "string"
            | "type"
            | "uint"
            | "size"
            | "matches"
    )
}

fn method(
    context: &FunctionContext<'_, '_>,
    Arguments(values): Arguments,
) -> std::result::Result<bool, cel::ExecutionError> {
    let Some(current) = context.ptx.get_variable("__raddy_method") else {
        return Ok(false);
    };
    let Some(current) = current.downcast_ref::<cel::common::types::CelString>() else {
        return Ok(false);
    };
    for value in values.iter() {
        let Value::String(candidate) = value else {
            return Err(context.error("method expects string arguments"));
        };
        if candidate.as_str().eq_ignore_ascii_case(current.inner()) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn environment() -> &'static Arc<Env> {
    static ENVIRONMENT: OnceLock<Arc<Env>> = OnceLock::new();
    ENVIRONMENT.get_or_init(|| {
        let mut env = Env::stdlib();
        env.set_options(RuntimeOptions::default().with_max_iterations(4096));
        env.add_macro(Macro::global("matches", 2, |helper, _target, args| {
            let pat = args.pop().expect("arity 2");
            let hay = args.pop().expect("arity 2");
            Ok(Some(helper.next_expr(Expr::Call(CallExpr {
                func_name: "__raddy_matches".to_owned(),
                target: None,
                args: vec![hay, pat],
            }))))
        }))
        .expect("register matches global macro");
        env.add_macro(Macro::receiver("matches", 1, |helper, target, args| {
            let Some(hay) = target.take() else {
                return Ok(None);
            };
            let pat = args.pop().expect("arity 1");
            Ok(Some(helper.next_expr(Expr::Call(CallExpr {
                func_name: "__raddy_matches".to_owned(),
                target: None,
                args: vec![hay, pat],
            }))))
        }))
        .expect("register matches receiver macro");
        Arc::new(env)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_scanner_skips_cel_string_literals() {
        let expr = Expression::new(r#"{path} == "/users/{id}" || {path} == r'/raw/{name}' || {path} == """/triple/{key}""" || {path} == "\"{escaped}\"""#).unwrap();
        assert_eq!(expr.placeholders.len(), 1);
        assert_eq!(expr.placeholders[0].1, "path");
        assert!(
            expr.matches(|name| match name {
                "path" => Value::from("/users/{id}"),
                _ => Value::from(""),
            })
            .unwrap()
        );
        assert!(
            expr.matches(|name| match name {
                "path" => Value::from("/raw/{name}"),
                _ => Value::from(""),
            })
            .unwrap()
        );
        assert!(
            expr.matches(|name| match name {
                "path" => Value::from("/triple/{key}"),
                _ => Value::from(""),
            })
            .unwrap()
        );
        assert!(
            expr.matches(|name| match name {
                "path" => Value::from("\"{escaped}\""),
                _ => Value::from(""),
            })
            .unwrap()
        );
        assert!(
            !expr
                .matches(|name| match name {
                    "path" => Value::from("/other"),
                    _ => Value::from(""),
                })
                .unwrap()
        );
    }

    #[test]
    fn placeholder_scanner_skips_comments_and_four_quote_triple_strings() {
        let with_comment =
            Expression::new("// don't expand {header.X-Unused}\n{path} == \"/ok\"").unwrap();
        assert_eq!(with_comment.placeholders.len(), 1);
        assert_eq!(with_comment.placeholders[0].1, "path");
        assert!(
            with_comment
                .matches(|name| match name {
                    "path" => Value::from("/ok"),
                    _ => Value::from(""),
                })
                .unwrap()
        );

        let (expanded, placeholders) = expand_placeholders(r#""""say "hi"""" == {path}"#).unwrap();
        assert_eq!(expanded, r#""""say "hi"""" == __raddy_placeholder_0"#);
        assert_eq!(placeholders.len(), 1);
        assert_eq!(placeholders[0].1, "path");

        let escaped_triple = Expression::new(r#""""say "hi\"""" == {path}"#).unwrap();
        assert_eq!(escaped_triple.placeholders.len(), 1);
        assert!(
            escaped_triple
                .matches(|name| match name {
                    "path" => Value::from(r#"say "hi""#),
                    _ => Value::from(""),
                })
                .unwrap()
        );
    }

    #[test]
    fn compile_time_validates_functions_and_path_arguments() {
        for invalid in [
            r#"unknown_fn("a")"#,
            r#"header("X-Auth", "1")"#,
            r#"query("a=1")"#,
            r#"method()"#,
            r#"method(123)"#,
            r#"path()"#,
            r#"path(123)"#,
            r#"path("/bad/[")"#,
            r#"path("/invalid%")"#,
            r#"path({header.X-Pattern})"#,
            r#"matches({path}, {header.X-Regex})"#,
            r#"{path}.matches({header.X-Regex})"#,
            r#"{path}.matches("[unclosed")"#,
            r#"{path}.bogus()"#,
            r#"{path}"#,
            r#"1 + 2"#,
            r#"{path}.size()"#,
            r#"duration("1s") == duration("1s")"#,
            r#"timestamp("2026-01-01T00:00:00Z") == timestamp("2026-01-01T00:00:00Z")"#,
            r#"{path}.getFullYear() == 2026"#,
            r#"{path}.getHours() == 0"#,
            r#"max(1, 2) == 2"#,
            r#"min(1, 2) == 1"#,
            r#"list([1]) == [1]"#,
            r#"map({"a": 1}) == {"a": 1}"#,
            r#"null_type(null) == null"#,
            r#"has(1, 2) == true"#,
            r#"_unknown_fn("a") == true"#,
        ] {
            assert!(Expression::new(invalid).is_err(), "{invalid}");
        }

        // Valid type identifiers, conversions, macros, and comprehensions remain callable at runtime.
        for valid in [
            r#"type([1, 2]) == list && type({"a": 1}) == map && type(null) == null_type"#,
            r#"has({"a": 1}.a) && [1, 2, 3].exists(x, x == 2) && size("abc") == 3"#,
            r#"int("42") == 42 && uint(7) == 7u && string(123) == "123" && bool("true")"#,
        ] {
            let expr = Expression::new(valid).expect(valid);
            assert!(expr.matches(|_| Value::from("")).unwrap(), "{valid}");
        }

        // Deeply nested delimiters and deep binary AST chains are both rejected safely.
        let deep_parens = format!("{}true{}", "(".repeat(70), " || false)".repeat(70));
        assert!(Expression::new(&deep_parens).is_err());
        let deep_chain = format!("{}1 == 71", "1 + ".repeat(70));
        assert!(Expression::new(&deep_chain).is_err());
    }

    #[test]
    fn precompiled_matches_works_as_function_and_method() {
        let free_fn = Expression::new(r#"matches({path}, "^/api/v[0-9]+/")"#).unwrap();
        let method_fn = Expression::new(r#"{path}.matches("^/api/v[0-9]+/")"#).unwrap();
        assert_eq!(free_fn.compiled_regexes.len(), 1);
        assert_eq!(method_fn.compiled_regexes.len(), 1);
        for expr in [&free_fn, &method_fn] {
            assert!(
                expr.matches(|name| match name {
                    "path" => Value::from("/api/v2/items"),
                    _ => Value::from(""),
                })
                .unwrap()
            );
            assert!(
                !expr
                    .matches(|name| match name {
                        "path" => Value::from("/web/home"),
                        _ => Value::from(""),
                    })
                    .unwrap()
            );
        }
    }

    #[test]
    fn method_and_precompiled_path_work_at_runtime() {
        let expr =
            Expression::new(r#"method("get", "HEAD") && path("/api/*", "/v[12]/*")"#).unwrap();
        assert!(expr.uses_method);
        assert!(expr.uses_path);
        assert_eq!(expr.compiled_paths.len(), 2);
        assert!(
            expr.matches(|name| match name {
                "method" => Value::from("GET"),
                "http.request.uri.path.escaped" => Value::from("/v1/items"),
                _ => Value::from(""),
            })
            .unwrap()
        );
        assert!(
            expr.matches(|name| match name {
                "method" => Value::from("HEAD"),
                "http.request.uri.path.escaped" => Value::from("/api/health"),
                _ => Value::from(""),
            })
            .unwrap()
        );
        assert!(
            !expr
                .matches(|name| match name {
                    "method" => Value::from("POST"),
                    "http.request.uri.path.escaped" => Value::from("/api/health"),
                    _ => Value::from(""),
                })
                .unwrap()
        );
        assert!(
            !expr
                .matches(|name| match name {
                    "method" => Value::from("GET"),
                    "http.request.uri.path.escaped" => Value::from("/v3/items"),
                    _ => Value::from(""),
                })
                .unwrap()
        );
    }
}
