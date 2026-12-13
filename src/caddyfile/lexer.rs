use std::{ops::Range, path::PathBuf, sync::Arc};

use anyhow::{Result, anyhow};

#[derive(Clone, Debug)]
pub struct Token {
    pub text: String,
    pub line: usize,
    pub column: usize,
    pub new_line: bool,
    pub quoted: bool,
    pub source: Option<Arc<PathBuf>>,
    pub structural: bool,
}

impl Token {
    pub fn error(&self, message: impl std::fmt::Display) -> anyhow::Error {
        if let Some(source) = &self.source {
            anyhow!(
                "{}:{}:{}: {message}",
                source.display(),
                self.line,
                self.column
            )
        } else {
            anyhow!("{}:{}: {message}", self.line, self.column)
        }
    }
}

#[cfg(test)]
pub fn tokenize(input: &str) -> Result<Vec<Token>> {
    tokenize_with_substituted(input, &[])
}

pub(super) fn tokenize_with_substituted(
    input: &str,
    substituted: &[Range<usize>],
) -> Result<Vec<Token>> {
    let (stripped, bom) = match input.strip_prefix('\u{feff}') {
        Some(rest) => (rest, '\u{feff}'.len_utf8()),
        None => (input, 0),
    };
    let mut lexer = Lexer::new(stripped);
    let mut tokens = Vec::new();
    let mut previous_end = 0;
    let mut sub_index = 0;
    while let Some(character) = lexer.peek() {
        if character.is_whitespace() {
            lexer.bump();
            continue;
        }
        if character == '#' {
            while lexer.peek().is_some_and(|character| character != '\n') {
                lexer.bump();
            }
            continue;
        }
        if lexer.is_structural_brace() {
            tokens.push(Token {
                text: character.to_string(),
                line: lexer.line,
                column: lexer.column,
                new_line: lexer.line != previous_end,
                quoted: false,
                source: None,
                structural: true,
            });
            previous_end = lexer.line;
            lexer.bump();
            continue;
        }
        let line = lexer.line;
        let column = lexer.column;
        let mut segments: Vec<(bool, String)> = Vec::new();
        let mut quoted = false;
        let push_char = |segments: &mut Vec<(bool, String)>, from_env: bool, ch: char| {
            if let Some((last_env, text)) = segments.last_mut()
                && *last_env == from_env
            {
                text.push(ch);
            } else {
                let mut text = String::new();
                text.push(ch);
                segments.push((from_env, text));
            }
        };
        while let Some(character) = lexer.peek() {
            if character.is_whitespace() || character == '#' || lexer.is_structural_brace() {
                break;
            }
            match character {
                '"' | '`' => {
                    quoted = true;
                    let raw = character == '`';
                    lexer.bump();
                    loop {
                        let offset = lexer.offset + bom;
                        let from_env = is_substituted(substituted, &mut sub_index, offset);
                        match lexer.bump() {
                            Some(character) if character == if raw { '`' } else { '"' } => break,
                            Some('\\') if !raw => match lexer.bump() {
                                Some('"') => push_char(&mut segments, from_env, '"'),
                                Some('\\') => push_char(&mut segments, from_env, '\\'),
                                Some('n') => push_char(&mut segments, from_env, '\n'),
                                Some('r') => push_char(&mut segments, from_env, '\r'),
                                Some('t') => push_char(&mut segments, from_env, '\t'),
                                Some('\n') => {}
                                Some('\r') if lexer.peek() == Some('\n') => {
                                    lexer.bump();
                                }
                                Some(escape) => {
                                    return Err(anyhow!(
                                        "{}:{}: unsupported escape \\{escape}",
                                        lexer.line,
                                        lexer.column
                                    ));
                                }
                                None => {
                                    return Err(anyhow!("{line}:{column}: unterminated escape"));
                                }
                            },
                            Some(character) => push_char(&mut segments, from_env, character),
                            None => {
                                return Err(anyhow!("{line}:{column}: unterminated quoted string"));
                            }
                        }
                    }
                }
                _ => {
                    let offset = lexer.offset + bom;
                    let from_env = is_substituted(substituted, &mut sub_index, offset);
                    push_char(&mut segments, from_env, character);
                    lexer.bump();
                }
            }
        }
        let mut text = String::new();
        for (from_env, segment) in segments {
            if from_env {
                text.push_str(&segment);
            } else {
                let expanded = crate::config::expand_env_placeholders(&segment)
                    .map_err(|error| anyhow!("{line}:{column}: {error}"))?;
                text.push_str(&expanded);
            }
        }
        tokens.push(Token {
            text,
            line,
            column,
            new_line: line != previous_end,
            quoted,
            source: None,
            structural: false,
        });
        previous_end = lexer.line;
    }
    Ok(tokens)
}

fn is_substituted(substituted: &[Range<usize>], index: &mut usize, offset: usize) -> bool {
    while let Some(range) = substituted.get(*index) {
        if offset < range.start {
            return false;
        }
        if offset < range.end {
            return true;
        }
        *index += 1;
    }
    false
}

struct Lexer<'a> {
    input: &'a str,
    offset: usize,
    line: usize,
    column: usize,
    placeholder: bool,
}

impl<'a> Lexer<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            offset: 0,
            line: 1,
            column: 1,
            placeholder: false,
        }
    }

    fn rest(&self) -> &'a str {
        &self.input[self.offset..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn is_structural_brace(&self) -> bool {
        match self.peek() {
            Some('{') => !self.starts_placeholder(),
            Some('}') => !self.placeholder,
            _ => false,
        }
    }

    fn starts_placeholder(&self) -> bool {
        let Some(rest) = self.rest().strip_prefix('{') else {
            return false;
        };
        if let Some(indices) = rest.strip_prefix("args[") {
            let length = indices
                .bytes()
                .take_while(|byte| byte.is_ascii_digit() || *byte == b':')
                .count();
            if indices.as_bytes().get(length..length + 2) == Some(b"]}") {
                return true;
            }
        }
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 && rest.as_bytes().get(digits) == Some(&b',') {
            let after_comma = &rest.as_bytes()[digits + 1..];
            let max_digits = after_comma
                .iter()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            if after_comma.get(max_digits) == Some(&b'}') {
                return true;
            }
        }
        let length = rest
            .bytes()
            .take_while(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'?')
            })
            .count();
        length != 0 && rest.as_bytes().get(length) == Some(&b'}')
    }

    fn bump(&mut self) -> Option<char> {
        if self.starts_placeholder() {
            self.placeholder = true;
        }
        let character = self.peek()?;
        self.offset += character.len_utf8();
        if character == '\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        if character == '}' && self.placeholder {
            self.placeholder = false;
        }
        Some(character)
    }
}
