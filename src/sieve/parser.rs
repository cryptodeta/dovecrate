use thiserror::Error;

use crate::sieve::ast::{
    AddressPart, Command, MatchType, Script, SetModifier, SizeComparator, Test, VacationParams,
};

/// Errors returned while lexing or parsing a Sieve script.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("unexpected end of input")]
    UnexpectedEof,

    #[error("unexpected token: expected {expected}, found {found}")]
    UnexpectedToken { expected: String, found: String },

    #[error("unterminated string literal")]
    UnterminatedString,

    #[error("invalid number literal: {0}")]
    InvalidNumber(String),

    #[error("unknown command: {0}")]
    UnknownCommand(String),

    #[error("unknown test: {0}")]
    UnknownTest(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Tag(String),
    Str(String),
    Number(u64),
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semi,
}

fn tokenize(input: &str) -> Result<Vec<Token>, ParseError> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Hash line comment
        if ch == '#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Bracketed /* ... */ comment
        if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }

        match ch {
            '{' => {
                tokens.push(Token::LBrace);
                i += 1;
            }
            '}' => {
                tokens.push(Token::RBrace);
                i += 1;
            }
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            '[' => {
                tokens.push(Token::LBracket);
                i += 1;
            }
            ']' => {
                tokens.push(Token::RBracket);
                i += 1;
            }
            ',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            ';' => {
                tokens.push(Token::Semi);
                i += 1;
            }
            '"' => {
                i += 1;
                let mut out = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let c = bytes[i] as char;
                    if c == '\\' && i + 1 < bytes.len() {
                        i += 1;
                        out.push(bytes[i] as char);
                        i += 1;
                    } else if c == '"' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        out.push(c);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(ParseError::UnterminatedString);
                }
                tokens.push(Token::Str(out));
            }
            ':' => {
                i += 1;
                let start = i;
                while i < bytes.len()
                    && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_')
                {
                    i += 1;
                }
                let tag = input[start..i].to_ascii_lowercase();
                tokens.push(Token::Tag(tag));
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while i < bytes.len() && (bytes[i] as char).is_ascii_digit() {
                    i += 1;
                }
                let mut val: u64 = input[start..i]
                    .parse()
                    .map_err(|_| ParseError::InvalidNumber(input[start..i].to_string()))?;
                if i < bytes.len() {
                    let mult = match (bytes[i] as char).to_ascii_uppercase() {
                        'K' => {
                            i += 1;
                            1024
                        }
                        'M' => {
                            i += 1;
                            1024 * 1024
                        }
                        'G' => {
                            i += 1;
                            1024 * 1024 * 1024
                        }
                        _ => 1,
                    };
                    val = val.saturating_mul(mult);
                }
                tokens.push(Token::Number(val));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                while i < bytes.len()
                    && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_')
                {
                    i += 1;
                }
                let ident = input[start..i].to_ascii_lowercase();
                // Handle RFC 5228 multiline "text:" literal
                if ident == "text" && i < bytes.len() && bytes[i] == b':' {
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'\n' {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                    let mut body = String::new();
                    let mut closed = false;
                    while i < bytes.len() {
                        let line_start = i;
                        while i < bytes.len() && bytes[i] != b'\n' {
                            i += 1;
                        }
                        let raw_line = input[line_start..i].trim_end_matches('\r');
                        if i < bytes.len() {
                            i += 1;
                        }
                        if raw_line == "." {
                            closed = true;
                            break;
                        }
                        let unstuffed = raw_line.strip_prefix("..").map_or(raw_line, |rest| rest);
                        if !body.is_empty() {
                            body.push('\n');
                        }
                        body.push_str(unstuffed);
                    }
                    if !closed {
                        return Err(ParseError::UnterminatedString);
                    }
                    tokens.push(Token::Str(body));
                } else {
                    tokens.push(Token::Ident(ident));
                }
            }
            other => {
                return Err(ParseError::UnexpectedToken {
                    expected: "valid token".into(),
                    found: other.to_string(),
                });
            }
        }
    }

    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Result<Token, ParseError> {
        if self.pos >= self.tokens.len() {
            return Err(ParseError::UnexpectedEof);
        }
        let tok = self.tokens[self.pos].clone();
        self.pos += 1;
        Ok(tok)
    }

    fn expect(&mut self, expected: &Token) -> Result<(), ParseError> {
        let tok = self.next()?;
        if &tok == expected {
            Ok(())
        } else {
            Err(ParseError::UnexpectedToken {
                expected: format!("{expected:?}"),
                found: format!("{tok:?}"),
            })
        }
    }

    fn expect_string(&mut self) -> Result<String, ParseError> {
        match self.next()? {
            Token::Str(s) => Ok(s),
            other => Err(ParseError::UnexpectedToken {
                expected: "string".into(),
                found: format!("{other:?}"),
            }),
        }
    }

    fn parse_string_list(&mut self) -> Result<Vec<String>, ParseError> {
        match self.peek() {
            Some(Token::Str(_)) => Ok(vec![self.expect_string()?]),
            Some(Token::LBracket) => {
                self.next()?;
                let mut items = Vec::new();
                while !matches!(self.peek(), Some(Token::RBracket)) {
                    items.push(self.expect_string()?);
                    if matches!(self.peek(), Some(Token::Comma)) {
                        self.next()?;
                    }
                }
                self.expect(&Token::RBracket)?;
                Ok(items)
            }
            other => Err(ParseError::UnexpectedToken {
                expected: "string or string list".into(),
                found: format!("{other:?}"),
            }),
        }
    }

    fn parse_block(&mut self) -> Result<Vec<Command>, ParseError> {
        self.expect(&Token::LBrace)?;
        let mut cmds = Vec::new();
        while !matches!(self.peek(), Some(Token::RBrace)) {
            cmds.push(self.parse_command()?);
        }
        self.expect(&Token::RBrace)?;
        Ok(cmds)
    }

    fn parse_command(&mut self) -> Result<Command, ParseError> {
        let ident = match self.next()? {
            Token::Ident(name) => name,
            other => {
                return Err(ParseError::UnexpectedToken {
                    expected: "command identifier".into(),
                    found: format!("{other:?}"),
                });
            }
        };

        match ident.as_str() {
            "require" => {
                let caps = self.parse_string_list()?;
                self.expect(&Token::Semi)?;
                Ok(Command::Require(caps))
            }
            "keep" => {
                self.expect(&Token::Semi)?;
                Ok(Command::Keep)
            }
            "discard" => {
                self.expect(&Token::Semi)?;
                Ok(Command::Discard)
            }
            "stop" => {
                self.expect(&Token::Semi)?;
                Ok(Command::Stop)
            }
            "fileinto" => {
                let mailbox = self.expect_string()?;
                self.expect(&Token::Semi)?;
                Ok(Command::FileInto(mailbox))
            }
            "redirect" => {
                let target = self.expect_string()?;
                self.expect(&Token::Semi)?;
                Ok(Command::Redirect(target))
            }
            "reject" => {
                let reason = self.expect_string()?;
                self.expect(&Token::Semi)?;
                Ok(Command::Reject(reason))
            }
            "addflag" => {
                let flags = self.parse_string_list()?;
                self.expect(&Token::Semi)?;
                Ok(Command::AddFlag(flags))
            }
            "setflag" => {
                let flags = self.parse_string_list()?;
                self.expect(&Token::Semi)?;
                Ok(Command::SetFlag(flags))
            }
            "removeflag" => {
                let flags = self.parse_string_list()?;
                self.expect(&Token::Semi)?;
                Ok(Command::RemoveFlag(flags))
            }
            "set" => {
                let mut modifiers = Vec::new();
                while let Some(Token::Tag(tag)) = self.peek().cloned() {
                    self.next()?;
                    match tag.as_str() {
                        "lower" => modifiers.push(SetModifier::Lower),
                        "upper" => modifiers.push(SetModifier::Upper),
                        "lowerfirst" => modifiers.push(SetModifier::LowerFirst),
                        "upperfirst" => modifiers.push(SetModifier::UpperFirst),
                        "quotewildcard" => modifiers.push(SetModifier::QuoteWildcard),
                        "length" => modifiers.push(SetModifier::Length),
                        _ => {}
                    }
                }
                let name = self.expect_string()?;
                let value = self.expect_string()?;
                self.expect(&Token::Semi)?;
                Ok(Command::Set {
                    modifiers,
                    name,
                    value,
                })
            }
            "vacation" => {
                let mut days = None;
                let mut subject = None;
                let mut from = None;
                let mut handle = None;
                while let Some(Token::Tag(tag)) = self.peek().cloned() {
                    self.next()?;
                    match tag.as_str() {
                        "days" => match self.next()? {
                            Token::Number(n) => days = Some(n as u32),
                            other => {
                                return Err(ParseError::UnexpectedToken {
                                    expected: "number".into(),
                                    found: format!("{other:?}"),
                                });
                            }
                        },
                        "subject" => subject = Some(self.expect_string()?),
                        "from" => from = Some(self.expect_string()?),
                        "handle" => handle = Some(self.expect_string()?),
                        _ => {
                            let _ = self.next()?;
                        }
                    }
                }
                let reason = self.expect_string()?;
                self.expect(&Token::Semi)?;
                Ok(Command::Vacation(VacationParams {
                    days,
                    subject,
                    from,
                    handle,
                    reason,
                }))
            }
            "if" => {
                let first_test = self.parse_test()?;
                let first_block = self.parse_block()?;
                let mut branches = vec![(first_test, first_block)];
                let mut else_branch = None;

                while let Some(Token::Ident(kw)) = self.peek().cloned() {
                    if kw == "elsif" {
                        self.next()?;
                        let t = self.parse_test()?;
                        let b = self.parse_block()?;
                        branches.push((t, b));
                    } else if kw == "else" {
                        self.next()?;
                        else_branch = Some(self.parse_block()?);
                        break;
                    } else {
                        break;
                    }
                }

                Ok(Command::If {
                    branches,
                    else_branch,
                })
            }
            other => Err(ParseError::UnknownCommand(other.to_string())),
        }
    }

    fn parse_test(&mut self) -> Result<Test, ParseError> {
        let ident = match self.next()? {
            Token::Ident(name) => name,
            other => {
                return Err(ParseError::UnexpectedToken {
                    expected: "test identifier".into(),
                    found: format!("{other:?}"),
                });
            }
        };

        match ident.as_str() {
            "true" => Ok(Test::True),
            "false" => Ok(Test::False),
            "not" => Ok(Test::Not(Box::new(self.parse_test()?))),
            "allof" => Ok(Test::AllOf(self.parse_test_list()?)),
            "anyof" => Ok(Test::AnyOf(self.parse_test_list()?)),
            "exists" => Ok(Test::Exists(self.parse_string_list()?)),
            "header" => {
                let mut match_type = MatchType::Is;
                while let Some(Token::Tag(tag)) = self.peek().cloned() {
                    self.next()?;
                    match tag.as_str() {
                        "is" => match_type = MatchType::Is,
                        "contains" => match_type = MatchType::Contains,
                        "matches" => match_type = MatchType::Matches,
                        "regex" => match_type = MatchType::Regex,
                        "comparator" => {
                            let _ = self.expect_string()?;
                        }
                        _ => {}
                    }
                }
                let headers = self.parse_string_list()?;
                let keys = self.parse_string_list()?;
                Ok(Test::Header {
                    match_type,
                    headers,
                    keys,
                })
            }
            "address" => {
                let mut part = AddressPart::All;
                let mut match_type = MatchType::Is;
                while let Some(Token::Tag(tag)) = self.peek().cloned() {
                    self.next()?;
                    match tag.as_str() {
                        "all" => part = AddressPart::All,
                        "localpart" => part = AddressPart::LocalPart,
                        "domain" => part = AddressPart::Domain,
                        "user" => part = AddressPart::User,
                        "detail" => part = AddressPart::Detail,
                        "is" => match_type = MatchType::Is,
                        "contains" => match_type = MatchType::Contains,
                        "matches" => match_type = MatchType::Matches,
                        "regex" => match_type = MatchType::Regex,
                        "comparator" => {
                            let _ = self.expect_string()?;
                        }
                        _ => {}
                    }
                }
                let headers = self.parse_string_list()?;
                let keys = self.parse_string_list()?;
                Ok(Test::Address {
                    part,
                    match_type,
                    headers,
                    keys,
                })
            }
            "envelope" => {
                let mut part = AddressPart::All;
                let mut match_type = MatchType::Is;
                while let Some(Token::Tag(tag)) = self.peek().cloned() {
                    self.next()?;
                    match tag.as_str() {
                        "all" => part = AddressPart::All,
                        "localpart" => part = AddressPart::LocalPart,
                        "domain" => part = AddressPart::Domain,
                        "user" => part = AddressPart::User,
                        "detail" => part = AddressPart::Detail,
                        "is" => match_type = MatchType::Is,
                        "contains" => match_type = MatchType::Contains,
                        "matches" => match_type = MatchType::Matches,
                        "regex" => match_type = MatchType::Regex,
                        "comparator" => {
                            let _ = self.expect_string()?;
                        }
                        _ => {}
                    }
                }
                let fields = self.parse_string_list()?;
                let keys = self.parse_string_list()?;
                Ok(Test::Envelope {
                    part,
                    match_type,
                    fields,
                    keys,
                })
            }
            "string" => {
                let mut match_type = MatchType::Is;
                while let Some(Token::Tag(tag)) = self.peek().cloned() {
                    self.next()?;
                    match tag.as_str() {
                        "is" => match_type = MatchType::Is,
                        "contains" => match_type = MatchType::Contains,
                        "matches" => match_type = MatchType::Matches,
                        "regex" => match_type = MatchType::Regex,
                        "comparator" => {
                            let _ = self.expect_string()?;
                        }
                        _ => {}
                    }
                }
                let sources = self.parse_string_list()?;
                let keys = self.parse_string_list()?;
                Ok(Test::StringTest {
                    match_type,
                    sources,
                    keys,
                })
            }
            "environment" => {
                let mut match_type = MatchType::Is;
                while let Some(Token::Tag(tag)) = self.peek().cloned() {
                    self.next()?;
                    match tag.as_str() {
                        "is" => match_type = MatchType::Is,
                        "contains" => match_type = MatchType::Contains,
                        "matches" => match_type = MatchType::Matches,
                        "regex" => match_type = MatchType::Regex,
                        "comparator" => {
                            let _ = self.expect_string()?;
                        }
                        _ => {}
                    }
                }
                let name = self.expect_string()?;
                let keys = self.parse_string_list()?;
                Ok(Test::Environment {
                    match_type,
                    name,
                    keys,
                })
            }
            "size" => {
                let comparator = match self.next()? {
                    Token::Tag(t) if t == "over" => SizeComparator::Over,
                    Token::Tag(t) if t == "under" => SizeComparator::Under,
                    other => {
                        return Err(ParseError::UnexpectedToken {
                            expected: ":over or :under".into(),
                            found: format!("{other:?}"),
                        });
                    }
                };
                let limit = match self.next()? {
                    Token::Number(n) => n,
                    other => {
                        return Err(ParseError::UnexpectedToken {
                            expected: "size number".into(),
                            found: format!("{other:?}"),
                        });
                    }
                };
                Ok(Test::Size { comparator, limit })
            }
            other => Err(ParseError::UnknownTest(other.to_string())),
        }
    }

    fn parse_test_list(&mut self) -> Result<Vec<Test>, ParseError> {
        self.expect(&Token::LParen)?;
        let mut tests = Vec::new();
        while !matches!(self.peek(), Some(Token::RParen)) {
            tests.push(self.parse_test()?);
            if matches!(self.peek(), Some(Token::Comma)) {
                self.next()?;
            }
        }
        self.expect(&Token::RParen)?;
        Ok(tests)
    }
}

/// Parses an RFC 5228 Sieve script from source text.
pub fn parse_script(source: &str) -> Result<Script, ParseError> {
    let tokens = tokenize(source)?;
    let mut parser = Parser::new(tokens);
    let mut commands = Vec::new();
    while parser.peek().is_some() {
        commands.push(parser.parse_command()?);
    }
    Ok(Script { commands })
}
