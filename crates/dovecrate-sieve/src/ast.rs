/// Parsed RFC 5228 Sieve script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub commands: Vec<Command>,
}

/// Top-level or nested Sieve command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Require(Vec<String>),
    If {
        branches: Vec<(Test, Vec<Command>)>,
        else_branch: Option<Vec<Command>>,
    },
    Keep,
    Discard,
    Stop,
    FileInto(String),
    Redirect(String),
    Reject(String),
    /// RFC 5232 imap4flags: add flags to the delivered message.
    AddFlag(Vec<String>),
    /// RFC 5232 imap4flags: replace flags on the delivered message.
    SetFlag(Vec<String>),
    Vacation(VacationParams),
}

/// Parameters for RFC 5230 vacation action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VacationParams {
    pub days: Option<u32>,
    pub subject: Option<String>,
    pub from: Option<String>,
    pub handle: Option<String>,
    pub reason: String,
}

/// Address part selector for RFC 5228 address test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddressPart {
    #[default]
    All,
    LocalPart,
    Domain,
}

/// Sieve boolean test expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Test {
    True,
    False,
    Not(Box<Test>),
    AllOf(Vec<Test>),
    AnyOf(Vec<Test>),
    Exists(Vec<String>),
    Header {
        match_type: MatchType,
        headers: Vec<String>,
        keys: Vec<String>,
    },
    Address {
        part: AddressPart,
        match_type: MatchType,
        headers: Vec<String>,
        keys: Vec<String>,
    },
    Size {
        comparator: SizeComparator,
        limit: u64,
    },
}

/// Sieve string match type (RFC 5228 section 2.7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MatchType {
    #[default]
    Is,
    Contains,
    Matches,
}

/// Sieve size comparison operator (RFC 5228 section 5.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeComparator {
    Over,
    Under,
}
