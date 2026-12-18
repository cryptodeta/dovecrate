/// Parsed RFC 5228 Sieve script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub commands: Vec<Command>,
}

/// Variable transformation modifier for RFC 5229 set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetModifier {
    Lower,
    Upper,
    LowerFirst,
    UpperFirst,
    QuoteWildcard,
    Length,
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
    /// RFC 5232 imap4flags: remove flags from the delivered message.
    RemoveFlag(Vec<String>),
    /// RFC 5229 variables: assign a variable with optional modifiers.
    Set {
        modifiers: Vec<SetModifier>,
        name: String,
        value: String,
    },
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

/// Address part selector for RFC 5228 address/envelope tests and RFC 5233 subaddress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddressPart {
    #[default]
    All,
    LocalPart,
    Domain,
    /// RFC 5233 :user (portion of local-part before '+' separator).
    User,
    /// RFC 5233 :detail (portion of local-part after '+' separator).
    Detail,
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
    /// RFC 5228 section 5.4 SMTP envelope test (from / to).
    Envelope {
        part: AddressPart,
        match_type: MatchType,
        fields: Vec<String>,
        keys: Vec<String>,
    },
    /// RFC 5229 variables string test.
    StringTest {
        match_type: MatchType,
        sources: Vec<String>,
        keys: Vec<String>,
    },
    /// RFC 5183 / RFC 6785 `IMAPSieve` environment test.
    Environment {
        match_type: MatchType,
        name: String,
        keys: Vec<String>,
    },
    Size {
        comparator: SizeComparator,
        limit: u64,
    },
}

/// Sieve string match type (RFC 5228 section 2.7.1 + draft-ietf-sieve-regex).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MatchType {
    #[default]
    Is,
    Contains,
    Matches,
    Regex,
}

/// Sieve size comparison operator (RFC 5228 section 5.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeComparator {
    Over,
    Under,
}
