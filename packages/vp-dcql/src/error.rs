//! Error types for VP-DCQL operations

/// Error type for VP-DCQL operations
#[derive(Debug)]
pub enum Error {
    /// JSON parsing error
    ParseError(serde_json::Error),
    /// BBS proof error
    ProofError(String),
    /// Query error
    QueryError(String),
    /// Missing field
    MissingField(String),
    /// Invalid format
    InvalidFormat(String),
    /// No matching credential
    NoMatchingCredential(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::ParseError(e) => write!(f, "JSON parse error: {}", e),
            Error::ProofError(s) => write!(f, "Proof error: {}", s),
            Error::QueryError(s) => write!(f, "Query error: {}", s),
            Error::MissingField(s) => write!(f, "Missing field: {}", s),
            Error::InvalidFormat(s) => write!(f, "Invalid format: {}", s),
            Error::NoMatchingCredential(s) => write!(f, "No matching credential: {}", s),
        }
    }
}

impl std::error::Error for Error {}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Error::ParseError(err)
    }
}
