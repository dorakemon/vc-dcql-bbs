//! # json-path-flatten
//!
//! A library that converts JSON structures into key-value pairs with JSON Path keys
//!
//! ## Example
//!
//! ```rust
//! use json_path_flatten::flatten_json;
//!
//! let json = r#"{"name": "Alice", "age": 30}"#;
//! let flattened = flatten_json(json).unwrap();
//! ```

use std::collections::HashMap;
use serde_json::Value;

/// Error type for JSON conversion operations
#[derive(Debug)]
pub enum Error {
    /// JSON parsing error
    ParseError(serde_json::Error),
    /// Invalid JSON Path
    InvalidPath(String),
    /// Type mismatch
    TypeMismatch(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::ParseError(e) => write!(f, "JSON parse error: {}", e),
            Error::InvalidPath(s) => write!(f, "Invalid path: {}", s),
            Error::TypeMismatch(s) => write!(f, "Type mismatch: {}", s),
        }
    }
}

impl std::error::Error for Error {}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Error::ParseError(err)
    }
}

/// Converts a JSON string into a flat map with JSON Path keys
///
/// # Arguments
///
/// * `json_str` - The JSON string to convert
///
/// # Returns
///
/// A HashMap with JSON Path as keys and JSON values as values
///
/// # Errors
///
/// Returns `Error::ParseError` if JSON parsing fails
///
/// # Example
///
/// ```rust
/// use json_path_flatten::flatten_json;
///
/// let json = r#"{"name": "Alice", "age": 30}"#;
/// let result = flatten_json(json).unwrap();
/// assert_eq!(result.get("/name").unwrap().as_str().unwrap(), "Alice");
/// ```
pub fn flatten_json(json_str: &str) -> Result<HashMap<String, Value>, Error> {
    let value: Value = serde_json::from_str(json_str)?;
    Ok(flatten_value(&value))
}

/// Converts a serde_json::Value into a flat map with JSON Path keys
///
/// # Arguments
///
/// * `value` - The JSON Value to convert
///
/// # Returns
///
/// A HashMap with JSON Path as keys and JSON values as values
///
/// # Example
///
/// ```rust
/// use serde_json::json;
/// use json_path_flatten::flatten_value;
///
/// let value = json!({"name": "Alice", "age": 30});
/// let result = flatten_value(&value);
/// assert_eq!(result.get("/name").unwrap().as_str().unwrap(), "Alice");
/// ```
pub fn flatten_value(value: &Value) -> HashMap<String, Value> {
    let mut result = HashMap::new();
    flatten_recursive(value, String::new(), &mut result);
    result
}

/// Internal function that recursively flattens JSON structures
fn flatten_recursive(value: &Value, path: String, result: &mut HashMap<String, Value>) {
    match value {
        Value::Object(map) => {
            for (key, val) in map {
                let escaped_key = escape_json_pointer(key);
                let new_path = format!("{}/{}", path, escaped_key);
                flatten_recursive(val, new_path, result);
            }
        }
        Value::Array(arr) => {
            for (index, val) in arr.iter().enumerate() {
                let new_path = format!("{}/{}", path, index);
                flatten_recursive(val, new_path, result);
            }
        }
        // Only add leaf nodes (terminal values) to the result
        _ => {
            let final_path = if path.is_empty() {
                "/".to_string()
            } else {
                path
            };
            result.insert(final_path, value.clone());
        }
    }
}

/// Escapes a string according to JSON Pointer specification
/// Following RFC 6901: ~ -> ~0, / -> ~1
fn escape_json_pointer(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

/// Unescapes a JSON Pointer string
#[allow(dead_code)]
fn unescape_json_pointer(s: &str) -> String {
    s.replace("~1", "/").replace("~0", "~")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_simple_flatten() {
        let json = r#"{"name": "Alice", "age": 30}"#;
        let result = flatten_json(json).unwrap();

        assert_eq!(result.get("/name").unwrap().as_str().unwrap(), "Alice");
        assert_eq!(result.get("/age").unwrap().as_i64().unwrap(), 30);
    }

    #[test]
    fn test_nested_object() {
        let value = json!({
            "person": {
                "name": "Bob",
                "age": 25
            }
        });
        let result = flatten_value(&value);

        assert_eq!(result.get("/person/name").unwrap().as_str().unwrap(), "Bob");
        assert_eq!(result.get("/person/age").unwrap().as_i64().unwrap(), 25);
    }

    #[test]
    fn test_array() {
        let value = json!({
            "items": ["a", "b", "c"]
        });
        let result = flatten_value(&value);

        assert_eq!(result.get("/items/0").unwrap().as_str().unwrap(), "a");
        assert_eq!(result.get("/items/1").unwrap().as_str().unwrap(), "b");
        assert_eq!(result.get("/items/2").unwrap().as_str().unwrap(), "c");
    }

    #[test]
    fn test_escape_json_pointer() {
        assert_eq!(escape_json_pointer("a/b"), "a~1b");
        assert_eq!(escape_json_pointer("a~b"), "a~0b");
        assert_eq!(escape_json_pointer("a~/b"), "a~0~1b");
    }
}
