//! Utility functions for JSON path operations

use serde_json::Value;

/// Get a value from JSON using a path (array of keys)
pub fn get_value_by_path<'a>(json: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut current = json;
    for key in path {
        current = current.get(key)?;
    }
    Some(current)
}

/// Set a value in JSON using a path (array of keys)
pub fn set_value_by_path(json: &mut Value, path: &[&str], value: Value) {
    if path.is_empty() {
        return;
    }

    // Navigate to the parent and set the value
    if path.len() == 1 {
        json[path[0]] = value;
        return;
    }

    // Navigate through nested objects
    let mut current = json;
    for key in &path[..path.len() - 1] {
        if !current.is_object() {
            *current = serde_json::json!({});
        }
        if current.get(key).is_none() {
            current[key] = serde_json::json!({});
        }
        current = &mut current[key];
    }

    // Set the final value
    current[path[path.len() - 1]] = value;
}
