use json_path_flatten::flatten_json;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;

#[test]
fn test_fixture_1_simple_object() {
    let input = fs::read_to_string("fixtures/1_input.json").unwrap();
    let expected: HashMap<String, Value> =
        serde_json::from_str(&fs::read_to_string("fixtures/1_output.json").unwrap()).unwrap();

    let result = flatten_json(&input).unwrap();

    assert_eq!(result.len(), expected.len());
    for (key, value) in expected {
        assert_eq!(result.get(&key), Some(&value), "Mismatch for key: {}", key);
    }
}

#[test]
fn test_fixture_2_nested_object() {
    let input = fs::read_to_string("fixtures/2_input.json").unwrap();
    let expected: HashMap<String, Value> =
        serde_json::from_str(&fs::read_to_string("fixtures/2_output.json").unwrap()).unwrap();

    let result = flatten_json(&input).unwrap();

    assert_eq!(result.len(), expected.len());
    for (key, value) in expected {
        assert_eq!(result.get(&key), Some(&value), "Mismatch for key: {}", key);
    }
}

#[test]
fn test_fixture_3_array() {
    let input = fs::read_to_string("fixtures/3_input.json").unwrap();
    let expected: HashMap<String, Value> =
        serde_json::from_str(&fs::read_to_string("fixtures/3_output.json").unwrap()).unwrap();

    let result = flatten_json(&input).unwrap();

    assert_eq!(result.len(), expected.len());
    for (key, value) in expected {
        assert_eq!(result.get(&key), Some(&value), "Mismatch for key: {}", key);
    }
}

#[test]
fn test_fixture_4_complex_document() {
    let input = fs::read_to_string("fixtures/4_input.json").unwrap();
    let expected: HashMap<String, Value> =
        serde_json::from_str(&fs::read_to_string("fixtures/4_output.json").unwrap()).unwrap();

    let result = flatten_json(&input).unwrap();

    assert_eq!(result.len(), expected.len());
    for (key, value) in expected {
        assert_eq!(result.get(&key), Some(&value), "Mismatch for key: {}", key);
    }
}
