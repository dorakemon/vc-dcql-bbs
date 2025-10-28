//! FFI bindings for iOS
//!
//! Provides C-compatible functions for calling from Swift/Objective-C

use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use crate::create_presentation;

/// Create a Verifiable Presentation from DCQL query and signed VCs (C FFI version)
///
/// # Arguments
///
/// * `dcql_query` - DCQL query as C string
/// * `signed_credentials` - Array of signed VCs as C string (JSON array format)
/// * `challenge` - Optional challenge as C string (can be null)
///
/// # Returns
///
/// VP as C string, or error message prefixed with "ERROR: "
/// Caller must free the returned string with `vp_dcql_free_string`
///
/// # Safety
///
/// - `dcql_query` and `signed_credentials` must be valid null-terminated UTF-8 C strings
/// - `signed_credentials` must be a JSON array (e.g., "[{...}, {...}]")
/// - `challenge` can be null
/// - Returned pointer must be freed with `vp_dcql_free_string`
#[no_mangle]
pub unsafe extern "C" fn vp_dcql_create_presentation(
    dcql_query: *const c_char,
    signed_credentials: *const c_char,
    challenge: *const c_char,
) -> *mut c_char {
    // Validate input pointers
    if dcql_query.is_null() || signed_credentials.is_null() {
        let err = CString::new("ERROR: Null pointer provided").unwrap();
        return err.into_raw();
    }

    // Convert C strings to Rust strings
    let dcql_str = match CStr::from_ptr(dcql_query).to_str() {
        Ok(s) => s,
        Err(_) => {
            let err = CString::new("ERROR: Invalid UTF-8 in dcql_query").unwrap();
            return err.into_raw();
        }
    };

    let vcs_str = match CStr::from_ptr(signed_credentials).to_str() {
        Ok(s) => s,
        Err(_) => {
            let err = CString::new("ERROR: Invalid UTF-8 in signed_credentials").unwrap();
            return err.into_raw();
        }
    };

    let challenge_opt = if challenge.is_null() {
        None
    } else {
        match CStr::from_ptr(challenge).to_str() {
            Ok(s) => Some(s),
            Err(_) => {
                let err = CString::new("ERROR: Invalid UTF-8 in challenge").unwrap();
                return err.into_raw();
            }
        }
    };

    // Call the actual Rust function
    match create_presentation(dcql_str, vcs_str, challenge_opt) {
        Ok(vp_json) => {
            // Return success result
            CString::new(vp_json).unwrap().into_raw()
        }
        Err(e) => {
            // Return error with prefix
            let error_msg = format!("ERROR: {}", e);
            CString::new(error_msg).unwrap().into_raw()
        }
    }
}

/// Free a string returned by vp_dcql_create_presentation
///
/// # Safety
///
/// - `s` must be a pointer returned from `vp_dcql_create_presentation`
/// - `s` must not be null
/// - `s` must not be freed more than once
#[no_mangle]
pub unsafe extern "C" fn vp_dcql_free_string(s: *mut c_char) {
    if !s.is_null() {
        // Take ownership and drop
        let _ = CString::from_raw(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn test_ffi_null_check() {
        unsafe {
            let result = vp_dcql_create_presentation(std::ptr::null(), std::ptr::null(), std::ptr::null());
            let result_str = CStr::from_ptr(result).to_str().unwrap();
            assert!(result_str.starts_with("ERROR:"));
            vp_dcql_free_string(result);
        }
    }
}
