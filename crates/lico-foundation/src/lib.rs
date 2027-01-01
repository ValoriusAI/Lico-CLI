//! Shared low-level utilities used directly by the client crates.

pub mod core;
pub mod platform;
pub mod upstream_endpoints;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

#[cfg(test)]
#[path = "../resource_schema.rs"]
mod resource_schema;
