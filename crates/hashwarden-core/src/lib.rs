//! Hashwarden core: algorithm registry, read-once hashing, configuration,
//! rule engine and config validation. No OS specific code lives here.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod algo;
pub mod config;
pub mod model;
pub mod multi;
pub mod rules;
pub mod sortkey;
pub mod validate;

/// Version of the on-disk run format. Bump when stored data changes meaning.
pub const FORMAT_VERSION: u32 = 2;
