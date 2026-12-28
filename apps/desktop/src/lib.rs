//! Desktop GUI view-model library exposing only `ld-app-service` presentation DTOs.

pub mod view_models;

#[cfg(feature = "qt")]
#[allow(unsafe_code)]
pub mod qt_bridge;
