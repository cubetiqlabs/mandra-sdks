#![cfg_attr(feature = "tower", doc = include_str!("../README.md"))]
#![cfg_attr(
    not(feature = "tower"),
    doc = "Sign people in with Mandra, check its tokens, and call it."
)]

mod api;
mod app;
mod error;
mod key;
mod machine;
mod remote;
#[cfg(feature = "tower")]
mod tower;
mod verifier;
mod webhook;

#[cfg(test)]
mod tests;

pub use api::{Api, Key, Pages, Place};
pub use app::{App, DeviceSignIn, Flow, Person, SignIn, Tokens, UserInfo};
pub use error::{Error, Refusal, Result};
pub use key::OwnKey;
pub use machine::{Acting, Approval, Asked, Machine, PlatformToken};
#[cfg(feature = "tower")]
pub use tower::{Require, RequireLayer};
pub use verifier::{Claims, SignOut, ToolMetadata, Verifier};
pub use webhook::{Event, read_webhook};
