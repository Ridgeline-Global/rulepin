//! One module per place a policy can live. Each has a pure half that turns
//! what the store holds into a [`RawPolicy`](crate::policy::RawPolicy), and,
//! where it applies, a half that reads the real store on this machine.

pub mod document;
pub mod file;
pub mod preferences;
pub mod registry;
