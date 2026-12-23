// SPDX-License-Identifier: GPL-3.0-or-later
//! Bathyal's NT personality.
//!
//! Loads a PE program and its imports, builds the process and thread environment
//! blocks, and answers the guest's NT system calls. Reaches the machine only through
//! the [`platform::Platform`] trait, never through Linux directly, so it builds
//! unchanged for Bathyal's own kernel.

#![no_std]

extern crate alloc;

pub mod abi;
mod display;
mod exception;
mod exception32;
mod files;
mod guest;
mod system;
mod handles;
mod loader;
mod objects;
mod pe;
mod process;
mod sync;
mod syscalls;
mod thread;
mod vm;
mod waits;
mod wow64_stub;
#[cfg(test)]
mod test_support;

pub use loader::ImageSource;
pub use pe::{machine, Machine};
pub use process::{start, StartError};
