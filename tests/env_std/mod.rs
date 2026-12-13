//! # Env std
//!
//! The env module the suites name beside this crate's net module, which
//! asks `EnvGet`: it reads the process's environment, as io-env-std's does,
//! kept here so the suites depend on no other host.

use std::env::{self, VarError};

use io_env::{EnvGet, EnvGetError, EnvSlot};
use io_free::{
    app::{self, Serve},
    buffer::HostBuffers,
    pump::Answer,
    vocab::Yields,
};

/// Reads the environment variables of the process.
pub struct EnvHostStd;

impl app::Module<'_> for EnvHostStd {
    type Vocab = EnvGet;
    type View = ();

    fn new((): ()) -> Self {
        Self
    }
}

impl<V: Yields<EnvGet>> Serve<EnvGet, V> for EnvHostStd {
    fn serve<B: HostBuffers>(&mut self, name: String, answer: Answer<'_, V, B>) {
        let value = match env::var(&name) {
            Ok(value) => Ok(Some(value)),
            Err(VarError::NotPresent) => Ok(None),
            Err(VarError::NotUnicode(_)) => Err(EnvGetError::NotUnicode),
        };

        answer.reply(V::reply(value));
    }
}

/// The module `app!` reads.
pub type Module<'a> = EnvHostStd;

/// Its slot.
pub type Slot = EnvSlot;
