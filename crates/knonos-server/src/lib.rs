//! Server side of Knonos: the verifier pipeline from DESIGN.md section 6, a
//! replay cache, stateless challenges, and HTTP carriers for axum.
//!
//! ```no_run
//! # async fn demo() {
//! use knonos_core::identity::RpId;
//! use knonos_server::{Freshness, MemoryReplayCache, Verifier, challenge::ChallengeKey};
//!
//! let verifier = Verifier::new(
//!     RpId::new("example.com").unwrap(),
//!     MemoryReplayCache::default(),
//!     ChallengeKey::generate().unwrap(),
//! );
//! # let wire: Vec<u8> = vec![];
//! let accepted = verifier
//!     .register(&wire, knonos_core::now_ms(), Freshness::Timestamp)
//!     .await;
//! # }
//! ```

pub mod challenge;
#[cfg(feature = "axum")]
pub mod http;
pub mod replay;
mod verifier;

pub use replay::{MemoryReplayCache, ReplayCache};
pub use verifier::{Accepted, Freshness, Reason, Rejection, Verifier};
