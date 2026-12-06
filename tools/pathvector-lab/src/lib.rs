//! containerlab harness that judges `pathvectord` from outside: by what a
//! receiving router holds and by whether packets arrive (#276, #277).
//!
//! See `lab/README.md` for the topology, how to run it and what each
//! assertion means.

pub mod ceos;
pub mod evidence;
pub mod exec;
pub mod exporter;
pub mod frr;
pub mod kernel;
pub mod lab;
pub mod live;
pub mod probe;
pub mod router;
pub mod scenario;
pub mod verdict;
