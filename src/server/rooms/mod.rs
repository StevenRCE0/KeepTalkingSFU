//! Rooms and presence: one room per topic, followed and left over each
//! connection's session stream, which also carries the rosters of newly
//! followed rooms and the devices that appear in them or leave.

pub(crate) mod registry;
pub(crate) mod session;
pub(crate) mod session_writer;
