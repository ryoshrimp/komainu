/// A status value (draft-21 section 7.1).
///
/// The value is not checked against the bits of a list here, because the bits differ
/// from list to list. [`StatusList::set`](crate::StatusList::set) does that.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Status(u8);

impl Status {
    /// The token is valid (`0x00`).
    pub const VALID: Status = Status(0x00);
    /// The token is invalid (`0x01`).
    pub const INVALID: Status = Status(0x01);
    /// The token is suspended (`0x02`).
    pub const SUSPENDED: Status = Status(0x02);

    /// Makes a status from a raw value, for example an application-specific one.
    pub const fn new(value: u8) -> Status {
        Status(value)
    }

    /// The raw value.
    pub const fn value(self) -> u8 {
        self.0
    }
}
