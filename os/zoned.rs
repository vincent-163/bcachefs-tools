// SPDX-License-Identifier: GPL-2.0

//! Zoned Block Device (HM-SMR / NVMe ZNS) shared types across kernel and userspace.

/// Zone type (matches Linux `enum blk_zone_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneType {
    Conventional,
    SeqWriteReq,
    SeqWritePref,
    Unknown(u8),
}

impl ZoneType {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x1 => Self::Conventional,
            0x2 => Self::SeqWriteReq,
            0x3 => Self::SeqWritePref,
            other => Self::Unknown(other),
        }
    }

    pub const fn is_conventional(self) -> bool {
        matches!(self, Self::Conventional)
    }

    pub const fn is_seq_write_required(self) -> bool {
        matches!(self, Self::SeqWriteReq)
    }
}

/// Zone condition (matches Linux `enum blk_zone_cond`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneCond {
    NotWp,
    Empty,
    ImpOpen,
    ExpOpen,
    Closed,
    ReadOnly,
    Full,
    Offline,
    Active,
    Unknown(u8),
}

impl ZoneCond {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x0  => Self::NotWp,
            0x1  => Self::Empty,
            0x2  => Self::ImpOpen,
            0x3  => Self::ExpOpen,
            0x4  => Self::Closed,
            0xD  => Self::ReadOnly,
            0xE  => Self::Full,
            0xF  => Self::Offline,
            0xFF => Self::Active,
            other => Self::Unknown(other),
        }
    }

    pub const fn is_empty(self) -> bool {
        matches!(self, Self::Empty)
    }

    pub const fn is_full(self) -> bool {
        matches!(self, Self::Full)
    }

    pub const fn is_open_or_closed(self) -> bool {
        matches!(self, Self::ImpOpen | Self::ExpOpen | Self::Closed | Self::Active)
    }

    pub const fn is_readonly(self) -> bool {
        matches!(self, Self::ReadOnly)
    }

    pub const fn is_offline(self) -> bool {
        matches!(self, Self::Offline)
    }
}

/// Per-zone descriptor returned by `report_zones` (all sizes/offsets in 512B sectors).
#[derive(Clone, Copy, Debug)]
pub struct ZoneInfo {
    pub start: u64,
    pub len: u64,
    pub capacity: u64,
    pub wp: u64,
    pub zone_type: ZoneType,
    pub cond: ZoneCond,
}

/// Zone management operations (`blkdev_zone_mgmt` / `BLK*ZONE` ioctls).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneMgmtOp {
    Reset,
    Finish,
    Open,
    Close,
}
