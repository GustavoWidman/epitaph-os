use super::{BootPageTableGraph, PageTableKind, PageTableReport};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownPageTables {
    report: PageTableReport,
}

impl UnknownPageTables {
    pub(super) const fn new(report: PageTableReport) -> Self {
        Self { report }
    }

    pub const fn report(self) -> PageTableReport {
        self.report
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirmwareReservedActiveTables {
    graph: BootPageTableGraph,
}

impl FirmwareReservedActiveTables {
    pub(super) const fn new(graph: BootPageTableGraph) -> Self {
        Self { graph }
    }

    pub const fn graph(self) -> BootPageTableGraph {
        self.graph
    }

    pub const fn report(self) -> PageTableReport {
        PageTableReport::from_graph(self.graph)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoaderOwnedActiveTables {
    graph: BootPageTableGraph,
}

impl LoaderOwnedActiveTables {
    pub(super) const fn new(graph: BootPageTableGraph) -> Self {
        Self { graph }
    }

    pub const fn graph(self) -> BootPageTableGraph {
        self.graph
    }

    pub const fn report(self) -> PageTableReport {
        PageTableReport::from_graph(self.graph)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoaderOwnedInactiveTables {
    graph: BootPageTableGraph,
}

impl LoaderOwnedInactiveTables {
    pub(super) const fn new(graph: BootPageTableGraph) -> Self {
        Self { graph }
    }

    pub const fn graph(self) -> BootPageTableGraph {
        self.graph
    }

    pub const fn report(self) -> PageTableReport {
        PageTableReport::from_graph(self.graph)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootPageTables {
    Unknown(UnknownPageTables),
    FirmwareReservedActive(FirmwareReservedActiveTables),
    LoaderOwnedActive(LoaderOwnedActiveTables),
    LoaderOwnedInactive(LoaderOwnedInactiveTables),
}

impl BootPageTables {
    pub const fn kind(self) -> PageTableKind {
        match self {
            Self::Unknown(_) => PageTableKind::Unknown,
            Self::FirmwareReservedActive(_) => PageTableKind::FirmwareReserved,
            Self::LoaderOwnedActive(_) | Self::LoaderOwnedInactive(_) => PageTableKind::KernelOwned,
        }
    }

    pub const fn report(self) -> PageTableReport {
        match self {
            Self::Unknown(tables) => tables.report(),
            Self::FirmwareReservedActive(tables) => tables.report(),
            Self::LoaderOwnedActive(tables) => tables.report(),
            Self::LoaderOwnedInactive(tables) => tables.report(),
        }
    }

    pub const fn mutation(self) -> PageTableMutation {
        match self {
            Self::LoaderOwnedInactive(_) => PageTableMutation::Allowed,
            Self::Unknown(_) | Self::FirmwareReservedActive(_) | Self::LoaderOwnedActive(_) => {
                PageTableMutation::Refused
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageTableMutation {
    Allowed,
    Refused,
}

impl PageTableMutation {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Refused => "refused",
        }
    }
}
