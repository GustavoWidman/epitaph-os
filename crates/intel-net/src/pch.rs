//! Chipset link transitions. All PHY operations here run with SWFLAG set.
use crate::{control::Result, phy::mdio, registers::*, Io, Layout, Link, Model};

/// Leave the selector on page zero even after a failed transaction.
fn modify(io: &impl Io, (page, reg): (u16, u16), f: impl FnOnce(u16) -> u16) -> Result<()> {
    mdio(io, 1, PHY_PAGE, Some(page << 5))?;
    let result = mdio(io, 1, reg, None).and_then(|v| mdio(io, 1, reg, Some(f(v))));
    let restore = mdio(io, 1, PHY_PAGE, Some(0));
    result?;
    restore?;
    Ok(())
}

fn emi(io: &impl Io, address: u16, data: u16) -> Result<()> {
    mdio(io, 2, EMI_ADDRESS, Some(address))?;
    mdio(io, 2, EMI_DATA, Some(data))?;
    Ok(())
}

impl Model {
    /// Initialize arbitration, descriptor accounting and packet RAM before
    /// setting up the queues. Both TXDCTL registers need bit 22 even with one queue.
    pub(crate) fn legacy_bits(&self, io: &impl Io) {
        for q in 0..2 {
            io.change(tx(q) + DCTL, 0, TX_COUNT_DESCRIPTORS);
        }
        if self.layout == Layout::Desktop {
            io.change(CTRL, CTRL_RESERVED_74, 0);
            io.change(CTRL_EXT, EXT_RESERVED_74, EXT_REQUIRED);
            io.change(TARC, TARC_RESERVED_74, TARC_REQUIRED_74);
            io.change(GCR, 0, GCR_REQUIRED);
            io.change(GCR2, 0, PCIE_COMPLETION_FIX);
            return;
        }
        let clear = if self.layout == Layout::Panther {
            EXT_POWER_GATE
        } else {
            0
        };
        io.change(CTRL_EXT, clear, EXT_REQUIRED | EXT_PHY_POWER);
        io.change(KABGTXD, 0, BIAS);
        io.change(TARC, 0, TARC_PCH);
        // TCTL.MULR stays clear, so the second arbiter needs bit 28.
        io.change(TARC1, 0, TARC1_PCH);
        // NFS classification can corrupt the descriptor of a UDP packet.
        io.change(RFCTL, 0, DISABLE_STORAGE);
        if self.layout != Layout::Lewisville {
            io.change(PBECCSTS, 0, ECC_ENABLE);
            io.change(CTRL, 0, MEMORY_ERRORS);
            io.change(FEXTNVM4, BEACON_MASK, BEACON_8US);
        }
        if self.layout == Layout::Sunrise {
            io.change(IOSFPC, 0, IOSF_READ_LIMIT);
            io.change(TARC, REQUEST_MASK, TWO_REQUESTS);
        }
    }

    /// Restore PHY state that a chipset reset or host wake can leave behind.
    pub(crate) fn wake_pch(&self, io: &impl Io) -> Result<()> {
        if self.layout == Layout::Lewisville {
            modify(io, MDIO_MODE, |v| v | MDIO_SLOW)?;
            emi(io, MSE_THRESHOLD, 52)?;
            emi(io, MSE_LINK_DOWN, 5)?;
            emi(io, LPI_TIMER, 4999)?;
        }
        if matches!(self.layout, Layout::Meteor | Layout::Panther) {
            io.change(FEXTNVM12, POWER_MODE, POWER_P1);
            io.delay(1000);
            modify(io, PHY_TIMEOUTS, |v| (v & !EXIT_TIMEOUT) | EXIT_P1)?;
        }
        modify(io, HOST_WAKE, |v| v & !WAKE_BIT)?;
        if io.read(FEXTNVM) & SOFTWARE_CONFIG != 0 {
            // Vendor page 768 is selected as page zero on PHY address 1.
            let disable = if io.read(PHY_CTRL) & GBE_DISABLE != 0 {
                OEM_GBE_DISABLE
            } else {
                0
            };
            modify(io, OEM_BITS, |v| {
                (v & !(OEM_LPLU | OEM_GBE_DISABLE)) | disable | OEM_RESTART
            })?;
        }
        // LPI can break negotiation on 82579 before the link has settled.
        modify(io, LPI_CONTROL, |v| v & !LPI_SPEEDS)
    }

    /// Bound the service delay by half the receive FIFO less one frame
    /// and by the platform's encoded PCI latency limit.
    pub(crate) fn latency(&self, io: &impl Io, link: Option<Link>) {
        if self.layout == Layout::Lewisville {
            return;
        }
        let request = link.map_or(0, |link| {
            let kib = u64::from(io.read(PBA) & 65535);
            let bytes = (kib * 512).saturating_sub(self.mtu as u64 + 22);
            let ns = bytes * 16000 / u64::from(link.speed);
            let limit = io.pci_read(PCI_LTR).max(io.pci_read(PCI_LTR + 2));
            LTR_REQUEST | encode_latency(ns, u32::from(limit))
        });
        io.write(LTRV, SEND_LTR | request | (request << 16));
    }

    /// Tune interpacket spacing, PHY clocks and FIFO pointers for this speed.
    pub(crate) fn pch_link(&self, io: &impl Io, link: Option<Link>) -> Result<()> {
        if self.layout == Layout::LowPower {
            low_power(io, link)?;
        }
        if self.layout == Layout::Sunrise {
            io.change(FEXTNVM6, K1_OFF, io.read(PCIE_ANALOG) & K1_OFF);
        }
        let Some(Link { speed, full }) = link else {
            return Ok(());
        };
        let slow_half = speed == 10 && !full;
        let gap = if slow_half {
            255
        } else if self.flush_required() && full && speed != 1000 {
            12
        } else {
            8
        };
        io.change(TIPG, GAP_MASK, gap);
        let lv = self.layout == Layout::Lewisville;
        emi(
            io,
            if lv { RX_CONFIG_LV } else { RX_CONFIG_LPT },
            u16::from(!slow_half),
        )?;
        if lv {
            if speed == 10 {
                io.change(FEXTNVM4, BEACON_MASK, BEACON_16US);
            } else {
                modify(io, POWER_CONTROL, |v| v & !K1)?;
            }
            return modify(io, FIFO_CONTROL, |v| {
                (v & !PREAMBLE) | (u16::from(!full) << 12)
            });
        }
        let ticks = if speed != 1000 {
            1000
        } else if matches!(self.layout, Layout::Meteor | Layout::Panther) {
            469
        } else {
            250
        };
        modify(io, PLL_GATE, |v| (v & !GATE_MASK) | ticks)?;
        if speed == 1000 {
            modify(io, POWER_CONTROL, |v| v | K1_CLOCK)?;
        }
        if self.flush_required() {
            modify(io, PTR_GAP, |v| {
                if speed == 1000 {
                    (v & !GAP_FIELD) | (v & GAP_FIELD).max(24 << 2)
                } else {
                    GAP_SLOW
                }
            })?;
        }
        Ok(())
    }
}

fn encode_latency(mut ns: u64, limit: u32) -> u32 {
    let scale = (limit >> 10) & 7;
    let max = if scale <= 5 {
        u64::from(limit & LTR_VALUE) << (5 * scale)
    } else {
        0
    };
    if ns >= max {
        return if scale <= 5 { limit & 8191 } else { 0 };
    }
    let mut shift = 0;
    while ns > u64::from(LTR_VALUE) {
        ns = ns.div_ceil(32);
        shift += 1;
    }
    (shift << 10) | ns as u32
}

// K1 entry at gigabit can lose DMA completions on low-power I218.
// Keep the PLL requested while linked, switching K1 off during the change.
fn low_power(io: &impl Io, link: Option<Link>) -> Result<()> {
    if link.is_some_and(|l| l.speed == 1000) {
        let access = |value| {
            io.write(KUMERAN, KUMERAN_CONFIG | value);
            io.flush();
            io.delay(2);
        };
        access(KUMERAN_READ);
        let saved = io.read(KUMERAN) & 65535;
        access(saved & !KUMERAN_K1);
        io.delay(15);
        io.change(FEXTNVM6, 0, REQUEST_PLL);
        access(saved);
    } else {
        io.change(FEXTNVM6, REQUEST_PLL, 0);
        if let Some(l) = link {
            if (l.speed == 10 || !l.full) && mdio(io, 2, PHY_REVISION, None)? & 15 <= 5 {
                let timeout = if l.speed == 10 { 50 } else { 5 };
                modify(io, INBAND, |v| (v & !INBAND_TIMEOUT) | (timeout << 8))?;
                io.change(
                    FEXTNVM6,
                    EXTEND_K1,
                    if l.speed == 10 { EXTEND_K1 } else { 0 },
                );
            }
        }
    }
    Ok(())
}
